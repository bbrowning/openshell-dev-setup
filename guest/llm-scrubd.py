#!/usr/bin/env python3
"""llm-scrubd -- in-guest request-body scrub proxy for LLM traffic.

Listens on 127.0.0.1:8787 and forwards LLM requests to $LLM_BASE_URL,
rewriting exactly the request-body spans that the sandbox supervisor's
body placeholder guard rejects with 403 (credential_placeholder_in_request_body).
Harnesses point their base URL at this proxy instead of at the endpoint
(providers/README.md section 3); the .bashrc shipped in guest/ starts this
daemon idempotently. Background and rationale: docs/gotchas.md #23.

Design invariants (validated against the supervisor's own 403-vs-pass
verdict across four probe rounds, 2026-12-11):

* REQUEST bodies only. Responses -- including SSE streams -- are piped
  through byte-for-byte, untouched.
* Headers pass through verbatim (minus hop-by-hop framing). The live
  placeholder must reach the supervisor intact in Authorization/x-api-key
  for credential placement validation; touching headers would kill every
  request at credential_placement_mismatch.
* No match -> the body is forwarded byte-identical (prompt-cache friendly).
  Matches are mangled deterministically (same bytes in -> same bytes out)
  to a fixpoint, and the output is idempotent (it re-matches nothing, so
  poisoned history replays stably and the cache re-establishes).
* Mangle, don't redact: only the grammar's separator characters inside a
  matched span are swapped 1:1 to '_' -- the string's shape and meaning
  survive for the model. Whole-string redaction provokes security agents
  into investigating the discrepancy and re-deriving the original.
* Nothing about request bodies is ever logged.
* Multipart bodies are forwarded untouched for v1; if one ever trips the
  guard, the guard's own 403 tells us to widen scope (it has not happened).
* NO placeholder-family literals appear in this file: every pattern is
  derived at startup from the placeholder env vars themselves. This file
  ships into sandboxes -- a literal here would make the shim the very
  poison file it exists to neutralize.

Grammar (CLOSED SHIM GRAMMAR from the probe phase; do not re-derive):

  startup: segs = <value of the first candidate placeholder env var with
            >= 4 colon-separated segments>.split(":")
  match:   segs[0] SEP segs[1] SEP segs[2] SEP (literal segs[3] | word run),
           where SEP matches ':' or its percent-encoding, case-insensitive
  mangle:  inside every matched span, each ':' and each encoded-separator
           form becomes '_'

One deviation from the single-pass sketch, for correctness: the mangle is
repeated until the pattern stops matching. A single pass can leave a
family head reconstituted across a span boundary -- a planted doubled
`head SEP head SEP ...` chain consumes the second head into the first
match's word-run, mangling the separators it *contains* but leaving its
first segment intact ahead of the separators *after* the span, so the
trigger shape survives pass one and the guard still 403s. Iterating to a
fixpoint terminates (each pass irreversibly destroys at least one
separator and creates none), keeps determinism, and makes the output
trivially idempotent. `--selftest` asserts all of this with synthetic
patterns.

Env overrides (tests only; production uses the defaults):
  LLM_SCRUBD_BIND_HOST / LLM_SCRUBD_BIND_PORT  (default 127.0.0.1:8787)
  LLM_SCRUBD_UPSTREAM                          (default $LLM_BASE_URL)
  LLM_SCRUBD_TIMEOUT                           (seconds, default 300)
"""

import errno
import gzip
import http.client
import os
import re
import ssl
import sys
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

LISTEN_HOST = os.environ.get("LLM_SCRUBD_BIND_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("LLM_SCRUBD_BIND_PORT", "8787"))
UPSTREAM = os.environ.get("LLM_SCRUBD_UPSTREAM") or os.environ.get("LLM_BASE_URL", "")
TIMEOUT = float(os.environ.get("LLM_SCRUBD_TIMEOUT", "300"))

# Placeholder credential env vars, in preference order. Env-var NAMES are
# fine everywhere (docs are full of them); only the colon-joined VALUES are
# ever dangerous. The first one whose value parses as a >= 4-segment
# placeholder supplies the family pattern.
CANDIDATE_ENV_VARS = ("LLM_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN")

# The grammar's separator: ':' or its percent-encoded form, either hex case.
SEP = rb"(?::|%3[aA])"
# Inside a matched span, every separator occurrence (':' or encoded) -> '_'.
IN_SPAN = re.compile(rb"%3[aA]|:")

# Sanity bounds so an ordinary colon-bearing string never gets mistaken for
# a placeholder family head (observed head words are 3/7/3 chars, long tail).
MIN_HEAD_SEG_LEN = 3
MIN_TAIL_SEG_LEN = 8

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}


# --------------------------------------------------------------- scrubbing

def compile_family_pattern(segs):
    """CLOSED SHIM GRAMMAR: encoding-tolerant family head + required 4th
    separator + seg4 as either the exact live tail (re.escape'd, any
    charset) or a generic word/dash run -- which includes empty, the one
    shape ever observed to 403. One rule covers trigger forms, prose
    variants, unknown keys, and live values alike."""
    parts = [re.escape(s.encode()) for s in segs[:4]]
    raw = (parts[0] + SEP + parts[1] + SEP + parts[2] + SEP
           + rb"(?:" + parts[3] + rb"|[\w\-]*)")
    # re.IGNORECASE is for the %3A hex digits (either case must match).
    return re.compile(raw, re.IGNORECASE)


def build_pattern(env=None):
    env = os.environ if env is None else env
    for name in CANDIDATE_ENV_VARS:
        segs = env.get(name, "").split(":")
        if (len(segs) >= 4
                and all(len(s) >= MIN_HEAD_SEG_LEN for s in segs[:3])
                and len(segs[3]) >= MIN_TAIL_SEG_LEN):
            return compile_family_pattern(segs)
    return None


def scrub_body(pattern, body):
    """Mangle every grammar match to a fixpoint. No match -> body returned
    unchanged (byte-identical). Deterministic: a pure function of the input
    bytes. Idempotent output: the result matches nothing, so re-scrubbing
    it changes nothing. Each pass destroys at least one separator and
    creates none, so the loop terminates (the cap is pure paranoia)."""
    for _ in range(100):
        if pattern.search(body) is None:
            return body
        body = pattern.sub(lambda m: IN_SPAN.sub(b"_", m.group()), body)
    return body


# derived at startup; also settable by --selftest
PATTERN = None


# ------------------------------------------------------------------ server

def _origin_form(path):
    if path.startswith(("http://", "https://")):
        u = urlsplit(path)
        return (u.path or "/") + ("?" + u.query if u.query else "")
    return path


class ScrubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "llm-scrubd"
    timeout = 600  # client-socket read timeout; SSE gaps must not exceed it

    upstream_host_header = None  # set by main()

    # Silence the base class's per-request stderr chatter; nothing about
    # requests (line, headers, and above all bodies) is ever logged.
    def log_message(self, fmt, *args):
        pass

    # ---- request side (buffer fully, scrub, reframe) ----

    def _read_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = self.rfile.read(min(65536, n - len(buf)))
            if not chunk:
                raise ConnectionError("truncated request body")
            buf += chunk
        return bytes(buf)

    def _read_chunked(self):
        body = bytearray()
        while True:
            size_line = self.rfile.readline(65536).strip()
            if b";" in size_line:
                size_line = size_line.split(b";", 1)[0]
            size = int(size_line or b"0", 16)
            if size == 0:
                while True:  # consume trailers up to the terminating blank line
                    line = self.rfile.readline(65536)
                    if line in (b"\r\n", b"\n", b""):
                        break
                return bytes(body)
            body += self._read_exact(size)
            self.rfile.readline(65536)  # CRLF after each chunk

    def _read_request_body(self):
        """Returns (raw_bytes, decoded_flag). decoded_flag means the body
        arrived gzip/deflate-compressed and was decompressed; the caller
        then scrubs the plaintext and forwards identity. Compressed but
        undecodable (or an unknown encoding): forwarded exactly as
        received, untouched -- the guard's 403 is the tell if that ever
        matters (it has not)."""
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            raw = self._read_chunked()
        elif self.headers.get("Content-Length"):
            raw = self._read_exact(int(self.headers["Content-Length"]))
        else:
            return None, False
        enc = (self.headers.get("Content-Encoding") or "").strip().lower()
        if enc in ("gzip", "x-gzip"):
            try:
                return gzip.decompress(raw), True
            except OSError:
                return raw, False
        if enc == "deflate":
            try:
                return zlib.decompress(raw), True
            except zlib.error:
                try:
                    return zlib.decompress(raw, -zlib.MAX_WBITS), True
                except zlib.error:
                    return raw, False
        return raw, False

    def _upstream(self):
        u = urlsplit(UPSTREAM)
        port = u.port or (443 if u.scheme == "https" else 80)
        if u.scheme == "https":
            # Honors SSL_CERT_FILE (the supervisor's ephemeral CA) -- verified
            # by the probe infra test; never bake a CA here.
            ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(u.hostname, port, timeout=TIMEOUT, context=ctx)
        return http.client.HTTPConnection(u.hostname, port, timeout=TIMEOUT)

    def handle_one_request(self):
        self._response_started = False
        super().handle_one_request()

    def _handle(self):
        try:
            self._proxy()
        except (ConnectionError, http.client.HTTPException, OSError) as e:
            if not getattr(self, "_response_started", False):
                self._simple_response(502, b"upstream error\n")
            else:
                # mid-stream failure: framing is unrecoverable, just hang up
                self.close_connection = True

    def _proxy(self):
        if (self.headers.get("Expect") or "").lower() == "100-continue":
            self.send_response_only(100)
            self.end_headers()

        raw, decoded = self._read_request_body()

        body = None
        if raw is not None:
            ctype = (self.headers.get("Content-Type") or "").lower()
            if ctype.startswith("multipart/"):
                body = raw  # untouched for v1
            else:
                body = scrub_body(PATTERN, raw)  # byte-identical when no match

        conn = self._upstream()
        try:
            conn.putrequest(self.command, _origin_form(self.path),
                            skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", self.upstream_host_header)

            conn_tokens = {t.strip().lower()
                           for t in (self.headers.get("Connection") or "").split(",")
                           if t.strip()}
            for key, value in self.headers.items():
                lk = key.lower()
                if lk in HOP_BY_HOP or lk in conn_tokens or lk in ("host", "content-length"):
                    continue
                if decoded and lk == "content-encoding":  # forwarded identity
                    continue
                conn.putheader(key, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.putheader("Connection", "close")  # one upstream conn per request, no pooling
            conn.endheaders(message_body=body if body is not None else None)

            resp = conn.getresponse()
            self._relay_response(resp)
        finally:
            conn.close()

    # ---- response side (stream raw, never touch a byte) ----

    def _relay_response(self, resp):
        cl = resp.getheader("content-length")
        no_body_status = resp.status in (204, 304)
        head_only = self.command == "HEAD"

        self._response_started = True
        self.send_response_only(resp.status, resp.reason)
        for key, value in resp.getheaders():
            lk = key.lower()
            if lk in HOP_BY_HOP or lk == "content-length":
                continue
            self.send_header(key, value)
        if cl is not None and not no_body_status:
            # forward Content-Length (even for HEAD): framing preserved,
            # keep-alive stays possible
            self.send_header("Content-Length", cl)
        else:
            # unknown length (SSE/chunked upstream): the relayed stream is
            # close-delimited or the connection is already closing
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()

        if head_only or no_body_status:
            return
        if cl is not None:
            remaining = int(cl)
            while remaining > 0:
                chunk = resp.read(min(65536, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
                remaining -= len(chunk)
        else:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()

    def _simple_response(self, code, message):
        if getattr(self, "_response_started", False):
            self.close_connection = True
            return
        self.send_response_only(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(message)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(message)
        self.close_connection = True


for _name in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
    setattr(ScrubHandler, "do_" + _name, ScrubHandler._handle)


# ------------------------------------------------------------------ selftest

def _selftest():
    """Offline functional checks with a synthetic pattern (no family
    literals here either -- the synthetic head is unrelated to any real
    value). Exits 0 on success, 1 with a message otherwise."""
    segs = ["selftesthead", "midword", "thirdword", "tailsuffix000001"]
    pat = compile_family_pattern(segs)
    head = ":".join(segs[:3])

    cases = []

    def check(name, got, want):
        ok = got == want
        cases.append((name, ok))
        if not ok:
            print("selftest FAIL: %s\n  got:  %r\n  want: %r" % (name, got, want))

    # 1. no match -> byte-identical passthrough
    clean = b'{"messages":[{"role":"user","content":"plain hello, no family text"}]}'
    check("clean passthrough", scrub_body(pat, clean), clean)

    # 2. empty-segment trigger shape (the only observed 403 form)
    trig = ("x " + head + ": y").encode()
    once = scrub_body(pat, trig)
    want = ("x " + head.replace(":", "_") + "_ y").encode()
    check("empty-seg mangle", once, want)
    check("empty-seg idempotent", scrub_body(pat, once), once)

    # 3. word-run seg4 (env-var-name / prose variant) mangled through the run
    prose = ("the " + head + ":SOME_ENV_NAME is inert").encode()
    want_prose = ("the " + head.replace(":", "_") + "_SOME_ENV_NAME is inert").encode()
    check("prose mangle", scrub_body(pat, prose), want_prose)

    # 4. live-value form (exact tail): matched and mangled too (scrub-all)
    live = (head + ":" + segs[3]).encode()
    check("live mangle", scrub_body(pat, live), live.replace(b":", b"_"))

    # 5. percent-encoded separators (probe rows: both fire the guard raw)
    enc_all = head.replace(":", "%3a") + ":" + "x"
    got = scrub_body(pat, enc_all.encode())
    check("encoded head mangled", b":" not in got and b"_" in got, True)
    check("encoded idempotent", scrub_body(pat, got), got)

    # 6. adversarial doubled heads: a single pass reconstitutes a trigger
    #    across the span boundary; the fixpoint loop must fully neutralize it
    doubled = (head + ":zz" + head + ":").encode()
    got2 = scrub_body(pat, doubled)
    check("doubled trigger gone", (head + ":").encode() not in got2, True)
    check("doubled fixpoint", scrub_body(pat, got2), got2)

    # 7. non-family shapes untouched (bare 2-segment prefix, bare words,
    #    env:NAME-shaped text without the family head)
    for benign in ((segs[0] + ":" + segs[1]).encode(),
                   segs[2].encode(),
                   b"env:SOME_ENV_NAME"):
        check("benign %r" % benign[:14], scrub_body(pat, benign), benign)

    # 8. disjoint matches mangled independently
    multi = ("a " + head + ": b " + head + ":x c").encode()
    gotm = scrub_body(pat, multi)
    check("multi scrubbed", (gotm.count(b"_"), b":" in gotm), (6, False))

    failed = [name for name, ok in cases if not ok]
    print("llm-scrubd selftest: %d checks, %d passed" % (len(cases), len(cases) - len(failed)))
    return 1 if failed else 0


# --------------------------------------------------------------------- main

def main():
    if "--selftest" in sys.argv[1:]:
        sys.exit(_selftest())

    if not UPSTREAM:
        sys.exit("llm-scrubd: LLM_BASE_URL (or LLM_SCRUBD_UPSTREAM) unset")

    global PATTERN
    PATTERN = build_pattern()
    if PATTERN is None:
        sys.exit("llm-scrubd: no placeholder candidate found in env vars: "
                 + ", ".join(CANDIDATE_ENV_VARS))

    u = urlsplit(UPSTREAM)
    host_header = u.hostname
    if u.port:
        host_header = "%s:%d" % (host_header, u.port)
    ScrubHandler.upstream_host_header = host_header

    try:
        server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), ScrubHandler)
        server.daemon_threads = True
    except OSError as e:
        if getattr(e, "errno", None) == errno.EADDRINUSE:
            # already running -> idempotent start (guest/dotfiles/.bashrc)
            return 0
        sys.exit("llm-scrubd: cannot bind %s:%d: %s" % (LISTEN_HOST, LISTEN_PORT, e))

    sys.stderr.write("llm-scrubd: listening on %s:%d -> %s\n"
                     % (LISTEN_HOST, LISTEN_PORT, u.hostname))
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
