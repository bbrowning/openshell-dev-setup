# RHEL 10.3 (aarch64) OpenShell + `ods` Bring-Up

Status: in-progress working notes. Captured 2026-12-21. Goal: bring a RHEL 10.3
arm64 host up as a podman-backed OpenShell gateway and validate `ods` against it
with the same catalog used on macOS. The `gateway/remote-or-linux/README.md` page
is the public runbook home; this file is the scratchpad for the issues found
along the way. Move resolved items into `docs/ods.md` / the runbooks and delete
them here.

## Open issues

### 1. `vm:` host config required on all platforms (bug) — RESOLVED 2026-12-21
`HostConfig.vm` is now optional; `read_vm_image_identity` returns `None` when
absent; `ods sandbox verify` emits a new `Skipped` status (labeled `skipped`)
for `vm-image-identity` and counts it healthy-neutral. `image-account` literal
validation is scoped to vm-configured hosts. `docs/ods.md`, integration tests
and fixtures updated. macOS behavior byte-identical.

### 2. `ods sandbox verify` unusable as a health signal on Linux — RESOLVED 2026-12-21
Consequence of #1; `verify` now reports `vm-image-identity` as `skipped`
off-mac instead of permanent drift.

### 3. LLM endpoint parameterizable only by host — not port, scheme, or TLS mode
The catalog parameterizes the self-hosted LLM endpoint host alone
(`<llm-host>`); port is baked to 443, scheme to https, and `LLM_BASE_URL` is
rendered as `https://<llm-host>` unconditionally (`src/execution.rs`).
Requirement: the *catalog profile* must be usable from macOS (TLS, 443) and
RHEL (vllm on `:8000`, plain HTTP — TLS ruled out 2026-12-21, see #5) without forking it.
Prerequisite investigative spike (run against the RHEL gateway, it is free):
- Does `protocol: rest` + `tls: Automatic` interoperate with a plain-HTTP
  upstream on :8000? (undocumented; likely not)
- Does `tls: skip` lint/import/attach cleanly, and what do `enforcement`,
  `access`, and `path` rules degrade to? `skip` = raw relay, no L7 inspection,
  no credential injection, and must not carry a request protocol.
Resolution (superseded the sketch below; see #5): option A — the catalog owns
the wire-mode literal, ods owns only the rendering mechanism. `ods` gained a
`guest_environment` template artifact (rendered with `host_substitutions`,
hashed, uploaded like a provider profile) and `tier1` keeps its implicit
`https://<llm-host>` default when the artifact is absent. No `llm_scheme` /
`llm_port` host-config keys; `<llm-host>` validation unchanged.
Invariant to preserve: API keys are only ever injected over TLS. (Satisfied
trivially for a vllm profile whose placeholder is never substituted.)

### 4. `llm_host` rejects ports and schemes (validation)
`validate_hostname` allows only lowercase DNS labels. Correct for SAN-matching
the cert and for the proxy binding, but it is also why port/scheme cannot ride
in it. Resolved by #3 (separate fields), not by loosening this validator.

### 5. vllm plain HTTP on :8000 vs a real TLS service on a real server (DESIGN CHOSEN)
Decided 2026-12-21: no TLS anywhere on the RHEL vllm path. Goal: ONE reviewed
catalog applies to sandboxes fronting (a) local/plain-HTTP self-hosted vllm,
(b) a real self-hosted service with real TLS.

Finding (docs confirm): attached providers contribute `_provider_*` network
policy entries to the effective sandbox policy, so the static egress policy
never needs to name the LLM endpoint — `policies/tier1.yaml` stays untouched
and host-agnostic in both worlds.

Chosen design — one catalog, two templates (catalog's built-in polymorphism):
- `tier1` (unchanged): `llm-selfhosted` profile, `protocol: rest`,
  `enforcement: enforce`, port 443, TLS-only key injection.
- New `tier1-local-vllm`: identical image/policy/guest-file pins and github
  provider; LLM provider uses a new tunnel profile (`tls: skip`,
  `allow_uninspected_credentials: true`, NO request protocol) to `:8000`;
  the inert placeholder tunnels verbatim; vllm ignores it. No substitution
  ever occurs over `tls: skip`, so no key material crosses in plaintext.
- Keep `LLM_API_KEY` declared in both renderings; vllm needs nothing.
- Rejected alternative: one profile with `<llm-tls>`/`<llm-port>`/
  `<llm-protocol>` mode placeholders. Credentials presence is not
  substitutable and the L7/lint semantics diverge too far; two files win.

Resolution of the "is split knowledge in ods?" question (2026-12-21):
NO — option A landed. `ods` supports a catalog-declared `guest_environment`
artifact on the template (rendered with `host_substitutions`, digest-pinned,
uploaded as `~/.llm.env`); `tier1-local-vllm` ships `http://<llm-host>:8000`,
`tier1` keeps today's implicit `https://<llm-host>` default. Zero
world-knowledge in ods; zero new host-config knobs. Rejected: option B
(host-config `llm_scheme`/`llm_port`) — machine-scoped, cannot serve one
TLS-service sandbox and one vllm sandbox on one RHEL box, and moves wire-mode
out of the reviewed catalog into host config. Guest side confirmed ready:
guest/llm-scrubd.py speaks plain HTTPConnection for non-https LLM_BASE_URL.

IMPLEMENTED 2026-12-21 (catalog checkout at /sandbox/src/openshell-sandbox-catalog
committed as `815cd4c` on `main`; needs a reviewed push before RHEL can install it):
- new `providers/llm-local.profile.yaml` (`tls: skip`, `protocol: rest`,
  `allow_uninspected_credentials: true`, port 8000; placeholder tunnels
  verbatim, never substituted) — profile_hash
  ad9aec38749eab301773f98b9e108735c9c6ed327380ee98620c0364d8a16844
- new `guest/llm.env` (`export LLM_BASE_URL=http://<llm-host>:8000`)
- `ods.lock.yaml` gained template `tier1-local-vllm` (byte-identical image/
  policy/guest pins to `tier1`; adds `guest_environment` + `llm-local`
  provider). `tier1` untouched.
- `ods catalog validate` green; catalog digest
  sha256:6872959b628899081fcb8c809736e10651f8bdb02e495e4c1d6959847225b676
- Bug found while validating: plain YAML scalar `(tls: skip)` in the profile
  description broke the scanner ("mapping values are not allowed"); fixed by
  quoting. Note for future profile edits: keep `: ` out of unquoted scalars.
- ods: `guest_environment` render path + optional `vm` host config + `verify`
  `Skipped` status landed with tests; full suite green. One transient
  `real_adapter_smoke` failure seen once under parallel load; not reproducible
  in isolation (3/3 passes) — flag if it recurs, do not weaken.

Spikes before touching the catalog (RHEL box):
- `openshell profile lint` accepts the skip-tunnel credentialed profile.
- vllm must bind `--host 0.0.0.0` (a loopback-bound vllm is unreachable from
  the guest: `host.openshell.internal` cannot reach gateway-host loopback).
- Round trip guest → llm-scrubd → http://host.openshell.internal:8000
  /v1/models with placeholder bearer, expect 200 through the egress proxy.

### 6. `openshell` packages: no RPM for current releases
`v0.1.13` publishes no deb/rpm; `install.sh` fails on RHEL unless
`OPENSHELL_VERSION` names an older release. `v0.1.11`/`v0.1.12` ship fc44-tagged
RPMs; `v0.1.12-1.fc44.aarch64` needs only glibc ≥ 2.28 + `openssl` + `podman`
(plus `openshell = 0.1.12` for the gateway RPM), so RHEL 10.3 (glibc 2.39,
Podman 5.x, cgroups v2) satisfies them. RPMs are not built or supported for
RHEL; tag is cosmetic for our purposes. macOS brew path unaffected.
Action: confirm which version is actually installed on the RHEL box. The
catalog pins `openshell_cli.version: 0.1.11` (v1.0.0, v1.0.1) and
`ods sandbox create` hard-fails on any mismatch — if 0.1.12/0.1.13 is
installed, either install `v0.1.11` RPMs or retarget the catalog; do not loosen
the gate.

### 7. Provider attach flow at create time
`ods sandbox create` renders the catalog profile (`<llm-host>` substitution),
then runs `openshell profile lint`, `openshell profile import`, and
`openshell provider create` itself (skip only when the gateway already has a
*Verified* provider of that name). Present-but-Mismatch providers abort create
before any mutation; Missing providers are imported/created then attached.
Consequence: the first create on a fresh RHEL gateway self-provisions the
provider — no manual import step needed. (An earlier belief that import was
manual-only was wrong.)

### 8. `gateway/remote-or-linux/README.md` is untested
Marked untested upstream. Every delta hit during this bring-up (SELinux,
podman socket, linger, `host.openshell.internal` reachability, ghcr.io/quay.io
egress, cgroups) should land there, ideally via PR once the run is validated.

### 9. SELinux / podman rootless specifics unverified
RHEL 10.3 enforcing mode; rootless podman generally fine. Watch
`ausearch -m avc -ts recent` if sandboxes hang or fail to mount/attach.
Rootless socket + `loginctl enable-linger $USER` required for the user gateway
service; `systemctl --user enable --now podman.socket` first.

### 10. `vm-image-identity` and `openshell-cli-version` checks on RHEL
The latter passes iff the installed CLI == catalog pin (see #6). The former
now reports `skipped` (not drift) when the host config has no `vm` section
(see #1).

## Catalog incident: tier1-local-vllm gateway prefix too long — RESOLVED 2026-12-21
`ods sandbox create` failed closed before any mutation for
`tier1-local-vllm` (`ods-tier1-local` left only 3 bytes of the 19-character
OpenShell gateway name limit for the >= 6-byte unique suffix). Fixed in the
catalog: `gateway_name_prefix: ods-vllm` (commit `3317524`, catalog digest
`sha256:40a841dba1a4d7c115e3a8bd3907ca539d919266c3a917b13f07270da3371726`).
ods now also rejects such prefixes at `ods catalog validate` time
(`SandboxTemplate::validate_shape` in src/catalog.rs). NOTE: the RHEL host is
intentionally running the pre-validate-rule binary (`latest` @ `9c5cd49`);
the new check takes effect for RHEL only after the next ods push + CI + rpm
refresh there. Do not reinstall the binary on RHEL just for this.

## Create fails: openshell profile lint -f providers/github.profile.yaml — 'No such file or directory'
Planned external commands ran with cwd = the caller's cwd (`RealOpenShell::with_vm` used
`std::env::current_dir`), while the plan's paths are relative to the digest-pinned
installed catalog root — so lint/upload/policy commands broke unless ods was
invoked from inside the catalog checkout (which would also have linted the mutable
checkout, not the pinned content). Found on RHEL 2026-12-21; failed closed before
any gateway mutation. Fixed in ods: all planned external commands now execute with
cwd = the installed catalog root; regression test
`real_executor_runs_planned_commands_in_the_pinned_repository_root`. The fix ships
with the next ods push + CI; until then, on this RHEL host, run create from the
installed catalog root (`cd $(ods catalog list` root path)). Track as an
acceptance-criterion delta until the RHEL binary is refreshed.

## Create fails: "configure a non-root workload user present in the pinned image"
`policies/{base,tier1}.yaml` pinned `process.run_as_user: sandbox`, but the
pinned base image ships no `sandbox` account (MicroVM creates it at runtime;
Docker/Podman otherwise default to numeric 1000). The Podman driver refused the
named selector. Fixed in the catalog (commit `0d70df4`): selectors are now the
quoted strings `"1000"` / `"1000"` (unquoted YAML ints fail OpenShell policy
decode; reviewer-verified lint guidance), semantic hashes re-pinned in
`ods.lock.yaml`; catalog digest is now
`sha256:fb8d717d20de91ca8e0181cea32c767a7cbbf438a320e7b595459865b3606d8c`.
`ods catalog validate` only hashes policies — it does not schema-check them;
consider wiring `openshell policy lint` into catalog CI before tagging v1.0.2.
Committed locally; the RHEL reinstall needs the new ref after push.

## Build artifacts (2026-12-21, this builder)
- `cargo fmt --check` clean; `cargo test` green (one transient
  `real_adapter_smoke` failure seen once under parallel load; 3/3 isolated
  passes; unresolved flake — flag if it recurs).
- macOS binary: `target/aarch64-apple-darwin/release/ods`
  sha256 cc64d4502924ec60ec4156873cd3fbc30a6a22208d03c6293ced2944846adbfb
- Linux aarch64 binary, glibc-2.28 floor via zigbuild (runs on RHEL 10.3):
  `target/aarch64-unknown-linux-gnu/release/ods`
  sha256 53a55198beac56be426acb3a53c582fd47295fba08f057648d9d1561bfa3c37f
  (`ods 0.1.0 (45efcd5…)`; this is *not* a substitute for a reviewed release)
- NOTE: floating `latest` prerelease on `bbrowning/openshell-dev-setup` is built
  from `main`; it contains none of the local changes until they are pushed.
  An RHEL install from `latest` today would reject the catalog's
  `guest_environment` field (deny_unknown_fields → fails closed).

## Pending (needs owner decision / push access)
1. Push `bbrowning/openshell-dev-setup` `main` (12 modified files + this doc)
   so CI rebuilds floating `latest`; or install the zigbuild binary above on
   the RHEL host by hand.
2. Push `bbrowning/openshell-sandbox-catalog` with the uncommitted
   `tier1-local-vllm` changes as a new reviewed ref (e.g. tag `v1.0.2`); mac
   stays on `v1.0.1`, `tier1` is byte-identical. RHEL then:
   `ods catalog install https://github.com/bbrowning/openshell-sandbox-catalog --git-ref v1.0.2 --alias daily`
3. RHEL spikes: `openshell profile lint` on the rendered llm-local profile;
   vllm must bind `--host 0.0.0.0`; guest round trip via llm-scrubd to
   `http://host.openshell.internal:8000/v1/models` with a dummy bearer.
4. Recreate RHEL sandbox from `tier1-local-vllm`; `ods sandbox verify` green
   with `vm-image-identity` = `skipped` (see #1/#10).

## Decisions already made
- Single catalog ref serves mac + RHEL; no private fork — parameterize, don't
  fork (reinforced by #3/#5).
- Type/verify changes land in `ods` with tests; catalog re-pins digests via a
  reviewed ref.

## Acceptance criteria for “RHEL bring-up validated”
- `openshell status` connected on 127.0.0.1:17670, gateway service enabled
  with linger.
- `ods catalog install … --git-ref v1.0.1 --alias daily` and `ods catalog list`
  green (content re-hash matches).
- `ods sandbox create --catalog daily --template tier1-local-vllm --name foo` succeeds
  end-to-end on the podman driver.
- `ods sandbox verify --name foo` healthy; `vm-image-identity` reports `skipped` (see #1).
- Guest reaches vllm and gets a completion (placeholder key OK).
- `ods sandbox backup --name foo` round-trips; restore plan-hash gate behaves.
- Deltas documented in `gateway/remote-or-linux/README.md`.
