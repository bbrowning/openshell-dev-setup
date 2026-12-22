# Ubuntu (DGX Spark, aarch64) OpenShell + `ods` Bring-Up

Status: in-progress, started 2026-12-22. Supersedes the RHEL 10.3 attempt
(`docs/rhel-bringup.md`, obsolete — see git history). Goal: bring a non-FIPS
Ubuntu host up as an `openshell` gateway and validate `ods` against it with
the same single catalog used on macOS. The `gateway/remote-or-linux/README.md`
page remains the public runbook home once this is proven; this file is the
scratchpad until then.

## Why Ubuntu (the FIPS wall)

The RHEL run died at the first guest-file upload:

```
openshell sandbox upload ... failed to inspect upload destination '<path>'
```

Root cause: OpenShell's SSH data path is hardwired to `ssh-ed25519` (the
`HOST_KEY_ALGORITHM` const in `openshell-core/src/ssh_host_key.rs`, pinned as
`HostKeyAlgorithms=ssh-ed25519` in every generated ssh invocation), and it
shells out to the system `ssh`. RHEL FIPS OpenSSH has no ed25519 at all
(`ssh -Q key`), so any ssh-path operation fails closed. `sandbox exec` works
because it rides gRPC, not ssh — which is why the create flow got as far as
the upload step. Not affected on the mac path.

Upstream tracks this in the FIPS 140-3 program; none of it is released:

- #6224 `feat(fips): FIPS 140-3 mode for OpenShell` (umbrella)
- #6227 `feat(fips): SSH transport crypto through system OpenSSL` (russh forks;
  "gateway runs an SSH client, both on russh")
- #6224/#6229 `UBI9 FIPS runtime image`, #6545 `verify kernel FIPS mode at startup`
- v0.1.14 and current `main` still hardcode ssh-ed25519.

Decision: do not pursue RHEL/FIPS until upstream ships. Ubuntu (non-FIPS)
sidesteps the entire class of failure. If a FIPS host is ever required,
option C from the RHEL notes (ods uploads guest files via `openshell sandbox
exec`, stdin capped at 4 MiB in both unary and streaming paths,
`MAX_EXEC_STDIN_BYTES` in `run.rs`) covers create-time guest files only;
restore archives can exceed the cap, so it is not a general fix.

## Carried forward from the RHEL attempt (validated there; expected to hold)

- Single catalog `bbrowning/openshell-sandbox-catalog`, two templates
  (`tier1` mac/TLS unchanged; `tier1-local-vllm` plain `http://<llm-host>:8000`).
  No fork. Catalog digest after the numeric-UID policy fix:
  `sha256:fb8d717d20de91ca8e0181cea32c767a7cbbf438a320e7b595459865b3606d8c`.
- ods fixes shipped on `main` and covered by tests: `guest_environment`
  artifact (host names the wire mode, ods only renders/uploads), optional
  `vm:` host config (`vm-image-identity` verify check reports `skipped`),
  planned external commands run with cwd = installed catalog root (not the
  caller's cwd), fail-closed placeholder validator (any `<...>` span that is
  not a declared substitution is rejected), and `ods catalog validate`
  rejecting `gateway_name_prefix` values that leave no room for a 6-byte
  unique suffix in OpenShell's 19-character gateway-name cap.
- Catalog fixes: `tier1-local-vllm` gateway prefix shortened to `ods-vllm`;
  policy workload selectors are the quoted strings `"1000"` (unquoted ints
  fail OpenShell policy decode; named `sandbox` fails driver validation —
  the pinned image has no `sandbox` account; Docker/Podman otherwise default
  to uid 1000). Policy semantic hashes re-pinned.
- Create-time flow confirmed up to the (FIPS-blocked) upload step: provider
  self-provisioning works (lint/import/create per missing profile), GitHub
  and llm profile lints pass with the cwd fix, sandbox is created, exec
  steps work.
- `openshell` CLI must be exactly the catalog pin (`0.1.11`) at create time.
- vllm must bind `--host 0.0.0.0`; the guest reaches the host via
  `host.openshell.internal`; the inert placeholder token tunnels verbatim to
  vllm (`tls: skip` profile), no substitution ever occurs, no key crosses
  plaintext HTTP.
- Round trip (guest → llm-scrubd → /v1/models) not yet validated end-to-end.
- RHEL-specific packaging (fc44 RPMs) does not apply; see below.
- Floating `latest` ods builds track `main`; confirm the binary on the host
  contains the fixes before debugging "fixed" bugs.

## Packaging (v0.1.11, aarch64)

- `openshell_0.1.11-1_arm64.deb` (and amd64) are published; `install.sh`
  auto-selects the deb on deb-based hosts (`OPENSHELL_INSTALL_METHOD=deb`
  to force). No separate gateway deb is published. Tarballs
  (`openshell-aarch64-unknown-linux-gnu.tar.gz`, gateway/driver tarballs)
  exist if the deb path fails. Snaps are published; avoid (install.sh notes
  the Docker snap incompatibility, and snap state dirs are separate).
- Catalog pin is `openshell_cli.version: 0.1.11`; do not loosen.
- ods: install the current ods release (contains the carried-forward
  changes); record its version when installed.

## Open items / spikes

- Driver choice: Docker vs Podman. DGX OS ships Docker + NVIDIA container
  toolkit; openshell publishes docker and podman drivers for
  aarch64-unknown-linux-gnu. Pick one; document why.
- Privilege model: rootless docker (user in `docker` group) vs rootful
  daemon; gateway as a system service vs user service (no `linger` dance if
  system docker). Record what was done.
- Ubuntu with Docker: AppArmor/user-namespace interplay (none expected;
  rootless podman would want `kernel.unprivileged_userns_clone=1` — avoid
  unless needed).
- ghcr.io egress to pull the pinned image (arm64 platform digest).
- vllm on the DGX Spark: aarch64 build required (e.g. a small model for
  smoke); bind `--host 0.0.0.0`; port 8000 is fine.
- GPU passthrough not required for the smoke test; CPU inference suffices.
- `gateway/remote-or-linux/README.md`: fold the proven deltas in (driver,
  unit, networking, limits) and drop the "untested" label once validated.

## Acceptance criteria for “Ubuntu bring-up validated”

- `openshell status` connected; gateway service enabled and starts on boot.
- Catalog installed via reviewed ref (`ods catalog install <repo> --git-ref
  <ref>`), `ods catalog list` green (digest re-hash matches).
- `ods sandbox create --catalog <alias> --template tier1-local-vllm --name
  foo` succeeds end-to-end.
- `ods sandbox verify --name foo` healthy; `vm-image-identity` reports
  `skipped`.
- Guest reaches vllm (`$LLM_BASE_URL/v1/models`, dummy bearer OK) and gets a
  completion.
- `ods sandbox backup --name foo` round-trips; restore plan-hash gate behaves.
- Deltas folded into `gateway/remote-or-linux/README.md`; this file moves to
  "resolved" or is deleted per the scratchpad convention.

## Operator environment (read this first)

- The build host and the Spark are
  network-isolated; neither can SSH to the other and the operator cannot
  copy/paste text out of the Spark's console even though both are physically
  present. Keep every requested output short (`tail`/`head`/`grep` filters,
  `--help | head`); the operator retypes by hand, and typos are common —
  confirm suspicious-looking values before theorizing on them.
- Prefer commands with terse output; never ask for full config files or long
  logs when one field suffices.
- macOS and Ubuntu builds are published from `main` (user pushes; the agent
  never pushes). To confirm the Ubuntu binary on the Spark is current:
  `latest` prerelease tag == `5c19418` as of 2026-12-21; `main` has only
  docs commits since, so code is identical.
- Verify the host is not FIPS before doing anything:
  `cat /proc/sys/crypto/fips_enabled` (expect `0`; any exercise of the ssh
  upload path fails closed on FIPS, see above).

## Quickstart skeleton (adaptive; verify each step before proceeding)

1. Install openshell `0.1.11` arm64 deb from the v0.1.11 release assets
   (verify against `openshell-checksums-sha256.txt`);
   `openshell --version` must print `0.1.11`.
2. Install the current `ods-aarch64-unknown-linux-gnu` from the
   `openshell-dev-setup` `latest` prerelease; record `ods --version`.
3. Choose the driver (docker vs podman — see open items) and bring the
   gateway up; confirm `openshell status` connected and the gateway listens
   on `127.0.0.1:17670`.
4. `~/.config/ods/config.yaml`: `llm_host` only (no `vm:` section on Linux);
   directory 0700, file 0600. For same-host vllm, expected value is
   `host.openshell.internal` (the in-guest name for the gateway host).
5. Catalog (git ref until a known-good tag exists):
   `ods catalog install https://github.com/bbrowning/openshell-sandbox-catalog --git-ref 0d70df4c209394ce29b1f62f4146c957bfa5b448 --alias <alias>`
   then `ods catalog list` (digest re-hash must match).
6. vllm: small aarch64 model listening on port 8000, bound to `--host
   0.0.0.0`; a loopback-bound vllm is unreachable from the guest.
7. Create requires non-empty provider credentials even for the smoke test:
   `export GITHUB_TOKEN=dummy LLM_API_KEY=dummy` (github calls will 401; vllm
   path is unaffected).
8. `ods sandbox create --catalog <alias> --template tier1-local-vllm --name <name>`
   - If create fails midway, the gateway sandbox can be left without an ods
     record. Inspect with `ods-vllm-*` names in `openshell sandbox list`;
     delete foreign leftovers only with the operator's explicit OK.
9. `ods sandbox verify --name <name>` — expect healthy, `vm-image-identity`
   `skipped`, version check green.
10. Round trip:
    `openshell sandbox exec -n <name> -- sh -c 'cat ~/.llm.env'`
    (expect `http://host.openshell.internal:8000`), then
    `curl -H 'Authorization: Bearer dummy' "$LLM_BASE_URL/v1/models"` and one
    completion. Note the exec form avoids the ssh transport entirely.
11. `ods sandbox backup --name <name>` round trip; restore plan-hash gate
    behaves as documented in `docs/ods.md`.

## Catalog / ods state at hand-off

- Catalog `origin/main` = `0d70df4` ("Use numeric 1000 workload identity in
  policies"); digest `fb8d717d…`; templates `tier1` and `tier1-local-vllm`;
  wire literals live in the catalog (`http://<llm-host>:8000` in
  `guest/llm.env`, `tls: skip` tunnel profile `providers/llm-local.profile.yaml`),
  not in ods.
- ods `main` @ `9d43dfb`; after the Ubuntu run, fold verified deltas into
  `gateway/remote-or-linux/README.md` per the runbook's standing note.
- Known cosmetic caveat: `ods catalog validate` does not schema-check
  policies — only hashes them. Run `openshell policy lint` on catalog
  policy edits until that is wired into catalog CI.
