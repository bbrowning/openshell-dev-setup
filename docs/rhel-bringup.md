# RHEL 10.3 (aarch64) OpenShell + `ods` Bring-Up — OBSOLETE

Status: obsolete as of 2026-12-22. The host was moved from RHEL 10.3 (FIPS
enabled) to Ubuntu on DGX Spark; bring-up continues in
`docs/ubuntu-bringup.md`.

Why it stalled: OpenShell's SSH data path (local system `ssh`, hardwired to
`ssh-ed25519` host keys — `HOST_KEY_ALGORITHM` in
`openshell-core/src/ssh_host_key.rs`, through v0.1.14 and `main`) cannot run
under RHEL's FIPS OpenSSH, which has no ed25519 at all. `openshell sandbox
upload` fails closed ("failed to inspect upload destination"); gRPC
(`sandbox exec`) is unaffected. Tracked upstream in the FIPS 140-3 program
(#6224 umbrella, #6227 SSH transport — both open, nothing released).

All durable findings from the RHEL attempt are either landed in `docs/ods.md`
(optional `vm:` host config + `verify` `skipped`, `guest_environment`
artifact, fail-closed placeholder validator, gateway-prefix validation,
planned commands run in the pinned catalog root) or captured in
`docs/ubuntu-bringup.md` ("Carried forward" section, numeric `"1000"` UID
policy selectors, `ods-vllm` prefix, catalog digest
`sha256:fb8d717d…`, FIPS/upload details).

Full pre-obsolescence notes are in git history (last content commit:
`9d43dfb`).
