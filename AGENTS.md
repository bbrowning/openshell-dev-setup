# Agent Instructions

## Sandbox direction

- Read `docs/ods.md` before changing sandbox lifecycle, backup, or restore behavior. It is the canonical model; this file only carries repo-process rules.
- The legacy fixed `default`/`test` role implementation has been removed; do not reintroduce it.
- Restore planning must remain manifest-driven; do not add path-specific exceptions.
- Update `docs/ods.md` whenever a command, invariant, state schema, or backup/restore workflow changes.
- Sandbox lifecycle and restore tests (`tests/sandbox_*.rs`) must cover zero, one, and multiple managed records, rename/recreate, foreign-source preservation, and exact-instance safety.

## Implementation and Mac handoff workflow

- The Linux builder is authoritative. Build the Apple Silicon binary locally with:
  `cargo zigbuild --release --target aarch64-apple-darwin`.
- Before requesting Mac testing, run `cargo fmt --check`, `cargo test`, and the Apple Silicon cross-build. Record the binary path and SHA-256 in the handoff message.
- `docs/ods.md` ("Mac runtime validation") is the canonical handoff policy: the Mac is runtime-only, one focused request at a time, exact instance IDs as explicit parameters. Never ask the Mac operator to mutate the foreign source sandbox.

## Mac failure regressions

- Turn Mac runtime failures into scrubbed CI regressions; document host-only gaps explicitly.
- Process/argv/JSON bugs: `tests/real_adapter_smoke.rs`; multi-step flows: `tests/sandbox_*.rs` + the shared mock in `tests/common/mod.rs`.
- Write the failing test first. Never weaken assertions or make the mock unfaithful to pass.
