# Agent Instructions

## Tier1 sandbox direction

- Read `docs/ods.md` and `docs/tier1-migration.md` before changing tier1 lifecycle, backup, or migration behavior.
- Treat `docs/ods.md` as the target model. The existing fixed `default`/`test` role implementation is legacy and must not be extended.
- Tier1 is not a singleton: support zero, one, or many managed tier1 sandboxes.
- A logical sandbox name is a mutable, human-friendly label. The exact gateway instance ID is the safety handle for every mutation.
- Never infer ownership from a name, physical-name prefix, role, or tier.
- Make backups target-independent; a backup binds to its exact source instance and archive checksum, not a destination sandbox.
- Never adopt, mutate, or delete a foreign sandbox through `ods`; foreign sources are read-only backup inputs.
- Do not add path-specific migration exceptions. Restore planning must be classification- and manifest-driven.
- Update the target design docs whenever a command, invariant, state schema, or migration workflow changes.
- New lifecycle and migration tests must cover zero, one, and multiple tier1 records, rename/recreate, foreign-source preservation, and exact-instance safety.

## Implementation and Mac handoff workflow

- The Linux builder is authoritative. Build the Apple Silicon binary locally with:
  `cargo zigbuild --release --target aarch64-apple-darwin`.
- Before requesting Mac testing, run `cargo fmt --check`, `cargo test`, and the Apple Silicon
  cross-build. Record the binary path and SHA-256 in the handoff message.
- The Mac is runtime-only. Never ask the Mac operator to install Rust, Cargo, Zig, or another
  development toolchain, and never ask the Mac to build `ods`.
- Send the Mac operator one focused test request at a time. Include the purpose, one concise command,
  the expected `PASS` or output, and the one artifact to return on failure.
- Do not send a wall of commands. If more than one Mac check is needed, stage them and wait for the
  previous result.
- Do not hardcode current sandbox instance IDs or physical names into reusable gates. Accept exact IDs
  as explicit parameters when a real-host test genuinely needs them.
- Never ask the Mac operator to mutate the foreign source sandbox during backup development.
