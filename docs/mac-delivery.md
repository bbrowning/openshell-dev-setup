# Mac Delivery and Acceptance

ODS uses a runtime-only Mac delivery model. The Linux builder compiles and checksums the Apple
Silicon binary; the Mac transfers that binary and the reviewed source/profile checkout, then runs a
single acceptance gate.

## Artifacts

- Binary: `target/aarch64-apple-darwin/release/ods`
- SHA-256: `3305483729b221e3b43254aefb53cbc49593909a4408c3f4b9151ef6498968d2`
- Branch: `m2.3-tier1-verification`
- Profile manifest digest:
  `1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545`
- Required OpenShell version: `0.1.11`

## Delivery Model

From an existing Mac checkout, replace `<builder-host>` with the SSH host name:

```zsh
ODS=/tmp/ods
CHECKOUT="$HOME/src/openshell-dev-setup"

scp -p <builder-host>:/sandbox/.codex/worktrees/9857/openshell-dev-setup/target/aarch64-apple-darwin/release/ods "$ODS"
git -C "$CHECKOUT" pull --ff-only <builder-host>:/sandbox/.codex/worktrees/9857/openshell-dev-setup m2.3-tier1-verification
```

The Git source is the same local worktree filesystem over SSH. The checkout must remain clean;
the gate rejects local modifications. Use `scp -p` so the reviewed binary arrives executable; the
read-only M5.2 gate never changes the delivered binary.

## One-Command Acceptance

```zsh
ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" \
  SOURCE_INSTANCE_ID=4071fa3f-2a21-4108-8d50-d122eafac2c8 \
  ./scripts/mac-quiesced-backup-gate.sh
```

The command emits one concise `PASS` or `FAIL` line and the path to its complete log. `ODS`,
`CHECKOUT`, and `SOURCE_INSTANCE_ID` must be supplied inline or exported.

The gate validates the binary checksum, profile manifest digest, clean Git checkout, and exact
OpenShell version. It captures gateway, sandbox, provider, base-policy, and effective-policy
snapshots; runs the exact-ID read-only migration preflight before and after backup; requires the
same preflight plan hash; runs only the exact-ID quiesced backup command; verifies the archive
without extraction; captures the same sandbox and policy snapshots again; and proves they are
unchanged. It intentionally does not compare the ODS state tree because the backup is the intended
host-side state change. It proves the exact foreign instance and `ods-tier1-default` each remain
present exactly once. The foreign instance is never selected by name, adopted, mutated, or deleted,
and the managed default is never made deletable.

Do not run `scripts/mac-gate.sh` for M5.3. That older M4.5 gate intentionally induces and
reconciles drift.

## Mac Runtime Constraints

The Mac never builds `ods` and never installs Rust, Cargo, Zig, `yq`, `jq`, or another development
dependency. The gate requires only standard macOS tools plus `git`, `ssh`/`scp`, `shasum`, and
OpenShell.
