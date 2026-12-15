# Mac Delivery and Acceptance

ODS uses a runtime-only Mac delivery model. The Linux builder compiles and checksums the Apple
Silicon binary; the Mac transfers that binary and the reviewed source/profile checkout, then runs a
single acceptance gate.

## Artifacts

- Binary: `target/aarch64-apple-darwin/release/ods`
- SHA-256: `98758be22e134b996df34a43551b774d9cd7ea8a6a13b124b2a7f3f7f7d0bdd6`
- Branch: `m2.3-tier1-verification`
- Profile manifest digest:
  `1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545`
- Required OpenShell version: `0.1.11`

## Delivery Model

From an existing Mac checkout, replace `<builder-host>` with the SSH host name:

```zsh
ODS=/tmp/ods
CHECKOUT="$HOME/src/openshell-dev-setup"

scp <builder-host>:/sandbox/.codex/worktrees/9857/openshell-dev-setup/target/aarch64-apple-darwin/release/ods "$ODS"
git -C "$CHECKOUT" pull --ff-only <builder-host>:/sandbox/.codex/worktrees/9857/openshell-dev-setup m2.3-tier1-verification
```

The Git source is the same local worktree filesystem over SSH. The checkout must remain clean;
the gate rejects local modifications. `scp` may deliver the binary without the executable bit, so
the gate verifies the checksum first and then makes the already-validated file executable.

## One-Command Acceptance

```zsh
ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" ./scripts/mac-gate.sh
```

The command emits one concise `PASS` or `FAIL` line and the path to its complete log. `ODS` and
`CHECKOUT` must be supplied inline or exported. On failure after inducing drift, the gate attempts
one explicit reconciliation to restore the managed default before removing its temporary work
directory.

The gate validates the binary checksum, profile manifest digest, clean Git checkout, and exact
OpenShell version. It snapshots status, verification, sandbox, provider, policy, and ODS state;
proves the managed default is healthy; swaps the first two read-only policy entries in a temporary
policy; appends a harmless comment to `/sandbox/.tmux.conf`; proves verification fails closed;
reconciles; proves a second reconciliation executes zero commands; and compares the before/after
snapshots. Sandbox and provider comparisons use stable identity, name, phase, and semantic-policy
fields; OpenShell's intentionally changing resource and policy version counters remain in the
complete log but do not make a restored state fail. It never selects, adopts, mutates, or deletes
the foreign `tier1` instance
`4071fa3f-2a21-4108-8d50-d122eafac2c8`.

## Mac Runtime Constraints

The Mac never builds `ods` and never installs Rust, Cargo, Zig, `yq`, `jq`, or another development
dependency. The gate requires only standard macOS tools plus `git`, `ssh`/`scp`, `shasum`, and
OpenShell.
