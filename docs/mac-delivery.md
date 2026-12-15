# Mac Delivery and Acceptance

ODS uses a runtime-only Mac delivery model. The Linux builder compiles and checksums the Apple
Silicon binary; the Mac transfers that binary and the reviewed source/profile checkout, then runs a
single acceptance gate.

## Artifacts

- Binary: `target/aarch64-apple-darwin/release/ods`
- SHA-256: `e4aa71e26d4a8203233fb5d7cd21b1fc127953d92c69b89e8122c1aa49991ff7`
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
./scripts/mac-gate.sh
```

The command emits one concise `PASS` or `FAIL` line and the path to its complete log. For the
documented delivery layout, it defaults `ODS` to `/tmp/ods` and `CHECKOUT` to the repository
containing `scripts/mac-gate.sh`; explicit inputs remain supported:

```zsh
ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" sh "$CHECKOUT/scripts/mac-gate.sh"
```

Plain shell variables are not visible to the script unless they are exported or supplied inline.
The defaults avoid that extra step for the normal operator flow. On failure after inducing drift,
the gate attempts one explicit reconciliation to restore the managed default before removing its
temporary work directory.

The gate validates the binary checksum, profile manifest digest, clean Git checkout, and exact
OpenShell version. It snapshots status, verification, sandbox, provider, policy, and ODS state;
proves the managed default is healthy; swaps the first two read-only policy entries in a temporary
policy; appends a harmless comment to `/sandbox/.tmux.conf`; proves verification fails closed;
reconciles; proves a second reconciliation executes zero commands; and compares the before/after
snapshots. It never selects, adopts, mutates, or deletes the foreign `tier1` instance
`4071fa3f-2a21-4108-8d50-d122eafac2c8`.

## Mac Runtime Constraints

The Mac never builds `ods` and never installs Rust, Cargo, Zig, `yq`, `jq`, or another development
dependency. The gate requires only standard macOS tools plus `git`, `ssh`/`scp`, `shasum`, and
OpenShell.
