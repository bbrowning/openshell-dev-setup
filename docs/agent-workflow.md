# Agent Workflow and Review Gate

## Objective

Ship a reliable, tested, and pleasant Mac daily-driver experience with review discipline and the
smallest possible operator burden.

## Operating mode

- Work in coherent vertical slices, not micro-milestones.
- Do not ask the Mac operator to run scattered commands.
- A real Mac request is valid only after:
  1. the implementation is complete,
  2. local unit and integration tests pass,
  3. clippy and formatting pass,
  4. the Apple Silicon release binary is built and checksummed,
  5. security, UX, reliability, and Mac-integration review is complete,
  6. a single acceptance command exists for the operator.
- The acceptance command must emit one concise `PASS` or `FAIL` result and preserve a complete log.
- Do not clean branch history until the daily-driver finish line is reached and the operator asks
  for it.

## Mac host constraints

The Mac is runtime-only. It has no development toolchain.

- Never ask the Mac operator to install Rust, Cargo, Zig, `yq`, `jq`, or any other development
  dependency.
- Do not ask the Mac to build `ods`.
- The Linux builder produces `target/aarch64-apple-darwin/release/ods`.
- The Mac receives:
  - a prebuilt Apple Silicon `ods` binary, normally by `scp` from the builder worktree, and
  - a profile/source checkout, normally by `git pull` over SSH from the builder's local Git
    filesystem.
- The Mac acceptance script must require only standard macOS tools, `git`, `ssh`/`scp`, `shasum`,
  and OpenShell.
- The script must accept the binary and checkout as explicit inputs, for example:
  - `ODS=/path/to/ods`
  - `CHECKOUT=/path/to/openshell-dev-setup`

## Artifact delivery

The builder must:

1. Run the full local validation suite.
2. Build and checksum the Apple Silicon release binary.
3. Commit the implementation and record the checksum in `docs/ods-implementation.md`.
4. Provide the Mac operator with one `scp`/`git pull` instruction and one acceptance command.

The operator must not be asked to interpret long intermediate output. The script should report the
final result and log path only.

Example operator flow:

```zsh
CHECKOUT=~/src/openshell-dev-setup
ODS=/tmp/ods

# Fetch the prebuilt binary from the builder worktree.
scp -p <builder-host>:/sandbox/.codex/worktrees/9857/openshell-dev-setup/target/aarch64-apple-darwin/release/ods "$ODS"

# Fetch or update the profile/source checkout from the builder's local Git filesystem.
git -C "$CHECKOUT" pull --ff-only <builder-git-url> m2.3-tier1-verification

# Run the current single acceptance command.
ODS="$ODS" CHECKOUT="$CHECKOUT" "$CHECKOUT/scripts/mac-migration-preflight-gate.sh"
```

The exact host and Git URL are operator-specific; the important invariant is that the Mac never
builds the binary or installs a development toolchain.

## Review gate

Before any Mac handoff, perform and record these reviews:

1. **Security**
   - exact-instance and occupancy safety,
   - fail-closed behavior,
   - secret handling,
   - path and symlink safety,
   - mutation boundaries,
   - foreign/default sandbox protection.
2. **UX**
   - required step count,
   - command discoverability,
   - output hierarchy,
   - actionable errors,
   - success and failure messaging.
3. **Reliability**
   - crash and partial-failure recovery,
   - idempotence,
   - atomic state writes,
   - stale lock behavior,
   - upgrade and rollback behavior.
4. **Mac integration**
   - OpenShell version compatibility,
   - VM-driver behavior,
   - no development dependencies,
   - deterministic artifact transfer,
   - one-command acceptance.

Record review results as:

- `Blocker`
- `Should fix before Mac testing`
- `Nice to have later`
- `Missing test or proof`

Do not hand off to the Mac while a blocker or should-fix finding remains.

## Definition of done

The daily-driver finish line is:

- one command checks the environment,
- one command reports drift,
- one command explicitly reconciles safe drift,
- one command proves the final state is healthy,
- the foreign `tier1` is never selected, adopted, or mutated,
- the Mac needs no development dependencies,
- the operator can transfer the binary and source with ordinary `scp`/`git pull`,
- all review gates pass.
