# Historical M4.5 Kickoff Prompt

> **Completed:** M4.5 is implemented, all local validation passed, and the real-Mac one-command
> gate returned `PASS` on 2026-12-15. Do not restart this slice. Resume from
> `docs/ods-implementation.md` and `docs/ods.md`.

The prompt below is retained as historical context; do not use it as the current kickoff.

```text
Work in /sandbox/.codex/worktrees/9857/openshell-dev-setup on branch
m2.3-tier1-verification.

Start by reading:
1. docs/agent-workflow.md
2. docs/ods-implementation.md
3. docs/ods.md
4. git status --short --branch

Current checkpoint:
- HEAD is ca4d660, "Implement M4.4 explicit reconciliation".
- M4.4 is implemented and locally validated.
- The M4.4 real-Mac positive gate is still pending.
- The Mac host has no development dependencies.
- The Mac receives a prebuilt Apple Silicon binary from this worktree by scp and a source/profile
  checkout by git pull over SSH from this worktree's local Git filesystem.

Goal for this vertical slice:
Implement M4.5, "Mac acceptance automation and daily-driver UX".

Required deliverables:
1. Add scripts/mac-gate.sh.
   - It must run on macOS with no development dependencies.
   - It must accept ODS=<binary-path> and CHECKOUT=<profile-path>.
   - It must produce one concise PASS/FAIL result and one complete log.
   - It must validate the binary checksum, profile manifest, and OpenShell compatibility.
   - It must snapshot the before state and prove the managed default is healthy.
   - It must create only safe, reversible drift:
       a. swap the first two filesystem_policy.read_only entries in a temporary copy of
          policies/tier1.yaml, lint it, and apply it to ods-tier1-default;
       b. append a harmless comment to /sandbox/.tmux.conf in the managed default.
   - It must prove verify fails closed on the induced drift.
   - It must run reconcile and prove the result is healthy.
   - It must run reconcile again and prove it is idempotent.
   - It must compare before/after status and prove the foreign tier1 instance
      4071fa3f-2a21-4108-8d50-d122eafac2c8 remains foreign, named tier1, and untouched.
   - It must clean up temporary files and leave the managed sandbox healthy.

2. Add docs/mac-delivery.md.
   - Document the exact scp and git-pull model.
   - Document that the Mac never builds or installs development dependencies.
   - Document the required binary checksum and one-command gate.

3. Improve the daily-driver UX.
   - Make status/verify/reconcile output concise and actionable.
   - Put the most important result first.
   - Provide a clear next action for healthy, drifted, incomplete, and unauditable states.
   - Do not remove detailed checks, but separate summary from detail.

4. Complete the review gate.
   - Perform security, UX, reliability, and Mac-integration reviews before handoff.
   - Record findings and their resolution in docs/ods-implementation.md.
   - Do not hand off with a blocker or should-fix finding open.

5. Update docs/ods-implementation.md.
   - Add M4.5 as the next milestone.
   - Record the deliverables, acceptance criteria, review results, validation commands, and binary
     checksum.
   - Keep M4.4 as "In review" until the real Mac gate passes.

6. Validate locally before committing.
   - cargo fmt --check
   - cargo clippy --all-targets -- -D warnings
   - cargo test --all-targets
   - git diff --check
   - cargo zigbuild --release --target aarch64-apple-darwin

7. Commit locally.
   - Use a logical commit message such as "Implement M4.5 Mac gate and daily-driver UX".
   - Do not push.
   - Do not clean branch history.
   - Do not ask the Mac operator to run more than one acceptance command.

Safety invariants:
- Never select, adopt, mutate, or delete the foreign tier1.
- Never make default deletable.
- Never add host bind mounts.
- Never ask the Mac operator to install development dependencies.
- Preserve exact-instance and fail-closed behavior.
- If a blocker appears, stop, document it, and return the smallest safe next action.
```
