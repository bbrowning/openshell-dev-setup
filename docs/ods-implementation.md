# `ods` Implementation Tracker

> **Status: implementation started — M0.1–M1.3 complete.**
> This file is the durable handoff record for `ods`. A future session should be able to resume from this file, `docs/ods.md`, and the Git history without relying on chat context.

## 1. Decisions

### D-001: Use Rust

`ods` will be a Rust CLI.

Rationale:

- The OpenShell CLI is Rust and uses typed command definitions.
- `ods` needs strict deserialization, canonical hashing, atomic state writes, and host-local locking; these are poor fits for a shell implementation.
- Rust makes the command plan an enumerated type rather than a shell string.
- A single host binary avoids language-runtime installation on macOS.

Required dependency posture:

- Prefer small, well-maintained crates.
- Commit `Cargo.lock`.
- Treat YAML as untrusted input and reject unknown fields.
- Do not add an HTTP server, daemon, or arbitrary command runner.

### D-002: Start read-only and mock-first

The first executable milestone must not create, adopt, delete, stop, or modify a sandbox. It will validate the manifest, render a typed plan, and support `status` through a mock OpenShell adapter.

Only after read-only behavior passes unit and host smoke tests will creation work begin.

### D-003: One milestone per review

Each implementation iteration should:

1. Read this tracker and `docs/ods.md`.
2. Implement exactly one numbered milestone.
3. Add focused tests for that milestone.
4. Update the progress ledger in the same commit.
5. Leave the next unambiguous next action.

Do not mix create, resume, verify, adoption, and deletion in one milestone.

## 2. Evidence Base

The initial source review used upstream OpenShell commit `d8707611f8b611f9af376b3cd557d0cbbe03493e`. It confirmed:

- `openshell sandbox list` accepts JSON output.
- `openshell sandbox provider list <sandbox>` accepts JSON output.
- deletion is name-based in the upstream CLI, which is why `ods` must enforce host-state and exact-ID cross-checks itself.
- CLI output is a presentation boundary, so `ods` must pin the installed OpenShell version and validate output shape before trusting it.

The installed host CLI version, not the upstream review commit, is the implementation compatibility target. It must be pinned in `ods.lock.yaml`.

## 3. Milestones

### M0.1 — Rust scaffold

Deliver:

- Cargo workspace or single package for `ods`.
- `fmt`, `clippy`, and `test` commands.
- A CLI skeleton with no mutating subcommands implemented.

Acceptance:

- `cargo fmt --check`.
- `cargo clippy --all-targets -- -D warnings`.
- `cargo test`.

### M0.2 — Manifest contract

Deliver:

- `ods.lock.yaml` schema.
- Unknown-field rejection.
- Immutable image digest validation.
- Fixed `default` and `test` role validation.
- Policy semantic hash.
- Guest and provider profile hash validation.

Acceptance:

- Valid fixture parses.
- Unknown fields, mutable tags, relative paths, absolute host paths, symlinks, secret-shaped values, duplicate roles, and oversized strings fail closed.
- Hashes are canonical and stable across key ordering.

### M0.3 — Host-state contract

Deliver:

- Host-state schema under `~/.local/state/ods/`.
- `0700` directory handling.
- Atomic writes.
- Host-local exclusive mutation lock.
- Provenance values `ods-created` and `adopted-as-is`.

Acceptance:

- Crash injection leaves either the old or new complete state.
- A second mutation attempt fails or blocks through the documented lock behavior.
- Read-only commands never write state.

### M1.1 — Typed plan renderer

Deliver:

- `ods t1 plan [--role default|test]`.
- Enumerated typed command objects.
- Canonical plan hash.
- Human-readable preview without shell interpolation.

Acceptance:

- Plans are deterministic and role-specific.
- Unknown commands cannot be represented.
- Plan tests compare typed structures and rendered `argv`, never a shell string.

### M1.2 — Mock status preflight

Deliver:

- `ods status`.
- Mock OpenShell adapter.
- Installed CLI version check.
- Gateway reachability check.
- Provider presence and identity checks.
- Foreign/managed/default/test classification.

Acceptance:

- No mock command mutates state.
- Same-name/different-profile provider fixtures fail closed.
- A pre-`ods` sandbox is reported foreign.
- The current tier1 fixture cannot be selected by test-role logic.

### M1.3 — Read-only host smoke gate

Deliver:

- Host instructions and fixture-driven checks for the real installed CLI.
- A real OpenShell adapter for the pinned installed CLI version.

Implementation notes:

- The manifest now pins OpenShell `0.1.11`, the version installed on the Mac host.
- The adapter uses only read-only JSON commands and rejects malformed output, duplicate IDs or names, non-default workspaces, and repeated pagination tokens.
- OpenShell `0.1.11` does not expose sandbox image digests or provider endpoint/config values. Real provider checks are explicitly limited to name and type; managed image checks fail closed when the digest is unavailable.
- The first host run found a manifest typo: the Anthropic provider type is `llm-selfhosted-anthropic`, matching its profile ID, not `llm-anthropic`. Manifest validation now rejects a provider type that differs from its profile ID.

Acceptance:

- `ods status` performs no mutation.
- `ods t1 plan --role test` performs no mutation.
- The existing tier1 remains present and unchanged.

Host verification record (2026-12-14):

- Passed on the Mac host with OpenShell `0.1.11`.
- `ods status` exited `0` and reported the existing tier1 as foreign.
- `ods t1 plan --role test` exited `0`; rendered plan hash `sha256:4cc0730463c12c2aa2018a2c605244e1fb7260158085f1105cff204aaf87add6`.
- Sandbox, attached-provider, and host-state snapshots were byte-for-byte unchanged before and after both commands.

### Gate G1 — Start creation only after M1

Do not begin M2 until all M0 and M1 acceptance criteria pass on the host.
Gate G1 also requires an explicit reviewed resolution of the OpenShell `0.1.11` image-digest and provider-identity metadata gap; limited identity is acceptable only for read-only status.

### M2.1 — Creation journal

Deliver:

- Transaction phases for `t1 create`.
- Crash resume state.
- Exact role occupancy checks.

### M2.2 — Create and resume

Deliver:

- `ods t1 create --role test`.
- `ods t1 resume --role test`.
- Mock integration tests for every phase boundary.

### M2.3 — Verify

Deliver:

- `ods t1 verify --role test`.
- Image, policy, provider, guest, and adapter drift classification.

### M2.4 — Optional default adoption

Deliver:

- `ods t1 adopt --role default --instance <exact-id>`.
- Metadata-only provenance.
- Refusal when the role is occupied.

### Gate G2 — Deletion only after M2

Do not implement deletion until `test` create, resume, and verify pass against the real gateway and the existing tier1 remains untouched.

### M3.1 — Exact-ID test deletion

Deliver:

- `ods t1 delete --role test --instance <exact-id>`.
- Cross-check of host state, gateway ID, role, provenance, manifest, plan, providers, and creation metadata.
- Typed exact-ID confirmation.

Acceptance:

- `default`, adopted, foreign, missing, ambiguous, and mismatched-ID fixtures all fail closed.
- No prefix, wildcard, or `--all` selector exists.

## 4. Progress Ledger

| Milestone | State | Commit | Validation | Next action |
| --- | --- | --- | --- | --- |
| Design | Complete | `7afe3f6` | `git diff --check` | Resolve implementation language and tracker |
| Tracker | Complete | This commit | `git diff --check` | Start M0.1 |
| M0.1 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test` | Define manifest schema |
| M0.2 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test` | Define host-state schema |
| M0.3 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test` | Render typed plan |
| M1.1 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test` | Implement mock status |
| M1.2 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test`; `git diff --check` | Run read-only host gate |
| M1.3 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test`; `git diff --check`; Mac M1.3 gate `PASS` | Resolve Gate G1 metadata decision |
| M2 | Blocked by Gate G1 | — | — | Do not implement yet |
| M3 | Blocked by Gate G2 | — | — | Do not implement yet |

## 5. Session Reset Protocol

A fresh session should begin with:

1. `git status --short --branch`.
2. Read this file.
3. Read `docs/ods.md`.
4. Find the first `In progress` or `Not started` milestone that is not blocked by a gate.
5. Implement only that milestone.
6. Run the milestone’s acceptance commands.
7. Update this ledger and commit.

The ledger must always answer:

- What is complete?
- What is blocked and by which gate?
- What exact command was validated?
- What is the next action?

## 6. Safety Invariants

- Never use the current tier1 as a test target.
- Never add host bind mounts.
- Never pass operator-supplied commands, environment variables, paths, policies, providers, or image refs.
- Never infer ownership from physical sandbox names.
- Never expose credentials to `ods`.
- Never make `default` deletable.
- Never implement tier2 before tier1 is stable.

When in doubt, fail closed and leave the existing tier1 untouched.
