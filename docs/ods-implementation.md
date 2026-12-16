# `ods` Implementation Tracker

> **Status: M5.6 complete; migration execution remains unimplemented and requires separate review.**
> This file is the durable handoff record for `ods`. A future session should be able to resume from this file, `docs/ods.md`, and the Git history without relying on chat context.

## 0. Context-Reset Handoff

**Current checkpoint (2026-12-16):**

- This worktree uses the named branch `m2.3-tier1-verification`. Do not reset or checkout another ref without preserving its commits.
- Next action: await explicit review and authorization for migration execution. Preserve the
  accepted M5.3 backup, foreign source instance
  `4071fa3f-2a21-4108-8d50-d122eafac2c8`, managed default target
  `dfbfc9dd-6aa1-48aa-97fa-81ea19747404`, and verified archive checksum
  `sha256:408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d`;
  never restore, migrate, adopt, mutate, or delete either sandbox without a separately reviewed
  milestone.
- M0.1–M1.5 are complete and committed in this checkpoint, including the Mac VM image-identity verifier.
- Gate G1 passed on the Mac host with OpenShell `0.1.11`.
- The existing `tier1` remains present, foreign to ODS, and image-drifted because it was created from mutable `latest`; do not mutate or adopt it during create/resume milestones.
- The first Mac M2 attempt reached `Verifying`, but guest uploads were directories instead of regular files. OpenShell's default git-filtered upload path uses directory placement; all tracked guest uploads now use `--no-git-ignore` to force exact single-file placement. This derived argv change preserves the existing reviewed plan hash.
- The Mac M2 retry created `ods-tier1-test`, verified all image, provider, policy, guest-file, adapter, and tool checks as healthy, and completed host state. The reported `resume` error occurred only after verification; resume is intentionally limited to incomplete transactions and now reports explicit completed-transaction guidance.
- The current Apple Silicon release binary is `target/aarch64-apple-darwin/release/ods` with SHA-256
  `f67569c56b625e02444d78c1d8b843e35e8b7208e5a9ae596ed2bdaa3f150b0e`. The M5.6
  `cargo zigbuild --release --target
  aarch64-apple-darwin` cross-build completed; the linker emitted the known non-fatal warning
  because this Linux builder has no macOS SDK.
- The Mac M3.1 gate deleted the exact managed `ods-tier1-test` instance, removed ODS journal and host state after the gateway confirmed absence, and left the existing foreign `tier1` untouched. The name-as-instance-ID mistake now returns a delete-specific error that points to `ods status` for the exact managed/test ID.
- The Mac M4.3 gate created, resumed, and verified the managed default `ods-tier1-default`; final
  status was healthy and the existing foreign `tier1` remained unchanged.
- The Mac M4.5 gate returned `PASS` with OpenShell `0.1.11`. It proved baseline health, fail-closed
  drift detection, explicit reconciliation repair, zero-command idempotence, stable-state
  restoration, and preservation of the foreign `tier1`.
- M5.1 adds `ods t1 migration-preflight --instance <exact-foreign-instance-id>`. It resolves the
  exact managed default from ODS state, performs two complete source and target inventory passes,
  excludes credentials and Tier1-managed paths before checksumming, classifies eligible content,
  reports destination collisions, and emits a zero-command canonical dry-run plan.
- M5.2 adds `scripts/mac-migration-preflight-gate.sh`, the strict one-command Mac read-only
  acceptance gate. It does not run the older drift-inducing M4.5 `scripts/mac-gate.sh`.
- M5.3 adds `ods t1 backup --instance <exact-foreign-instance-id>`. It creates and verifies a
  quiesced host-side archive at the fixed root
  `$HOME/.local/state/ods/backups/tier1`, uses `/sandbox` as the only allowlisted guest source root,
  records file and archive checksums, records but never archives source symlinks, and fails closed
  on special files, credential-shaped content, archive symlinks, quiescence drift, corrupt archives,
  and incomplete published state.
- M5.3 also adds `scripts/mac-quiesced-backup-gate.sh`. It requires explicit `ODS`, `CHECKOUT`, and
  exact `SOURCE_INSTANCE_ID` inputs, verifies the reviewed binary/profile, requires identical
  before/after migration-preflight hashes, verifies the archive without extraction, and proves both
  sandboxes and their policies unchanged. It does not run `scripts/mac-gate.sh`.
- M5.4 adds `ods t1 migration-plan --instance <exact-foreign-instance-id> --backup-sha256
  <sha256:accepted-archive-checksum>`. It validates the accepted M5.3 backup without extraction,
  inventories only the managed target, reports collisions as blocking, and emits a canonical typed
  zero-execution plan with exact future commands. It does not read or inventory the live foreign
  source and therefore does not assume that the source is quiescent.
- The live M5.4 command correctly failed closed because the managed target contained
  `/sandbox/.cargo/bin/cargo`. M5.5 adds read-only managed-target symlink eligibility and
  remediation planning with closed reviewed managed-toolchain families: Rustup proxies, Mise
  installations and shims, and the Codex and Claude launchers. Unsafe, unknown, external, special,
  duplicate, incomplete, and oversized target state fails closed. Read-only Mac retries exposed the
  Mise-managed `ast-grep` version alias and tracked-config link, prompting the family-based
  corrections in this changeset.
- Operator review reset the migration direction after M5.5. The current planner's occupied-target
  overlay semantics, exact old-target binding, old-manifest/creation-plan binding, generated-toolchain
  collision reporting, and unbounded human collision dump are not the desired migration workflow.
  Do not add more path-specific exceptions. M5.6 must plan target-agnostic user-state migration into
  a current, complete managed target while letting the current base image, reviewed manifest,
  policies, providers, ODS-managed files, and generated tool state remain target-authoritative.
- M5.6 now emits the required schema-v3 classified plan. It binds backup acceptance to the exact
  source ID and archive checksum, retains historical target/profile fields as provenance, validates
  the current managed default against the current reviewed state, selects only `user_created`
  records for a future restore, classifies overlap content, bounds human output, and executes zero
  commands. The accepted source, target, and backup identities above remain unchanged.
- The Mac M5.2 migration-preflight gate returned `PASS` with OpenShell `0.1.11`. It verified the
  reviewed binary and profile, emitted a zero-command dry-run plan, and proved all gateway,
  sandbox, provider, policy, and ODS-state snapshots unchanged.
- The first Mac M5.2 attempt failed because OpenShell `0.1.11` interprets `sandbox exec -n` as a
  physical-name selector. The adapter now resolves the exact ID to its unique gateway name, rechecks
  the exact identity after each guest command, and preserves OpenShell stderr in failure output.
- The second Mac M5.2 attempt reached the guest but failed while parsing inventory. OpenShell's
  automation guidance requires `--no-login-shell`; the inventory commands now also pass `--no-tty`
  so startup files and PTY behavior cannot alter the NUL-delimited output.
- The third Mac M5.2 attempt parsed a well-formed 166,956-record inventory but exceeded the original
  arbitrary 100,000-record cap. The reviewed cap is now 250,000 records, and size failures are
  distinct from malformed-record failures.
- The fourth Mac M5.2 attempt found a normal Cargo hard-linked build artifact. Hard-linked regular
  files are now valid inventory entries and are checksummed as distinct logical paths; zero
  hard-link counts and unsafe file types still fail closed.
- The fifth and sixth Mac M5.2 attempts found normal package-manager symlinks. The inventory now
  records each symlink target exactly, accepts internal, external, and escaping targets, and
  rejects empty or unsafe targets without following any link.
- The seventh Mac M5.2 attempt found a bind-mounted regular `.bash_history` file. Only differing
  directory device IDs are nested mounts; bind-mounted regular files and symlinks remain fully
  inventoryable.
- The eighth Mac M5.2 attempt was interrupted after roughly 20 minutes because checksum batches of
  64 paths produced thousands of OpenShell guest executions. Checksumming now uses one streamed
  `find | xargs sha256sum` guest execution per inventory pass, keeping total OpenShell calls to
  about two dozen.
- The ninth Mac M5.2 attempt returned `PASS` with the streamed checksum binary and unchanged
  before/after snapshots.
- The Mac M5.3 quiesced-backup gate returned `PASS` on 2026-12-16 with OpenShell `0.1.11`. It
  verified archive SHA-256 `408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d`,
  proved identical before/after migration-preflight hashes, and preserved both sandboxes and their
  policies. The source was selected only by its exact gateway instance ID.
- Do not adopt either sandbox. Never target the existing foreign `tier1`.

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
- OpenShell 0.1.11 provider profiles are credential-injection definitions, not sandbox desired-state
  templates. Its gateway configuration has a mutable default image, while `sandbox create` accepts
  immediate arguments. No existing OpenShell mechanism combines an immutable image digest, policy
  variant, provider identities, guest files, tools, role state, and deletion policy into an
  installable profile; ODS therefore orchestrates OpenShell without duplicating it.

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
Gate G1 now uses the M1.5 Mac VM driver-state compatibility verifier. Provider identity is resolved
through the read-only `profile describe` API, and image identity is verified through the exact
per-sandbox host-side driver files. Both must pass the Mac host gate before M2 starts.
Gate G1 passed on 2026-12-14.

OpenShell `0.1.11` research findings:

- The gateway's public `GetSandbox` response contains the requested `spec.template.image`, but `sandbox get -o json` omits the `spec` field.
- The VM driver pins registry tags to the top-level manifest/index digest, but discards the selected platform-manifest digest after pulling it.
- VM cache events expose `image_ref` and `image_identity`; the latter is a cache/resource identity, not a stable OCI index or platform digest.
- `WatchSandbox` copies event metadata through a public, authenticated path, but events are best-effort and cannot serve as durable creation verification.
- No existing CLI or API path exposes the raw resolved index/platform digests.
- Every VM boot writes `<state_dir>/sandboxes/<sandbox-id>/image-reference` and `image-identity`
  under the configured per-sandbox state directory. The identity is a one-way wrapper over the
  ASCII index digest and also binds the driver version and image account.
- The upstream-safe fix is separate persisted public status fields for requested image, resolved index digest, and selected platform digest.

Gate G1 therefore permits only the M1.5 compatibility verifier for the exact supported Mac host.
It does not use events, guest markers, or the mutable gateway `default_image` as trust inputs. The
upstream public metadata request remains open.

Context-reset handoff for the targeted image-identity question:

- Requested/default image flow: `crates/openshell-server/src/grpc/sandbox.rs` (`handle_create_sandbox_inner` around line 563 and `sandbox_spec_from_workload_template` around line 985), then `crates/openshell-server/src/compute/mod.rs` around line 7888.
- VM image selection: `crates/openshell-driver-vm/src/driver.rs` (`requested_sandbox_image` around line 6710, `resolved_sandbox_image` around line 3707, and rootfs-tar precedence around line 3528).
- Registry pinning: `pin_registry_reference` around `driver.rs:6003` stores the top-level manifest/index digest; `pull_image_manifest` around `driver.rs:4421` returns the selected platform digest but the VM driver currently discards it (`registry_cache_tests.rs:389`).
- `image_identity` is a cache/resource identity, not an OCI digest: `bootstrap_image_cache_identity` around `driver.rs:7284` and `prepared_image_cache_identity` around `driver.rs:7302` mix source identity with cache layout, OpenShell version, guest runtime, and configured account.
- Public read paths: `proto/openshell.proto` around lines 1200 and 1354 exposes the full `Sandbox` including `spec.template.image`; CLI `sandbox_to_json` in `crates/openshell-cli/src/run.rs` around line 3554 omits `spec`; `WatchSandbox` event metadata is copied through `crates/openshell-server/src/compute/mod.rs` around line 8764.
- Supported compatibility identity:
  `sandbox-prepared-rootfs-ext4-umoci-v4:openshell-<VERSION>:<ACCOUNT>:<sha256("sha256:<digest-hex>")>`.
  The hash input includes the ASCII `sha256:` prefix.
- Safe upstream design: persist and expose requested image, resolved OCI index digest, and selected platform digest separately.

### M1.4 — Full provider identity verification

Deliver:

- A strict typed model of the non-secret provider profile exposed by OpenShell `0.1.11`.
- Real adapter verification through `openshell profile describe <profile> -o json`.
- Mismatch reporting by field category without exposing endpoint values.
- A prebuilt macOS host-gate script that requires no Rust toolchain on the Mac.

Implementation notes:

- The expected profile is rendered from the repository template with host-local substitutions.
- `resource_version` is parsed but excluded from semantic identity.
- `source` and `scope` are parsed but excluded from semantic identity because they describe runtime profile resolution, not the authored profile contract.
- Provider instances continue to be matched by instance name and profile type; gateway instance IDs are not treated as profile IDs.
- Status invokes only the read-only `profile describe` command and never prints an endpoint value.

Acceptance:

- Same-name/different-profile fixtures fail closed.
- Real-adapter fixture tests require all three profiles to match their rendered repository definitions.
- The internal LLM host does not appear in status output.
- Mac host verification is required before M1.4 is marked complete.

Host verification record (2026-12-14, first attempt):

- Failed closed with no mutation; sandbox, provider-profile, and host-state snapshots were unchanged.
- The two self-hosted LLM profiles verified. GitHub failed only because its matching profile resolved from a static source/scope rather than a user/workspace source/scope.
- M1.4 was revised to compare authored semantic profile content and exclude resolution metadata. A second Mac host run is required.

Host verification record (2026-12-14, second attempt):

- Passed on the Mac host with OpenShell `0.1.11`.
- `ods status` and `ods t1 plan --role test` both exited `0`.
- All three provider profiles reported full identity verification.
- The existing tier1 remained foreign and attached providers were unchanged.
- Sandbox/gateway, provider-profile, and host-state snapshots were byte-for-byte unchanged.
- Manifest digest: `sha256:329fbe6a5db13f6c775423e575b5dcc417d11fb2843051f7b00b9ca5353a7364`.
- Test plan hash: `sha256:4cc0730463c12c2aa2018a2c605244e1fb7260158085f1105cff204aaf87add6`.

### M1.5 — Mac VM image-identity verification

Deliver:

- Host-local VM configuration with an exact `state_dir` and supported `image-account`.
- Read-only reads of the per-sandbox `image-reference` and `image-identity` files for managed
  sandboxes in OpenShell's `Ready` phase only.
- Exact comparison of the requested image reference against the digest-pinned manifest reference.
- Exact comparison of the complete prepared-rootfs identity wrapper against a recomputed value.
- Fail-closed handling for missing, malformed, symlinked, oversized, or unsafe state.
- A separate host-state check for the recorded resolved index digest.

Implementation notes:

- Foreign sandboxes are not inspected through VM driver state.
- The verifier does not reverse the identity wrapper or infer a digest from it.
- A managed sandbox outside the `Ready` phase is unauditable for current-boot identity; its
  last-boot files are not treated as proof.
- The gateway's mutable `default_image` is not used for provenance; the plan's explicit
  digest-pinned `--from` reference is authoritative.
- The identity binds the pinned top-level index digest, OpenShell version, and image account, but
  not the selected platform-manifest digest.
- Optional `debugfs` inspection of the cached rootfs marker is deferred; it is not required for
  Gate G1 and cache-path sanitization is not part of the first verifier.

Acceptance:

- Unit and fixture tests cover exact match, identity drift, missing state, non-ready sandboxes,
  real-file reads, symlink rejection, invalid host configuration, and ambiguous OpenShell versions.
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and
  `git diff --check` pass.
- A Mac host gate confirms that a digest-pinned managed sandbox passes the image checks with
  snapshots unchanged.

Host verification record (2026-12-14, first attempt):

- Failed closed with no sandbox, gateway, VM-metadata, or ODS-state mutation.
- OpenShell was `0.1.11`, the existing `tier1` was in phase `Ready`, and all three provider profile
  identities verified.
- The live VM requested `ghcr.io/bbrowning/openshell-dev-base:latest`, not the manifest's
  digest-pinned reference.
- The live identity was
  `sandbox-prepared-rootfs-ext4-umoci-v4:openshell-0.1.11:image-account:2962bf6b84d0812e14dc260455347146589846c687f1d51ac83a900af10fa5a8`,
  not the expected identity for manifest digest
  `sha256:42ea2d10bbab1fb0d74fe2ef1fbf8ad499efb06e723723095be109f14a1de79d`.
- The synthetic provider-identity mismatch was expected because the gate staged an empty provider
  identity list; it does not affect the image-drift conclusion.
- This proves drift detection on the real host but does not pass Gate G1. The existing `tier1`
  cannot be adopted as manifest-compliant.
- Next action: create a disposable `ods-tier1-test` fixture from the manifest's digest-pinned image
  and run the positive M1.5 gate with `ODS_M15_SANDBOX=ods-tier1-test` and
  `ODS_M15_ROLE=test`.

Host verification record (2026-12-14, positive gate):

- Passed on the Mac host with OpenShell `0.1.11`.
- The disposable `ods-tier1-test` sandbox was in phase `Ready`.
- The live image reference exactly matched the manifest's digest-pinned reference:
  `ghcr.io/bbrowning/openshell-dev-base@sha256:42ea2d10bbab1fb0d74fe2ef1fbf8ad499efb06e723723095be109f14a1de79d`.
- The live VM identity exactly matched
  `sandbox-prepared-rootfs-ext4-umoci-v4:openshell-0.1.11:image-account:3dcb9d3e465ad04f4cc7887276bb1aa744bf31811628cbcfa31643d64450b4c5`.
- `vm-sandbox-ready`, `vm-image-reference`, `vm-image-identity`, and
  `host-state-image-digest` all passed.
- Gateway, VM-metadata, and ODS-state snapshots remained unchanged.
- The synthetic provider-identity and attached-provider mismatches were expected because this was
  a metadata-only positive image gate, not an ODS-created transaction.
- The existing `tier1` remained foreign and was not inspected through VM driver state.

### M2.1 — Creation journal

Deliver:

- Transaction phases for `t1 create`.
- Crash resume state.
- Exact role occupancy checks.

Scope and acceptance:

- Model the transaction as a strict, versioned journal with atomic writes and crash-injection tests.
- Map every typed plan command to exactly one journal phase and command index.
- Resume must select only the first incomplete phase and reject gaps, duplicate completions, plan-hash changes, and manifest changes.
- Occupancy checks must distinguish managed/default, managed/test, foreign, absent, duplicate-name, duplicate-ID, and wrong-role states.
- A foreign sandbox with the planned physical name must prevent create, but must never be selected or mutated.
- M2.1 must not execute OpenShell commands, create a sandbox, resume a sandbox, or expose mutating CLI subcommands.
- Required validation: `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`.

### M2.2 — Create and resume

Deliver:

- `ods t1 create --role test`.
- `ods t1 resume --role test`.
- Mock integration tests for every phase boundary.

Implementation notes:

- Create and resume are restricted to the fixed `test` role and execute the reviewed typed plan through the M2.1 journal.
- One host-local transaction lock covers preflight, command execution, journal updates, and host-state writes for the duration of a create or resume attempt.
- Resume validates the current manifest and plan hash, revalidates the exact journal instance ID through the occupancy model, and reruns only the first incomplete command.
- The crash window after recording the sandbox ID but before completing the sandbox-create journal entry resumes without rerunning create.
- Host state records `ods-created` test metadata and advances with journal phases, but stops at `Verifying`. M2.2 does not claim verification or `Complete`.
- The real sandbox-create command requests JSON and validates the returned instance ID before occupancy accepts it. Later sandbox commands still use the reviewed plan's physical name after an exact-ID/name occupancy check.
- Mock integration tests cover entry into every phase boundary: `RecordedPlan`, `Preflight`, `Creating`, `Uploading`, `Installing`, `AttachingProviders`, and `Verifying`.
- No real-gateway create was run for M2.2. The existing foreign `tier1` was not inspected or mutated during this implementation.

### M2.3 — Verify

Deliver:

- `ods t1 verify --role test`.
- Image, policy, provider, guest, and adapter drift classification.

Implementation notes:

- Verification is restricted to the fixed `test` role and requires an exact `ods-created` host-state role, a valid creation journal, and exact managed/test occupancy.
- Existing status logic supplies the host-side VM image identity, provider profile identities, host-state manifest/plan binding, and attached-provider set.
- New read-only OpenShell commands fetch the base policy, effective policy, guest file hashes and modes, and `mise ls --json` tool state. No policy or guest state is repaired.
- Policy verification requests `policy get --base -o json` and `policy get --full -o json`, then extracts the JSON `policy` object and renders it as YAML for semantic comparison. The effective-policy command requires `--full`; the default command is metadata-only.
- The base policy is compared by canonical semantic hash. The effective policy is parsed for missing or unknown network-policy layers after the exact base and expected reserved `_provider_*` provider layers are established. A provider mapping key and matching rule name are one layer, not duplicates.
- Every managed guest file, including the pinned scrub adapter, is compared by exact hash and mode. Guest hashes are reported but are not used as image/provider trust evidence.
- Mise tools are checked for installation, active state, and requested version; the report also records the exact installed version. `latest` remains an explicit manifest choice rather than being silently treated as a pin.
- Results are classified as `healthy`, `drifted`, `incomplete`, or `unauditable`. Only a healthy result advances host state from `Verifying` to `Complete`; unhealthy results leave it unchanged and exit nonzero.
- Calling resume after successful verification fails closed with explicit completed-transaction guidance and does not mutate host state or execute plan commands.
- Lifecycle preflight skips the entire provider render/lint/import/create setup chain for providers already present with verified identity, while marking their journal commands complete. Missing providers still run the reviewed setup commands and deterministically render any host-substituted profile; conflicting providers fail closed without mutation.
- The real executor treats a reviewed argv's leading `openshell` token as the planned program, then invokes the configured OpenShell executable with the remaining arguments; it does not duplicate the program.
- All guest-file uploads use `--no-git-ignore` so OpenShell applies exact single-file semantics rather than filtered file-list directory placement. The rendered `.llm.env` source is also intentionally gitignored. These derived argv changes do not alter the reviewed plan hash or existing journal.
- Mock integration tests cover healthy completion and repeat verification, image drift, base-policy drift, unknown effective-policy layers, provider attachment drift, guest adapter drift, tool drift, missing journal state, and wrong exact-ID occupancy.
- Additional create/resume coverage proves verified provider setup is skipped safely, missing provider setup is executed, and every phase boundary still resumes without rerunning sandbox creation.
- No real-gateway M2 gate has run yet. The existing foreign `tier1` was not targeted or mutated.

Mac M2 positive gate protocol:

The Mac never runs a dev build or `cargo run`. Cross-build the current commit for Apple Silicon with `cargo zigbuild --release --target aarch64-apple-darwin`, then `scp` the release binary to the Mac.

1. Build the current commit and save a global sandbox-list snapshot. Do not run a command that names the existing `tier1`.
2. Run `ods t1 create --role test`.
3. Run `ods t1 resume --role test`; with all creation commands complete, it should report that the transaction remains at `Verifying` without executing sandbox commands.
4. Run `ods t1 verify --role test`; it must report `Status: healthy`.
5. Save a second global sandbox-list snapshot and the resulting host state. The first snapshot may contain only the existing foreign `tier1`; the second must additionally contain the exact `ods-tier1-test` instance, and the existing `tier1` record must remain unchanged.
6. Do not delete or adopt either sandbox during this gate. Report the complete command output to ODS development if any step fails.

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

Implementation notes:

- Deletion is restricted to a complete, verified `ods-created` test role. It cross-checks the typed requested ID against host state, the creation journal, and gateway metadata, including creation time, manifest digest, creation plan hash, provider identities, exact ID/name/phase, and attached-provider set.
- The fixed deletion plan contains only sync, stop, and delete operations. The executor revalidates exact ID, physical name, provider set, and phase immediately before and after each operation; upstream name-based commands are never used without those exact-ID checks.
- Mock tests cover successful deletion, the required default, adopted, foreign, missing, ambiguous, and mismatched-ID failures, plus manifest, plan, provider, creation-time, attachment, and wildcard failures. Every negative case asserts that no deletion command runs.
- ODS journal and host-state files are removed only after the gateway confirms the exact ID is absent.
- Passing a physical name as `--instance` fails closed with a delete-specific hint to run `ods status` and use the exact managed/test instance ID.

### M4.1 — Named policy variants

Deliver:

- A named, strict `policy_variants` catalog in `ods.lock.yaml`.
- Per-role policy selection through either an inline policy or a named variant.
- Plan preview and canonical plan-hash binding for the selected variant name.

Acceptance:

- Variant names reject unsafe, duplicate, missing, unknown, and mixed role selections.
- Plans and verification resolve role policy through the same fail-closed manifest API.
- Required validation: `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`;
  `cargo test --all-targets`; `git diff --check`;
  `cargo zigbuild --release --target aarch64-apple-darwin`.

Implementation notes:

- The repository manifest defines the `tier1` variant and both fixed roles explicitly select it; this
  preserves the reviewed decision to use the same tier1 policy for `default` and `test`.
- A role can still use an inline policy artifact, but it must not combine that with a variant name.
- The variant name is included in the canonical plan hash and shown in the read-only plan preview.
- M4.1 does not add policy application, reconciliation, arbitrary role names, or tier2 behavior.
- The existing foreign `tier1` was not inspected, adopted, or mutated.

### M4.2 implementation record

- Profile selection is explicit through `--profile`, `ODS_PROFILE`, or development
  `--profile-path`; parent-directory discovery is removed.
- `profiles.yaml` uses a strict schema, requires `0700`/`0600` modes, and records source URL, exact
  commit, relative profile path, alias, and canonical manifest digest without secrets.
- Installation validates the complete manifest, copies only regular files and directories, installs
  under `~/.local/share/ods/profiles/<manifest-digest>/`, and reuses matching content without
  overwriting an existing profile.
- `ods profile install`, `profile list`, and `profile validate` mutate no sandbox, provider,
  gateway, OpenShell policy, or ODS live state.
- Every `RealOpenShell` invocation uses the selected profile root as its subprocess working
  directory.
- The Apple Silicon release workflow builds the binary, validates and archives the complete
  repository profile, and publishes a SHA-256 checksum file.
- No sandbox was created, mutated, inspected, or deleted. M4.3 reconciliation, tier2, adoption, and
  automatic profile updates remain unimplemented.

### M4.2 — Profile resolution, installation, and release packaging

Deliver:

- Explicit profile selection through `--profile`, `ODS_PROFILE`, and development `--profile-path`.
- A strict `profiles.yaml` alias/provenance contract under the ODS config directory.
- Immutable, content-addressed profile installation under the ODS data directory.
- `ods profile install` from an HTTPS Git source whose ref resolves to an exact commit, with an
  optional profile path.
- `ods profile list` and `ods profile validate`.
- Execution with the selected profile root as the subprocess working directory.
- A checksummed GitHub Actions Apple Silicon binary/profile release workflow.

Acceptance:

- `ods` works from an arbitrary current directory without a source checkout.
- Installation validates the complete profile and records source URL, exact commit, profile path,
  manifest digest, and alias without overwriting an existing immutable profile.
- Profile commands mutate no sandbox, provider, gateway, OpenShell policy, or ODS live state.
- Required validation: `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`;
  `cargo test --all-targets`; `git diff --check`;
  `cargo zigbuild --release --target aarch64-apple-darwin`.

Implementation notes:

- M4.2 supersedes immediate reconciliation work because usable daily-driver deployment requires the
  binary/profile split before more lifecycle mutations are layered on the current repository-root
  discovery model.
- The initial profile source can be this repository; separate team profile repositories are a
  compatible later deployment source.
- No profile inheritance, runtime composition, automatic update, arbitrary command execution, or
  tier2 behavior is included.

### M4.3 — Protected default daily-driver lifecycle

Deliver:

- `ods t1 create --role default`, `resume --role default`, and `verify --role default`.
- A daily-driver physical name that does not collide with the existing foreign `tier1`.
- A real Mac host positive gate for a new managed default sandbox.

Acceptance:

- `default` remains ineligible for deletion.
- Foreign, ambiguous, wrong-role, and physical-name collisions fail closed without mutation.
- The existing foreign `tier1` is never selected, adopted, or mutated.
- Required validation follows the standard M4 suite plus a Mac positive gate.

Implementation record:

- `create`, `resume`, and `verify` now resolve the selected fixed role through the same plan,
  journal, occupancy, provider, policy, guest-file, and VM-identity checks.
- The default physical name is `ods-tier1-default`, so it cannot collide with the existing foreign
  `tier1`.
- The default journal is role-scoped at `~/.local/state/ods/journal-default.yaml`. The existing test
  journal remains at `journal.yaml` for compatibility. Deleting the test role preserves a coexisting
  default role and its journal.
- Default-role mock tests cover create, completed-creation resume, healthy verification, foreign
  planned-name collision, and preservation of the untouched foreign `tier1`. Occupancy tests cover
  ambiguous and wrong-role selection, and deletion tests retain the default-only delete restriction.
- The reviewed manifest digest is
  `sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545`.
- Validation passed: `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`;
  `cargo test --all-targets`; `git diff --check`; and
  `cargo zigbuild --release --target aarch64-apple-darwin` (known missing-SDK linker warning).
Host verification record (2026-12-15, positive gate):

- Passed on the Mac host with OpenShell `0.1.11` and release binary SHA-256
  `582f5caabd11b740a72b5ee7cae0c3bdef00dba1c3544adb8dfbfd0190418ffb`.
- The selected profile reported manifest digest
  `sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545` and bound the default
  role to plan hash
  `sha256:6db645a04e8ed72fe19fbc74bf828d39c617f4f589cc709b6612b31811900c37`.
- `create --role default` and `resume --role default` both reached `Verifying` for exact instance
  `dfbfc9dd-6aa1-48aa-97fa-81ea19747404` without changing the plan hash.
- `verify --role default` reported `Status: healthy`; state, image identity, provider identity and
  attachment, base and effective policy, guest adapter and files, and every pinned tool check passed.
- Final `ods status` reported `Status: ok`, `Host state: present`, and the exact managed/default
  `ods-tier1-default` sandbox in phase `Ready` with a verified VM image identity.
- Host state records the default role as `ods-created`, `transaction_phase: complete`, the reviewed
  manifest digest, the plan hash, the pinned image digest, and all three verified provider identities.
- The existing foreign `tier1` retained exact instance
  `4071fa3f-2a21-4108-8d50-d122eafac2c8`, physical name `tier1`, and its attached-provider set in
  both status snapshots; it remained `foreign` and was never selected, adopted, or mutated.
- No deletion command was run.

### M4.4 — Explicit reconciliation

Deliver:

- Plan-bound, explicit reconciliation for named policy variants and pinned guest files.
- No automatic repair and no reconciliation for immutable image or provider identity drift.

Acceptance:

- Every mutation remains bound to the selected profile digest and canonical plan hash.
- Reconciliation is unavailable for foreign or unauditable sandboxes.
- Required validation follows the standard M4 suite plus a Mac positive gate.

Implementation record:

- `ods t1 reconcile --role default|test` renders a canonical plan bound to the selected manifest
  digest, creation plan hash, exact instance ID, physical name, named policy variant, policy
  semantic hash, and typed commands.
- Preflight requires complete ODS-created host state, a complete creation journal, exact occupancy,
  a `Ready` sandbox, verified VM image identity, and verified provider identities.
- The command repairs only named base-policy semantic drift and manifest-pinned guest adapter and
  guest-file hash/mode drift. It re-runs verification and fails unless the result is healthy.
- Foreign, ambiguous, incomplete, unauditable, image-drifted, and provider-drifted state fails
  closed without executing reconciliation commands.
- Local validation passed: `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`;
  `cargo test --all-targets`; `git diff --check`; and
  `cargo zigbuild --release --target aarch64-apple-darwin` (known missing-SDK linker warning).
Host verification record (2026-12-15, positive gate):

- The one-command M4.5 gate returned `PASS` on the Mac host with OpenShell `0.1.11`.
- The managed default was healthy before the gate. The gate induced only the reviewed policy and
  `/sandbox/.tmux.conf` drift; verification reported drifted policy and guest-file state and failed
  closed. Explicit reconciliation restored health, and a second reconciliation executed zero
  commands.
- Stable before/after status, sandbox, provider, policy, and ODS-state snapshots matched. The
  foreign instance `4071fa3f-2a21-4108-8d50-d122eafac2c8` remained foreign, named `tier1`, and
  untouched. No deletion command was run.

### M4.5 — Mac acceptance automation and daily-driver UX

Deliver:

- A one-command macOS acceptance gate with no development dependencies.
- A documented binary/source transfer model using `scp` and Git over SSH.
- Concise, actionable `status`, `verify`, and `reconcile` output.
- Security, UX, reliability, and Mac-integration review before operator handoff.

Acceptance:

- The Mac operator runs exactly one gate command and receives one concise `PASS` or `FAIL` result.
- The Mac does not build `ods` or install Rust, Cargo, Zig, `yq`, `jq`, or any other development
  dependency.
- The gate proves the M4.4 reconciliation behavior end to end, including fail-closed drift,
  successful repair, idempotence, and preservation of the foreign `tier1`.
- The gate emits one complete log and cleans temporary files.
- Review findings are recorded and no blocker or should-fix issue remains.

Implementation record:

- `scripts/mac-gate.sh` accepts explicit `ODS` and `CHECKOUT` inputs, validates the checksummed
  binary and reviewed profile, requires a clean Git checkout and OpenShell `0.1.11`, and writes one
  concise terminal result while preserving a complete log.
- The gate captures status, verification, OpenShell sandbox/provider/policy, and checksummed ODS
  state snapshots. It proves the managed `ods-tier1-default` is healthy before inducing reversible
  policy and `/sandbox/.tmux.conf` drift.
- Verification must report drifted policy and guest-file state. Reconciliation must execute repair
  commands and restore health, a second reconciliation must execute zero commands, and all
  before/after snapshots must match.
- The gate requires the foreign instance `4071fa3f-2a21-4108-8d50-d122eafac2c8` to remain named
  `tier1` and classified `foreign` exactly once in both status snapshots. It never selects, adopts,
  mutates, or deletes that instance, and it never makes the default role deletable.
- Failure after induced drift attempts one explicit reconciliation before temporary cleanup.
- `docs/mac-delivery.md` records the `scp` and Git-over-SSH pull model and the runtime-only Mac
  constraint: the Mac never builds `ods` or installs Rust, Cargo, Zig, `yq`, `jq`, or another
  development dependency.
- `ods status`, `ods t1 verify`, and `ods t1 reconcile` now put the result and next action first,
  then retain complete check, guest-file, and tool detail under a separate `Detail` section.
  Healthy, drifted, incomplete, and unauditable verification states each provide an explicit next
  action.

Review record:

- **Security — PASS:** exact instance/occupancy checks and fail-closed verification are retained;
  the foreign sandbox is never targeted; binary and checkout inputs are canonicalized, non-symlink,
  checksum/digest-bound, and require a clean work tree; no secret-bearing configuration is logged.
- **UX — PASS:** the Mac operator runs one acceptance command and receives only the final result
  and log path; command output leads with status and next action; all detailed checks remain
  available.
- **Reliability — PASS:** temporary drift is reversible, failure cleanup attempts reconciliation,
  reconciliation idempotence is asserted with zero commands, and before/after snapshots prove state
  restoration.
- **Mac integration — PASS:** only standard macOS tools plus `git`, `ssh`/`scp`, `shasum`, and
  OpenShell are required; the prebuilt Apple Silicon binary and reviewed profile are transferred
  deterministically.
- Findings resolved during review:
  - Missing-input failures initially bypassed the log; the gate now creates and reports a complete
    log for that exit path.
  - Captured command output was initially hidden in temporary snapshot files; every captured
    command now echoes its output into the complete log.
  - Symlinked binary and checkout inputs were initially accepted; both explicit inputs are now
    rejected as symlinks.
  - The restore flag was initially set only after policy application returned success; it is now
    set before application so a partial `policy set` failure triggers cleanup reconciliation.
  - The first policy-swap implementation retained a placeholder instead of emitting both swapped
    entries; the transform now buffers the first entry and emits the first two entries in reverse
    order, and a local smoke test proves the resulting order is `/usr`, `/bin`.
  - The first delivery example omitted inline `ODS`/`CHECKOUT` inputs; the documented command now
    supplies both explicitly, and the gate continues to require them rather than guessing paths.
  - The manifest check initially compared against a digest without the printed `sha256:` prefix;
    the expected profile digest now includes the prefix exactly as `ods profile validate` reports it.
  - The foreign status line begins with `-`, so BSD `grep` initially treated the literal pattern as
    an option; both foreign assertions now use the explicit `--` end-of-options marker.
  - The first after-state comparison treated OpenShell's resource and policy version counters as
    drift even though reconciliation intentionally increments them. The gate now compares stable
    sandbox identity/name/phase/policy-hash fields, stable provider identity fields, semantic policy
    hashes, exact ODS status, and checksummed ODS state; complete raw JSON remains in the log.
- No blocker or should-fix finding remains open.

Validation record:

- All local validation passed. The Apple Silicon cross-build again emitted the known non-fatal
  missing-macOS-SDK linker warning on this Linux builder.
- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin`
- Apple Silicon binary SHA-256:
  `e4aa71e26d4a8203233fb5d7cd21b1fc127953d92c69b89e8122c1aa49991ff7`
- Mac M4.5 gate: `PASS` (2026-12-15).

### M5.1 — Foreign-to-managed Tier1 migration preflight

Deliver:

- An exact foreign-instance-ID input for foreign-to-managed Tier1 migration planning.
- Exact managed-default target resolution from complete ODS state and gateway occupancy.
- Read-only `/sandbox` inventory with two complete source and target passes.
- Fail-closed unsafe-file, unsafe-path, unreadable-file, checksum-drift, identity-drift, and
  non-foreign-source rejection.
- Credential and Tier1-managed exclusion before checksumming.
- User-content, dotfile, tool-cache, and generated-state classification.
- Path/type/size/mode/SHA-256 records plus managed-default destination collision reporting.
- A canonical typed zero-command dry-run plan.

Acceptance:

- The foreign source is never selected by physical name and is never adopted, mutated, or deleted.
- The managed default remains non-deletable and is selected only by its exact recorded instance ID.
- Any difference between inventory passes fails before a plan is emitted.
- Credential-shaped and manifest-managed files are not checksummed or included in the migration
  inventory.
- Empty or unsafe symlink targets, zero hard-link counts, special files, unreadable eligible files,
  duplicate paths, and unsafe paths fail closed. Valid symlinks are preserved verbatim, including
  external or escaping targets.
- Collisions are reported without resolving, copying, uploading, backing up, restoring, adopting,
  mutating, or deleting anything.
- Tier2 remains unimplemented.
- Required validation is the standard local suite plus the Apple Silicon cross-build.

Implementation record:

- `ods t1 migration-preflight --instance <id>` validates a safe exact ID, renders the reviewed
  default creation plan, reads complete ODS state, cross-checks the exact managed default against
  gateway occupancy, and requires `Ready` phase for both source and target.
- The source must be absent from every ODS role and must differ from the managed target. The
  physical source name is displayed for context but is never used as a selector. Gateway identity is
  checked again after inventory passes.
- The real adapter uses only fixed read-only guest commands:
  `/usr/bin/find /sandbox -xdev -printf ...` and a single streamed
  `/bin/sh -c` command that applies exclusions and pipes eligible paths to
  `/usr/bin/xargs -0 -r /usr/bin/sha256sum --zero`. Each command is logically scoped to the exact
  instance ID. The metadata find record includes the symlink target. OpenShell `0.1.11` requires a
  physical name for `sandbox exec`, so ODS
  resolves that name from the exact ID, requires it to be unique, executes, and rechecks the exact
  ID, name, and phase. Both commands use `--no-tty --no-login-shell`. Metadata is parsed from
  NUL-delimited records; checksum paths are compared with the exact requested set.
- The inventory records each entry's device ID and rejects a nested directory mount point rather
  than silently omitting its subtree because `find -xdev` does not cross filesystem boundaries. A
  differing regular-file device ID is a bind-mounted file with no subtree and remains inventoryable.
- The parser accepts up to 250,000 records and 64 MiB per pass. A record whose field count is not a
  multiple of seven is malformed; an otherwise valid inventory above 250,000 records reports an
  explicit capacity failure.
- Two complete passes are run for both source and target. The pass comparison includes metadata,
  eligible path set, and checksums. Any mismatch fails closed before plan construction.
- Checksums use one streamed guest execution per inventory pass. A 5,000-path adapter regression
  proves one `/bin/sh -c` invocation, and an executable stream test proves credential-shaped and
  Tier1-managed paths are excluded before checksumming.
- Credential-shaped paths and Tier1-managed upload destinations are excluded before checksum
  requests. Excluded paths are recorded with a reason but no size, mode, or digest.
- Eligible entries are sorted canonically and classified as user content, dotfile, tool cache, or
  generated state. Files record path, size, four-digit octal mode, SHA-256, and classification;
  symlinks record path, size, mode, target, and classification.
- The managed-default destination inventory is compared by exact path. Each collision records both
  typed source and destination entries. Collisions do not make the command execute a command or
  mutate either sandbox.
- `MigrationPreflightPlan` is a closed typed structure with `schema_version`, explicit `dry_run`,
  exact source/target IDs and names, manifest and creation-plan hashes, inventory, exclusions,
  collisions, an always-empty `commands` vector, and a canonical plan hash.
- No backup, copy, upload, restore, adoption, reconciliation, deletion, or Tier2 code path was
  added.

Review record:

- **Security — PASS:** exact-ID validation, foreign-source exclusion, exact target occupancy,
  two-pass drift detection, unsafe-file/path rejection, hard-link-count validation, credential
  pre-checksum exclusion, and zero-command output are enforced; VM-driver state is never inspected
  for the foreign source.
- **UX — PASS:** the command name and help state that this is a preflight; output begins with the
  dry-run mode, exact identities, counts, zero commands, and plan hash; collision paths and
  inventory details remain reviewable.
- **Reliability — PASS:** both inventory passes must match exactly; checksum output must cover every
  requested eligible path; final gateway identity is rechecked; malformed or partial inventory
  output fails closed; ODS state remains byte-for-byte unchanged.
- **Mac integration — PASS:** the command uses the pinned OpenShell CLI and prebuilt `ods` binary;
  it requires no Rust, Cargo, Zig, `yq`, `jq`, or other development dependency on the Mac.
- No blocker or should-fix finding remains open. No Mac migration gate was run because M5.1 is a
  read-only planner and does not perform the migration.

Validation record:

- All local validation passed. The Apple Silicon cross-build emitted the known non-fatal
  missing-macOS-SDK linker warning on this Linux builder.
- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin`
- Apple Silicon binary SHA-256:
  `98758be22e134b996df34a43551b774d9cd7ea8a6a13b124b2a7f3f7f7d0bdd6`

### M5.2 — Read-only Mac migration-preflight acceptance gate

Deliver:

- One explicit-input Mac command: `ODS=<binary-path> CHECKOUT=<profile-path>
  scripts/mac-migration-preflight-gate.sh`.
- Verification of the reviewed Apple Silicon binary checksum and profile manifest digest.
- An exact OpenShell `0.1.11` requirement.
- Gateway, sandbox, provider, base-policy, effective-policy, and ODS-state snapshots before and
  after the preflight.
- Exactly one migration command:
  `ods t1 migration-preflight --instance 4071fa3f-2a21-4108-8d50-d122eafac2c8`.
- Proof that the preflight emits dry-run mode and zero commands.
- Proof that the exact foreign source and managed `ods-tier1-default` remain unchanged.
- One concise `PASS` or `FAIL` result and a preserved complete log.

Acceptance:

- The gate never copies, uploads, backs up, restores, adopts, mutates, or deletes either sandbox.
- It never induces drift and never runs the M4.5 `scripts/mac-gate.sh`.
- The foreign source is never selected by its physical name.
- The managed default remains non-deletable.
- Tier2 remains unstarted.
- Required validation is the standard local suite plus the Apple Silicon cross-build.

Implementation record:

- `scripts/mac-migration-preflight-gate.sh` requires explicit `ODS` and `CHECKOUT` inputs,
  canonicalizes them, rejects symlinks, requires an already-executable binary, rejects a dirty Git
  checkout, and verifies the reviewed SHA-256 and manifest digest.
- It requires `openshell 0.1.11`, captures complete read-only snapshots, invokes the preflight once
  with the exact foreign instance ID, and captures the same snapshots afterward.
- The preflight output must identify the exact source ID and managed target name, declare dry-run
  mode, report `Commands: 0`, and provide a plan hash.
- Stable sandbox/provider fields and semantic policy hashes are compared; gateway and ODS-state
  snapshots are compared exactly. The exact foreign instance and managed default must each remain
  present exactly once before and after.
- The gate requires only standard macOS tools, `git`, `shasum`, and OpenShell. It makes no changes
  to the delivered binary or checkout.
- The preflight's gateway reads use ID/name/phase summaries and never issue per-sandbox provider
  lookups. Its migration selector remains the exact gateway instance ID; the OpenShell-required
  physical name is derived internally and rechecked after every guest command.
- Inventory parse failures report the field count, six-field remainder, and output length so a
  framing or startup-output regression is diagnosable from the preserved gate log.
- A real-sized test parses 166,956 records, matching the observed foreign sandbox inventory, and
  remains below the 250,000-record cap.
- A compact seven-field capacity test fails closed at exactly 250,001 records and verifies the
  record-count arithmetic independently of the real-sized fixture.
- A migration-preflight test accepts two hard-linked regular-file paths, requires one checksum for
  each distinct path, and emits no mutation commands.
- The same migration-preflight test accepts package-style internal, external, and escaping symlinks,
  records their exact targets, emits no checksum requests for them, and emits no mutation commands.
  A separate case rejects an empty symlink target.
- The migration-preflight test also accepts a bind-mounted `.bash_history` regular file on another
  device and checksums it, while a separate case still rejects a nested directory mount point.
- `tests/mac_migration_preflight_gate.rs` exercises a mock Mac host, proves the exact preflight
  argv, proves all snapshot comparisons, rejects any `ods` reconcile/verify/create/delete call, and
  fails closed if the preflight reports a command.

Review record:

- **Security — PASS:** explicit, non-symlink inputs; reviewed binary/profile digests; exact-ID
  selection; read-only snapshot commands; and no foreign-name selector, adoption, mutation,
  deletion, or Tier2 path.
- **UX — PASS:** one acceptance command, one concise final result, one preserved log path, and
  clear executable-bit and digest failure messages.
- **Reliability — PASS:** fail-closed profile/version/snapshot/zero-command checks; exact foreign
  and managed presence assertions; and a mock-host negative test for non-zero command output.
- **Mac integration — PASS:** the gate requires no Rust, Cargo, Zig, `yq`, `jq`, or other
  development dependency and uses the prebuilt reviewed Apple Silicon binary.
- No blocker or should-fix finding remains open.

Validation record:

- All local validation passed after the selector, automation-output, inventory-capacity,
  hard-linked-file, and symlink fixes. The Apple Silicon cross-build emitted the known non-fatal
  missing-macOS-SDK linker warning on this Linux builder.
- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin`
- Apple Silicon binary SHA-256:
  `07194aeb02eaa769fb174860ca8a1289742f1a81165aed138a5add5d7c53cdb5`
- Mac M5.2 first attempt: `FAIL` (2026-12-15) because OpenShell `0.1.11` reported
  `sandbox not found` when passed the exact gateway ID as the `sandbox exec -n` selector.
- Mac M5.2 second attempt: `FAIL` (2026-12-15) with `guest inventory metadata has an invalid record
  count`; the corrected binary now disables login-shell and PTY startup behavior.
- Mac M5.2 third attempt: `FAIL` (2026-12-15) with a well-formed 166,956-record inventory above the
  original 100,000-record cap; the corrected binary raises the reviewed cap to 250,000 records.
- Mac M5.2 fourth attempt: `FAIL` (2026-12-15) because the foreign sandbox contained a Cargo
  hard-linked build artifact; the corrected binary accepts valid hard-linked regular files while
  still rejecting zero hard-link counts and unsafe file types.
- Mac M5.2 fifth attempt: `FAIL` (2026-12-15) because the foreign sandbox contained the package
  symlink `/sandbox/.codex/packages/standalone/current`; the corrected binary records and validates
  symlink targets while preserving read-only behavior.
- Mac M5.2 sixth attempt: `FAIL` (2026-12-15) because the foreign sandbox contained a mise shim
  whose target resolved outside `/sandbox`; the corrected binary records external and escaping
  targets verbatim without following them.
- Mac M5.2 seventh attempt: `FAIL` (2026-12-15) because the foreign sandbox contained a
  bind-mounted regular `.bash_history` file on another device; the corrected binary inventorys
  mounted files and still rejects nested directory mounts.
- Mac M5.2 eighth attempt: interrupted after roughly 20 minutes because 64-path checksum batches
  generated thousands of OpenShell calls; the corrected binary streams each pass through one guest
  execution and bounds total OpenShell calls to about two dozen.
- Mac M5.2 ninth attempt: `PASS` (2026-12-15) with the streamed checksum binary; the gate reported
  dry-run mode, zero commands, and unchanged before/after snapshots.

### M5.3 — Quiesced backup

Deliverables:

- `ods t1 backup --instance <exact-foreign-instance-id>` creates and verifies a host-side quiesced
  backup of the foreign source for the protected managed default.
- The destination root is fixed to `$HOME/.local/state/ods/backups/tier1`; no destination argument
  exists. Each verified backup is atomically published under
  `<source-instance-id>/<archive-sha256>/` as `backup.tar` plus closed `backup.json`.
- The only allowlisted guest source root is `/sandbox`. Tier1-managed and credential-shaped files are
  excluded from checksumming and archive membership.
- The command performs three full metadata-and-checksum passes: two identical passes before the
  streamed tar and one identical pass afterward. It rejects source drift, identity drift, unsafe
  paths, incomplete records, unreadable files, special files, and oversized inventories.
- The stream is a single read-only `find | tar` guest command. OpenShell `0.1.11` is invoked with the
  physical name derived only from the exact gateway ID, using `--no-tty --no-login-shell`, and ODS
  rechecks exact identity and `Ready` phase after the stream.
- The archive records and verifies each file's SHA-256, size, and mode; archive SHA-256 and size; the
  source and target IDs/names; manifest and creation-plan hashes; all source symlink paths, sizes,
  modes, and exact targets; exclusions; and the three-pass count in a canonical backup hash.
- Source symlinks are recorded for completeness but are never followed and never placed in the
  archive. The archive verifier rejects any symlink or special archive entry. This permits the
  known package-manager links in the foreign source without making restoration claims about them.
- Hard-linked regular source files are valid. The guest tar stream uses `--hard-dereference` so every
  logical path becomes an independent regular archive member; link topology is not reconstructed.
- Verification parses the tar without extraction and rejects duplicate, missing, unexpected,
  symlinked, special, mode-mismatched, size-mismatched, or checksum-mismatched entries.
- Failure deletes the staging directory and publishes no archive/manifest pair. Success sets the
  destination directory to `0700` and both files to `0600`.
- `scripts/mac-quiesced-backup-gate.sh` requires explicit `ODS`, `CHECKOUT`, and exact
  `SOURCE_INSTANCE_ID` inputs, checks the reviewed binary/profile and OpenShell `0.1.11`, runs
  M5.2 preflight before and after backup, requires an identical plan hash, verifies the archive
  without extraction, and compares gateway, sandbox, provider, base-policy, and effective-policy
  snapshots. It does not compare the ODS state tree because the backup is the intended host state
  change. It never runs the older `scripts/mac-gate.sh`.

Safety boundary:

- The foreign source is selected only by the exact gateway instance ID; `tier1` is never a selector.
- The source remains foreign and is only read.
- The managed default is resolved only from complete ODS state and exact occupancy checks.
- Neither sandbox is adopted, copied into, uploaded to, reconciled, mutated, stopped, or deleted.
- `default` remains protected and non-deletable.
- No restore, migration execution, adoption, deletion, or Tier2 path is implemented.

Tests:

- `tests/migration_preflight.rs` proves successful atomic creation and independent verification,
  fixed-root placement, `0700`/`0600` modes, credential/managed exclusions, idempotence, exact-ID
  selection, physical-name rejection, managed-default rejection, recorded source symlinks,
  archive-symlink rejection, hard-linked regular-file archive members, canonical checksum-record
  order, quiescence-drift rejection with a bounded changed-path summary, corrupt-stream rejection,
  and no published artifact after failure.
- `tests/mac_quiesced_backup_gate.rs` proves the Mac gate contract, exact reviewed source ID,
  explicit inputs, fixed destination root, read-only tar listing, three-pass output, preservation
  assertions, and absence of create/reconcile/delete/adopt/extract/physical-name paths.

Review record:

- **Security — PASS:** exact-ID selection and rechecks, fixed source/destination roots, symlink and
  special-file rejection, credential/managed exclusions, no source mutation, no automatic
  extraction, and no adoption/deletion path.
- **UX — PASS:** one command, explicit inputs, concise verified result, fixed destination, clear
  checksum/quiescence/verification failures, and one final `PASS`/`FAIL` plus preserved log on Mac.
- **Reliability — PASS:** three-pass quiescence, exact archive verification, canonical manifest
  hashing, atomic staging, no incomplete publication, and identical-backup idempotence.
- **Mac integration — PASS:** the gate uses only standard macOS tools plus `git`, `ssh`/`scp`
  delivery artifacts, `shasum`, and OpenShell; it requires no development toolchain.
- No blocker or should-fix finding remains open.

Validation record:

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin`
- Apple Silicon binary SHA-256:
  `f51a7a8bbed3b52658fbc32b66b5dfe2b08f6a434b22d577084b667c38e3fa6f`
- Mac M5.3 first attempt: `FAIL` (2026-12-15) because GNU tar represented the second path of a
  hard-linked regular `.rlib` as a hard-link archive member; the corrected stream uses
  `--hard-dereference` and archives each logical path as an independent regular file.
- Mac M5.3 second attempt: `FAIL` (2026-12-15) because the exact foreign source was actively in
  use by the development harness and changed between the two preflight inventory passes. This is
  correct fail-closed behavior; quiescence is not relaxed.
- Mac M5.3 acceptance: `PASS` (2026-12-16) with archive SHA-256
  `408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d`; the accepted backup is
  `/Users/bbrownin/.local/state/ods/backups/tier1/4071fa3f-2a21-4108-8d50-d122eafac2c8/408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d/backup.tar`.

### M5.4 — Checksummed migration planning

Deliverables:

- `ods t1 migration-plan --instance <exact-foreign-instance-id> --backup-sha256
  <sha256:accepted-archive-checksum>` renders a read-only migration plan.
- The accepted backup is located only under the fixed
  `$HOME/.local/state/ods/backups/tier1/<source-instance-id>/<archive-sha256>/` path. Its manifest
  and archive are verified without extraction, including the canonical backup hash, archive size and
  checksum, directory set, file modes/sizes/checksums, exclusions, and archive membership.
- The plan binds the backup to the exact foreign source ID, exact managed-default target ID and
  name, reviewed manifest digest, and creation plan hash.
- The source is selected only by exact gateway instance ID and is never inventoried by M5.4. The
  live source may remain active; quiescence is supplied by the accepted backup, not assumed.
- The managed default is resolved only from complete ODS state and exact occupancy. Two complete
  target inventory passes must match.
- The target fails closed on unsafe paths, nested directory mount points, symlinks, special files,
  zero hard-link counts, duplicate paths, missing checksums, malformed records, and inventory output
  above the reviewed 250,000-record or 64 MiB limits.
- Target records include paths, types, sizes, modes, classifications for files, checksums for
  eligible files, credential-shaped exclusions, and Tier1-managed exclusions.
- Every incompatible backup-to-target path collision is reported as blocking. Matching directory
  paths are not collisions because a future restore can populate an existing directory.
- The canonical typed plan records exact identities, reviewed and creation hashes, archive and
  backup hashes, backup and target counts, exclusions, collisions, exact future
  `migration-restore` and `migration-verify` commands, a canonical plan hash, and
  `commands_executed: 0`.
- M5.4 executes zero commands. It does not extract, restore, copy, upload, adopt, reconcile,
  mutate, stop, or delete either sandbox. The planned restore and verification commands remain
  unimplemented future work.

Safety boundary:

- The foreign physical name `tier1` is never a selector.
- The foreign source is preserved and only its exact gateway ID is checked.
- The managed `ods-tier1-default` remains protected and non-deletable.
- No restore, migration execution, adoption, deletion, or Tier2 path is implemented.
- The accepted backup and both sandboxes are preserved.

Tests:

- `tests/migration_preflight.rs` proves successful backup validation and target planning, blocking
  collision reporting, exact future command rendering, explicit counts/hashes/exclusions, unchanged
  ODS state, zero executed commands, rejection of an unaccepted checksum, rejection of a corrupted
  accepted archive without extraction, and fail-closed target symlink, special-file, duplicate-path,
  and incomplete-checksum behavior.
- Existing real-adapter tests continue to prove malformed, partial, oversized, and 250,001-record
  guest inventory output fails closed through the same target inventory path.
- `src/main.rs` proves the CLI accepts only the exact instance and accepted checksum arguments.

Review record:

- **Security — PASS:** exact-ID source selection, complete-state target resolution, exact occupancy,
  fixed backup path, checksum-bound backup verification, no source guest reads, target symlink and
  special-file rejection, and zero command execution are enforced.
- **UX — PASS:** one planning command reports the read-only mode, exact identities, hashes, counts,
  exclusions, blocking collisions, planned commands, executed-command count, and next action.
- **Reliability — PASS:** canonical backup and plan hashing, two-pass target drift detection,
  archive verification without extraction, and fail-closed malformed/unsafe/incomplete/oversized
  inventory behavior are retained.
- **Mac integration — PASS:** the command uses the prebuilt `ods` binary and requires no development
  toolchain. No live Mac gate or M5.3 gate was rerun.
- No blocker or should-fix finding remains open.

Validation record:

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin` (known non-fatal missing-macOS-SDK
  linker warning)
- Apple Silicon binary SHA-256:
  `6c3eb0c755e2d9a30b42c88c3eed67ee5df855a4c82ca5f64560c56c414404eb`
- No live Mac action was required or run during M5.4. The exact optional read-only Mac command after
  binary and source delivery is:

  ```sh
  ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" \
    "$ODS" --profile-path "$CHECKOUT" t1 migration-plan \
      --instance 4071fa3f-2a21-4108-8d50-d122eafac2c8 \
      --backup-sha256 sha256:408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d
  ```

### M5.5 — Managed-target symlink eligibility and remediation planning

**State: complete; transitional and superseded by M5.6.**

Deliverables:

- The existing `ods t1 migration-plan` command now emits schema version 2 with typed target
  symlink records containing the exact path, size, mode, target, and classification.
- The managed target is resolved only from complete ODS state, exact managed-default occupancy, and
  exact gateway identity. The live foreign source is never inventoried or read during M5.5.
- Every target symlink is checked against closed reviewed managed-toolchain families: standard
  Rustup proxies; installations of tools declared by reviewed `guest/mise/config.toml`; Mise shims
  with their exact reviewed base-image launcher targets; Mise tracked-config links pointing exactly
  to the reviewed configuration destination; Codex standalone-package links; and the Claude
  launcher.
- An eligible internal link must recursively resolve through complete inventory state to an existing
  regular file or directory, remain inside its reviewed family root, and avoid cycles and special
  files. External targets are rejected except for the exact reviewed Mise launcher pair
  `/usr/local/bin/mise` and `/usr/local/sbin/mise`. Unsafe, unknown, external, special, duplicate,
  incomplete, and oversized target state fails closed.
- Identical backup and target symlink records are compatible and do not create a collision. A
  symlink path, target, size, or mode mismatch is reported as a blocking typed collision so a future
  reviewed executor can plan remediation without silently overwriting target state.
- The canonical plan records all hashes, counts, exclusions, blocking collisions, exact future
  `migration-restore` and `migration-verify` commands, the canonical plan hash, and
  `commands_executed: 0`.
- M5.5 executes zero commands. It does not extract, restore, copy, upload, adopt, reconcile,
  mutate, stop, or delete either sandbox.

Safety boundary:

- The foreign source is selected only by its exact gateway instance ID and never by the physical name
  `tier1`.
- The accepted M5.3 backup remains checksum-bound at the fixed ODS backup root.
- The managed `ods-tier1-default` remains protected and non-deletable.
- No restore, migration execution, adoption, deletion, or Tier2 path is implemented.
- The accepted backup, foreign source, and managed default are preserved.

Tests:

- `tests/migration_preflight.rs` proves that an allowlisted `/sandbox/.cargo/bin/cargo -> rustup`
  link is recorded exactly, counted in schema version 2, excluded from collisions when identical to
  the backup, and leaves ODS state and executed-command count unchanged.
- The same file proves that the reviewed Mise families accept the exact live-shaped
  `ast-grep/0 -> ./0.51.4` alias, a Mise shim, and the Rust version-directory chain through
  `/sandbox/.cargo/bin`.
- The same file proves that the live-shaped Mise tracked-config link resolves to the reviewed
  manifest-managed configuration, while an arbitrary in-`/sandbox` link and an unexpected
  tracked-config target fail closed.
- The same file proves that reviewed Codex and Claude launcher chains resolve through complete
  inventory state without mutation.
- The same file proves that a reviewed target link with a mismatched backup target becomes a blocking
  typed symlink collision while the plan still renders the exact future restore and verify commands.
- The same file proves fail-closed unknown-link, external absolute-target, external relative-target,
  unsafe-target, and missing-target behavior, while retaining special-file, duplicate-path, and
  incomplete-checksum rejection.
- Existing real-adapter tests continue to prove malformed, partial, oversized, and 250,001-record
  guest inventory output fails closed through the same target inventory path.

Review record:

- **Security — PASS:** exact-ID source selection, complete-state target resolution, exact occupancy,
  closed symlink family allowlisting, recursive internal-target resolution, fail-closed
  unsafe/unknown/external state, the reviewed exact Mise launcher exception, and zero command
  execution are enforced.
- **UX — PASS:** the plan reports read-only mode, every eligible link with its exact target, counts,
  exclusions, blocking collisions, exact future commands, and executed-command count.
- **Reliability — PASS:** two-pass target drift detection and canonical schema-version-2 plan hashing
  cover target symlinks; malformed, partial, oversized, and unstable inventory behavior fails closed.
- **Mac integration — PASS:** the command uses the prebuilt `ods` binary and requires no development
  toolchain. No live Mac gate or M5.3 gate was rerun.
- No blocker or should-fix finding remains open.

Validation record:

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin` (known non-fatal missing-macOS-SDK
  linker warning)
- Apple Silicon binary SHA-256:
  `6d1f4a6b3d905b9a4638803963a4880b80ea2c32b87c4d9eb4322979fae66f4a`
- No live Mac action was required or run during M5.5. After binary and source delivery, the exact
  read-only Mac command is:

  ```sh
  ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" \
    "$ODS" --profile-path "$CHECKOUT" t1 migration-plan \
      --instance 4071fa3f-2a21-4108-8d50-d122eafac2c8 \
      --backup-sha256 sha256:408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d
  ```

### M5.6 — Target-agnostic classified migration planning

**State: complete.**

M5.6 replaces M5.5's occupied-target overlay direction with a read-only plan for migrating
user-created state from an accepted source backup into a current managed target. It must not
execute the migration.

Deliverables:

- Treat the accepted M5.3 backup as source-bound and checksum-bound. Its recorded historical target
  ID, target name, manifest digest, and creation plan hash are provenance only; they must not reject
  a later current managed target or a purposeful reviewed image/profile update.
- Resolve the target at planning time from complete current ODS state and exact managed-default
  occupancy. The target may have a different instance ID from the target recorded when the backup
  was created, provided it is the complete current managed default.
- Validate the current target against the current reviewed manifest and creation plan. A purposeful
  base-image or dependency update must not become a user-data collision.
- Classify every backup and target record as one of: `user_created`, `manifest_managed`,
  `generated_tool_state`, `credential_shaped`, or `excluded`.
- Restore only `user_created` state. Current base image, policy, provider identity, ODS-managed
  files, and generated tool state are target-authoritative and are reinstalled or reconciled from
  the current reviewed profile rather than restored from the old source.
- Exclude generated roots from restore selection even when the accepted backup contains them. The
  existing accepted backup remains usable; M5.6 must not require rerunning M5.3.
- Record source symlinks belonging to `user_created` state with exact targets and plan their future
  explicit recreation without following them. Credential-shaped paths remain excluded and require a
  separate secure handling design.
- Use content-aware collision categories:
  - identical records are compatible and nonblocking;
  - generated-root overlap is not user-data collision;
  - differing `user_created` records are blocking or carry an explicit reviewed remediation action;
  - type mismatches are blocking unless covered by a reviewed root-level replacement.
- Emit a canonical typed schema-v3 plan with exact current source-backup and target identities,
  current manifest and creation hashes, archive and backup hashes, classification counts, selected
  restore records, exclusions, collision categories, bounded remediation details, and
  `commands_executed: 0`.
- Bound human-readable output to counts, root summaries, and a small sample of hard blockers. The
  canonical plan hash must still cover the complete typed plan.
- Bind exact future restore and verify commands to the M5.6 plan hash as well as the accepted backup
  checksum.

Safety boundary:

- M5.6 remains read-only planning only.
- It does not extract, restore, copy, upload, adopt, reconcile, mutate, stop, or delete either
  sandbox.
- The foreign source is selected only by its exact gateway instance ID and is never selected by the
  physical name `tier1`.
- The managed default remains protected and non-deletable.
- The accepted backup, foreign source, and managed default are preserved.
- No migration execution, restore, deletion, or Tier2 work is implemented in M5.6.

Tests:

- A backup recorded against an older target, manifest digest, and creation plan remains valid when
  planning against a current managed target with a different instance ID and current profile.
- Classification covers user-created files, manifest-managed files, generated tool roots,
  credential-shaped files, and explicit exclusions.
- Identical files are nonblocking; generated-root overlap is nonblocking; differing user-created
  content and type mismatches are blocking with typed remediation.
- Human output is bounded while the canonical plan hash still covers every selected record and
  collision.
- ODS state and executed-command count remain unchanged.
- Existing malformed, partial, oversized, duplicate, unsafe-path, and unstable-inventory tests
  continue to pass.

Implementation record:

- The exact live planning input remains foreign source
  `4071fa3f-2a21-4108-8d50-d122eafac2c8`, managed default target
  `dfbfc9dd-6aa1-48aa-97fa-81ea19747404`, and accepted archive checksum
  `sha256:408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d`.
  No live Mac planning command was run during M5.6, so these identities and the backup remain
  unchanged.
- `ods t1 migration-plan` emits schema version 3. The backup's historical target ID/name, manifest
  digest, and creation plan hash are retained in `backup.provenance`; only the source ID and
  accepted archive checksum are binding.
- The current target is selected through complete ODS state, current manifest/image/creation-plan
  validation, exact occupancy, exact gateway identity, and two stable target inventory passes.
- Backup and target records are classified as `user_created`, `manifest_managed`,
  `generated_tool_state`, `credential_shaped`, or `excluded`. Only `user_created` records enter
  `selected_restore`; generated roots are omitted from that selection even when present in the
  accepted backup.
- User-created symlinks are retained with their exact targets for future explicit recreation.
  M5.6 does not follow or resolve target links and does not retain M5.5's symlink-family
  allowlists.
- Collision categories are `identical`, `generated_root_overlap`, `target_authoritative_overlap`,
  `user_created_mismatch`, and `type_mismatch`. The last two are blocking with typed remediation;
  future execution must fail on every blocker.
- Human output is limited to counts, classification totals, restore-root summaries, ten blocker
  samples, and commands. The canonical plan hash covers the complete classified backup and target
  records, selected restore set, exclusions, collisions, counts, and command templates.
- Future restore and verify commands bind the exact target and source IDs, accepted backup
  checksum, and M5.6 plan hash. They remain unimplemented.

Review record:

- **Security — PASS:** exact-ID source selection, checksum-bound backup verification without
  extraction, complete current-target validation, classification-based target authority, generic
  safe symlink metadata validation, and zero command execution are enforced.
- **UX — PASS:** one read-only command reports exact current identities, counts, classification
  totals, restore-root summaries, bounded blockers, future commands, plan hash, and zero executed
  commands.
- **Reliability — PASS:** historical provenance does not block current-profile planning, two-pass
  inventory drift detection remains fail-closed, and the canonical hash covers all selected and
  collision data despite bounded human output.
- **Mac integration — PASS:** the prebuilt Apple Silicon binary requires no development toolchain
  on the Mac. No live Mac gate was required for this read-only planner redesign.
- No blocker or should-fix finding remains open.

Validation record:

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test --all-targets`
- `git diff --check`
- `cargo zigbuild --release --target aarch64-apple-darwin` (known missing-SDK linker warning)
- Apple Silicon `target/aarch64-apple-darwin/release/ods` SHA-256:
  `f67569c56b625e02444d78c1d8b843e35e8b7208e5a9ae596ed2bdaa3f150b0e`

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
| M1.4 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test`; `git diff --check`; Mac M1.4 gate `PASS` | Resolve Gate G1 image-identity decision |
| M1.5 | Complete | This commit | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; Mac M1.5 negative-drift gate `FAIL (expected)`; Mac M1.5 positive gate `PASS` | Start M2.1 |
| M2.1 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check` | Start M2.2 create and resume |
| M2.2 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check` | Start M2.3 verify |
| M2.3 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; Mac M2 positive gate `PASS` | Await explicit authorization for M3.1 deletion |
| M2.4 | Optional and deferred | — | — | Not required for a managed test tier1; do not adopt the drifted foreign `tier1` |
| M3.1 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Mac M3.1 positive gate `PASS` | Await explicit authorization for the next milestone; do not adopt the existing foreign `tier1` or implement tier2 |
| M4.1 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin` | Start M4.2 profile resolution and release packaging; do not adopt the existing foreign `tier1` or implement tier2 |
| M4.2 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin` | Await explicit authorization for M4.3; do not adopt the existing foreign `tier1` |
| M4.3 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Mac M4.3 positive gate `PASS` | Await explicit authorization for M4.4; do not adopt the existing foreign `tier1` |
| M4.4 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Mac M4.5 positive gate `PASS` | Preserve the existing foreign `tier1` |
| M4.5 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Mac M4.5 positive gate `PASS` | Choose the next coherent vertical slice; preserve the existing foreign `tier1` |
| M5.1 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin` | Await explicit authorization for migration execution; preserve the existing foreign `tier1`; do not start Tier2 |
| M5.2 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Mac M5.2 positive gate `PASS` | Await explicit authorization for the next coherent slice; preserve the existing foreign `tier1`; do not start Tier2 |
| M5.3 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Mac M5.3 positive gate `PASS` | Await explicit authorization for the next coherent slice; preserve the backup and both sandboxes; do not restore, migrate, adopt, delete, or start Tier2 |
| M5.4 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin` | Superseded by the M5.6 redesign; preserve the accepted backup, foreign source, and managed default; do not restore, migrate, adopt, delete, or start Tier2 |
| M5.5 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin` | Superseded by the M5.6 redesign; do not extend the M5.5 overlay or symlink-allowlist model, preserve the accepted backup and both sandboxes, and do not execute any mutation |
| M5.6 | Complete | This changeset | `cargo fmt --check`; `cargo clippy --all-targets -- -D warnings`; `cargo test --all-targets`; `git diff --check`; `cargo zigbuild --release --target aarch64-apple-darwin`; Apple Silicon SHA-256 `f67569c56b625e02444d78c1d8b843e35e8b7208e5a9ae596ed2bdaa3f150b0e` | Await explicit review and authorization for migration execution; preserve the accepted backup, foreign source, and managed default; do not restore, migrate, adopt, delete, or start Tier2 |

## 5. Session Reset Protocol

A fresh session should begin with:

1. `git status --short --branch`.
2. Read this file.
3. Read `docs/agent-workflow.md`.
4. Read `docs/ods.md`.
5. Find the next coherent vertical slice that advances the daily-driver finish line.
6. Implement the complete slice, including tests, documentation, review, and a one-command Mac
   acceptance path where applicable.
7. Run the slice’s acceptance commands.
8. Update this ledger and commit.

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
