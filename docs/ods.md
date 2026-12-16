# `ods`: A Narrow Host-Side Provisioning Manager

> **Status: implementation complete through M4.5 — the daily-driver finish line is reached.**
> `ods` is intended to automate the exact reviewed `openshell` command sequences documented in this repository. It is not a general OpenShell proxy, a daemon, or an agent-facing API.

## 1. Purpose

The current runbooks are safe but long. Manual bring-up works, yet it is easy to miss a step, use a mutable tag, or pass a nearly-right policy. `ods` should make the safe path the easy path without widening the trust boundary.

The name is derived from `openshell-dev-setup`. It is short, easy to type, and scoped to this repository.

## 2. Review Synthesis

Independent security, operator-UX, and lifecycle reviews produced one strong conclusion: **the first implementation should automate tier1 provisioning only.** Tier2 is more complex because its runbook is still untested, its request flow crosses an untrusted guest-to-host boundary, and its harvest and cleanup semantics are not yet safe enough to automate.

The reviews changed the design as follows:

- Narrow v1 to tier1 provisioning and verification.
- Replace the ambiguous `ensure` verb with explicit `create`, `resume`, and `verify`.
- Split reviewed desired state from live host state.
- Bind every execution to a plan hash and manifest digest.
- Treat request files from sandboxes as untrusted proposals.
- Require provider identity checks, not just provider names.
- Never infer cleanup ownership from a name prefix.
- Distinguish immutable drift, policy drift, provider drift, and advisory userland drift.
- Treat the guest scrub proxy as a pinned adapter, not a trust boundary.
- Treat pre-`ods` sandboxes as foreign until the operator explicitly records them.
- Add a disposable `test` role for host-side integration testing without making the existing `default` tier1 deletable.

## 3. Scope

### V1 — tier1 provisioning only

- `ods status`
- `ods t1 adopt --role default --instance <exact-instance-id>` (optional, metadata-only)
- `ods t1 plan [--role default|test]`
- `ods t1 create [--role default|test]`
- `ods t1 resume [--role default|test]`
- `ods t1 verify [--role default|test]`
- `ods t1 reconcile [--role default|test]`
- `ods t1 delete --role test --instance <exact-instance-id>`

`--role` defaults to `default`. The initial implementation manages exactly two fixed roles:

- `default`: the protected daily-driver tier1.
- `test`: one disposable tier1 used to test `ods` itself.

The current implementation has proven `test` create, resume, verify, and exact-ID delete, and has
proven `default` create, resume, verify, and explicit reconciliation on the Mac host. The M4.5
one-command Mac gate passed, including fail-closed drift detection, repair, idempotence, and
foreign-sandbox preservation. Deletion is never available for `default`, adopted, or foreign
sandboxes.

### Future phases

- Tier2 request review, creation, harvest, and exact-ID deletion.
- Tier1 backup and migration.
- Any automatic policy reconciliation.
- General tier1 deletion or arbitrary named roles.

Tier2 automation is deferred until the tier2 runbook has been tested end to end and the request/approval/harvest flow can be bound safely to immutable plan hashes.

## 4. Trust Model

- **Tier 0 — Mac host and operator:** owns the OpenShell gateway, Keychain credentials, and `ods`.
- **Tier 1 — long-lived sandbox:** trusted interactive workspace, but no host or gateway control-plane authority.
- **Tier 2 — ephemeral sandbox:** lower trust, disposable, and no host or gateway control-plane authority.

`ods` runs only on Tier 0. Tier1 and Tier2 may create request files for review, but they cannot invoke `ods`. A human operator reviews and approves every mutation.

## 5. Artifacts and State

### Profile directories and distribution

An ODS profile is a complete reviewed desired-state directory containing `ods.lock.yaml` and every
referenced policy, provider template, guest file, and adapter. A Git checkout is one valid profile
root, but it is not the required long-term deployment model.

The target host layout is:

```text
~/.local/bin/ods
~/.local/share/ods/profiles/<manifest-digest>/
~/.config/ods/config.yaml
~/.config/ods/profiles.yaml
~/.local/state/ods/
```

The immutable profile directory is content-addressed by its canonical manifest digest.
`profiles.yaml` maps friendly aliases to exact source provenance and that digest. It never contains
secrets or live endpoint values. `config.yaml` remains the only file containing private endpoint and
VM-driver values.

Profile selection is explicit through `--profile <alias>` or `ODS_PROFILE`; development may use
`--profile-path <directory>`. ODS never auto-fetches, auto-updates, or silently selects a profile
from the current directory. External OpenShell subprocesses run with the selected profile root as
their working directory, so the user's shell location is irrelevant.

`ods profile install` accepts an HTTPS Git source, a tag or branch that resolves to an exact commit,
an optional profile path inside that repository, and a friendly alias. It fetches into a temporary
directory, records the resolved immutable commit, validates the complete profile, computes the
manifest digest, and atomically installs it under the content-addressed profile path. Updates
install a new digest and require an explicit selection change; they never overwrite an installed
profile in place.

OpenShell's existing provider-profile feature is not the same mechanism. OpenShell profiles define
credential-injection providers, and its gateway configuration has a mutable default image. ODS
profiles combine the image digest, policy variant, provider identities, guest files, tools, roles,
and deletion permissions into one reviewed sandbox desired state. ODS orchestrates OpenShell's
primitives; it does not duplicate them.

### `ods.lock.yaml`

The profile owns one reviewed desired-state manifest:

- fixed `default` and `test` logical roles and their physical-name templates,
- deletion permissions for those roles,
- the fixed policy profile and provider set for each role,
- image index digest and platform digest,
- base policy file and canonical semantic hash,
- provider profile IDs and hashes,
- required provider types, endpoints, and credential placements,
- guest file hashes and modes,
- pinned guest adapter hash,
- exact OpenShell CLI version,
- optional named policy variants,
- fixed tier2 profiles, if and when tier2 is enabled.

The lock file contains no secrets, no live host paths, and no agent-provided values.

Schema version 1 uses strict deserialization: every unknown field is rejected. Repository-owned
inputs are referenced with `repo://<repository-relative-path>`; ordinary relative and absolute host
paths are invalid. All hashes use `sha256:<64 lowercase hexadecimal characters>`.

```yaml
schema_version: 1
openshell_cli:
  version: <exact-version>
image:
  registry: <registry-host>
  repository: <repository-without-tag-or-digest>
  index_digest: sha256:<index-digest>
  platform_digests:
    - architecture: amd64
      digest: sha256:<platform-digest>
    - architecture: arm64
      digest: sha256:<platform-digest>
resources:
  vcpus: 4
  memory_mib: 8192
  overlay_disk_mib: 65536
base_policy:
  source: repo://policies/base.yaml
  semantic_hash: sha256:<canonical-policy-hash>
guest_adapter:
  source: repo://guest/llm-scrubd.py
  destination: /sandbox/.local/bin/llm-scrubd.py
  hash: sha256:<raw-file-hash>
  mode: "0755"
guest_files:
  - source: repo://guest/mise/config.toml
    destination: /sandbox/.config/mise/config.toml
    hash: sha256:<raw-file-hash>
    mode: "0644"
host_substitutions:
  - placeholder: <llm-host>
    host_config_key: llm_host
policy_variants:
  - name: <unique-variant-name>
    policy:
      source: repo://policies/tier1.yaml
      semantic_hash: sha256:<canonical-policy-hash>
roles:
  - role: default
    physical_name_template: <sandbox-name>
    deletion_policy: never
    policy_variant: <unique-variant-name>
    providers:
      - source: repo://providers/github.profile.yaml
        id: github
        provider_name: github
        provider_type: github
        credential: GITHUB_TOKEN
        import_global: true
        profile_hash: sha256:<raw-profile-hash>
        category: source_control
        endpoints:
          - host: api.github.com
            port: 443
            protocol: rest
            access: read-only
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
  - role: test
    physical_name_template: <different-sandbox-name>
    deletion_policy: test_role_only
    policy_variant: <unique-variant-name>
    providers: []
```

The `default` role must use `deletion_policy: never`. The `test` role must use
`deletion_policy: test_role_only`. Both roles are required exactly once and must have distinct
physical names. Provider entries validate the raw profile hash and the profile's ID, category,
endpoints, and credential placements. Guest destinations must be absolute paths rooted at
`/sandbox`. Policy hashes are semantic hashes of parsed, canonicalized YAML, so key ordering does
not change the hash. Each role selects exactly one policy: either an inline `policy` artifact or a
`policy_variant` name. Variant names are unique lowercase names, and role resolution fails closed on
unknown, duplicate, missing, or mixed policy selections.

An internal endpoint is represented in the manifest as a declared placeholder, such as
`<llm-host>`, plus the name of a host-local configuration key. The actual endpoint lives only in:

```text
~/.config/ods/config.yaml
```

with a `0700` directory and `0600` file:

```yaml
llm_host: <internal-endpoint-host>
vm:
  state_dir: /opt/homebrew/var/openshell/vm-driver
  image_account: image-account
```

The repository never contains the hostname or host-local state path. `vm.state_dir` must exactly
match `[openshell.drivers.vm] state_dir` in the gateway configuration. The current verifier supports
the default `image-account`; custom `sandbox_uid`/`sandbox_gid` configurations fail closed until
they are explicitly modeled. `ods t1 plan` reads the endpoint host, substitutes it into the two
rendered LLM profiles and `.llm.env`, and includes the resulting rendered-file hashes in the
canonical plan hash. The hostname itself is not printed in the plan preview. The generated
`.profile.local.yaml` and `.llm.env` files are intentionally gitignored and are not written by the
read-only plan command. During create/resume, provider profile artifacts are rendered only when a
required provider is missing; an exact verified provider skips the entire render/lint/import/create
setup chain.

### Host state

Live state must live outside the repository, under:

```text
~/.local/state/ods/
```

It should use a `0700` directory and atomic writes. It records:

- manifest digest,
- plan hash, or an explicit `null` for adopted instances,
- logical sandbox role,
- sandbox instance ID,
- provenance (`ods-created` or `adopted-as-is`),
- transaction phase,
- creation and update times,
- resolved image digest,
- resolved provider identities,
- approved request snapshots and hashes,
- backup and migration metadata.

This separation prevents a guest from affecting desired state and prevents live state from contaminating the reviewed manifest.

All host-state mutations must be serialized by a host-local lock and written atomically. Read-only commands must never repair, create, or remove state.

Schema version 1 uses strict deserialization and stores one `state.yaml` file plus a
`mutation.lock` file under `~/.local/state/ods/`. The directory must have mode `0700`, and both
files must have mode `0600`; an existing wrong mode fails closed instead of being repaired.

```yaml
schema_version: 1
roles:
  - role: default
    instance_id: <exact-instance-id>
    provenance: ods-created
    transaction_phase: complete
    manifest_digest: sha256:<manifest-digest>
    plan_hash: sha256:<plan-hash>
    resolved_image_digest: sha256:<image-digest>
    provider_identities: []
    approved_requests: []
    backup: null
    created_at: {unix_seconds: 0, nanoseconds: 0}
    updated_at: {unix_seconds: 0, nanoseconds: 0}
```

`adopted-as-is` state uses an explicit `plan_hash: null`, must have `transaction_phase: complete`,
and must not claim a creation plan. `ods-created` state must record a plan hash. Unknown fields,
duplicate roles or provider IDs, malformed instance IDs, secret-shaped values, and invalid
timestamps fail closed.

Mutations serialize through an exclusive advisory lock on `mutation.lock`. The fail-fast API
returns a lock-conflict error when another mutation is active; the blocking API waits for the
lock. State writes are made to a same-directory temporary file, flushed and synced, then atomically
renamed over `state.yaml` before the directory is synced. A crash before the rename leaves the
previous complete state; a crash after it leaves the new complete state. Reads never create the
state directory, state file, or lock file.

### Roles, ownership, and coexistence

`ods` v1 should manage exactly one active instance of each supported role per gateway workspace. Omitting `--role` selects `default`, not “all tier1 sandboxes.” This keeps the state machine small while allowing a `test` instance to coexist with the existing daily driver.

The two roles have distinct safety properties:

- `default` is protected. It may be planned, created, resumed, verified, or adopted, but it is never eligible for deletion.
- `test` is disposable. Once deletion is implemented, it may be deleted only by exact instance ID.

Both roles use policy profiles fixed in `ods.lock.yaml`. The `test` profile should be narrower than the daily-driver profile whenever the integration test permits it; using the same tier1 policy must be an explicit reviewed manifest choice, never an ad hoc default.

`ods` must not treat one managed role as a host-wide architectural invariant:

- VM-to-VM migration temporarily requires a second tier1 instance.
- A future named role could support a parallel workspace or staging tier1, but v1 intentionally exposes only the fixed `default` and `test` enums.
- Remote or multi-workspace gateways may legitimately have more than one tier1 role.

Every managed sandbox is tracked as a logical role plus an instance UID. `ods` must never infer ownership, uniqueness, or deletion eligibility from the physical sandbox name alone.

### Foreign and adopted sandboxes

A sandbox that predates `ods`, or that is otherwise absent from `ods` host state, is **foreign**:

- `status` may list it, but no command mutates it.
- `create` must refuse a physical-name collision rather than replace it.
- It is never eligible for deletion, even if its name resembles a managed role.

Foreign status alone protects the existing tier1. Adoption is therefore optional, not a prerequisite for safe coexistence.

When needed, `ods t1 adopt --role default --instance <exact-instance-id>` records an existing sandbox as the protected `default` role. Adoption is metadata-only:

- It records the gateway sandbox ID, observed immutable identity, role, and an `adopted-as-is` provenance marker.
- It does not upload files, modify policy, attach providers, run commands, or claim a plan hash.
- It must fail if the `default` role is already occupied or the instance is already assigned to another role.
- `verify` reports drift against the manifest but does not silently repair it.
- Adoption into the deletable `test` role is prohibited.

An adopted sandbox is protected from `ods` deletion in exactly the same way as an `ods`-created `default` sandbox.

## 6. Command Surface

### `ods profile`

Profile management commands install and inspect complete desired-state profiles:

- `ods profile install <git-url> --ref <tag-or-branch> [--path <profile-dir>] --as <alias>`
- `ods profile list`
- `ods profile validate [<path>]`

`profile install` changes only ODS-owned profile and selection files. It never creates, modifies,
inspects, or deletes a sandbox, provider, gateway setting, or OpenShell policy. The initial release
workflow publishes checksummed Apple Silicon binary and profile archives so a Mac needs neither a
Rust toolchain nor a source checkout.

### `ods status`

Read-only host and gateway preflight:

1. Parse and validate `ods.lock.yaml`.
2. Verify the OpenShell CLI version.
3. Verify the gateway is reachable.
4. Verify required provider profiles are present.
5. Verify repository file hashes.
6. Print a concise check table with expected/actual values.

`status` never creates, deletes, or modifies a sandbox.

M1.2 provides the mock-backed preflight and M1.3 adds a real adapter pinned to OpenShell `0.1.11`.
The real adapter invokes only read-only commands: `openshell --version`, `openshell status -o json`,
`openshell sandbox list -o json`, `openshell provider list -o json`,
`openshell profile describe <profile> -o json`, and
`openshell sandbox provider list <sandbox> -o json`, always scoped to workspace `default`.
It renders expected provider identities from the manifest and host-local configuration and
classifies each sandbox by an exact instance ID recorded in host state. Physical names never imply
ownership: an unrecorded pre-`ods` sandbox is reported as `foreign`, while the same exact ID can
select only its recorded role. The `status` command reads host configuration and state but creates
neither path.

OpenShell `0.1.11` does not expose a sandbox image digest through its CLI. For an exact managed
sandbox in OpenShell's `Ready` phase on the supported Mac VM host, `status` additionally reads only the driver's per-sandbox
`image-reference` and `image-identity` files. It requires `image-reference` to equal the
digest-pinned manifest reference and recomputes the complete
`sandbox-prepared-rootfs-ext4-umoci-v4` identity from the pinned index digest, OpenShell version,
and configured image account. Missing, malformed, symlinked, or mismatched state fails closed. The
identity proves the pinned top-level index digest for the current boot under this exact driver layout,
but not the selected platform-manifest digest. A managed sandbox outside the `Ready` phase is
reported unauditable rather than treating its last-boot files as current-boot proof. Provider identity no longer needs to be limited: the adapter renders the repository
profile with host-local substitutions, compares its full non-secret semantic definition against
`openshell profile describe`, and excludes runtime metadata (`resource_version`, `source`, and
`scope`). A mismatch reports
the differing field category, never endpoint values or the internal LLM host.

The M1.3 Mac host gate passed on 2026-12-14 with OpenShell `0.1.11`. `ods status` and the test-role
plan both exited successfully, the existing tier1 remained foreign, and before/after sandbox,
attached-provider, and host-state snapshots were unchanged.

### `ods t1 plan`

Render the exact typed `openshell` command plan for a fresh tier1 create for the selected role. The output should begin with a short risk summary:

- image digest,
- policy,
- providers,
- guest files,
- expected resource usage.

Then show grouped `argv` commands and a canonical plan hash. The hash is the binding between preview and execution.

M1.1 implements this read-only renderer. Commands are represented by a closed Rust enum; unknown
commands cannot be constructed. External commands are rendered as JSON arrays of exact `argv`
strings, never as an interpolated shell string. Internal render operations display their source,
destination, and rendered hash. Rendering is deterministic for a fixed manifest and host-local
configuration, and the plan hash changes if the LLM endpoint changes even though the endpoint is
not printed.

### `ods t1 create`

Create a tier1 sandbox only when the selected role has no active instance. `default` and `test` are independent roles: creating or verifying `test` must never select, modify, or delete the `default` instance.

Required behavior:

1. Run `ods status`.
2. Confirm the sandbox is absent.
3. Record the manifest digest and plan hash in host state.
4. Create the sandbox.
5. Record the returned instance ID.
6. Upload only pinned guest files.
7. Install only pinned tools.
8. Attach only verified providers.
9. Record each transaction phase.
10. Verify the result.

If an active instance already exists for that role, `create` must refuse and suggest `ods t1 verify`. It must never silently adopt, replace, or reconfigure it.

### `ods t1 resume`

Resume only an incomplete transaction already recorded in host state.

It must:

1. Verify the manifest digest and plan hash still match.
2. Revalidate the sandbox instance ID.
3. Re-run only missing phases.
4. Fail if state is foreign, ambiguous, or absent.

### `ods t1 reconcile`

Explicitly reconcile only repairable drift for a complete, ODS-created, exact managed sandbox.

It must:

1. Verify the manifest digest, creation plan hash, provider identities, complete journal, and exact
   gateway occupancy.
2. Require a `Ready` sandbox with a verified VM image identity and verified provider identities.
3. Render a canonical reconciliation plan bound to the exact instance ID, physical name, named
   policy variant, and creation plan hash.
4. Apply the named base policy only when its semantic hash differs.
5. Upload or chmod only the manifest-pinned adapter and guest files whose hash or mode differs.
6. Re-run verification and fail unless the sandbox is healthy.

Reconciliation is unavailable for foreign, ambiguous, incomplete, or unauditable state. It never
repairs immutable image, provider identity, effective-policy provider layers, or tool drift.

### `ods t1 migration-preflight`

Render a read-only foreign-to-managed Tier1 migration preflight:

```sh
ods t1 migration-preflight --instance <exact-foreign-instance-id>
```

The source must be selected by its exact gateway instance ID. ODS resolves the target only from the
complete managed `default` role in ODS state, cross-checks exact gateway occupancy and the reviewed
manifest/creation plan, and requires both sandboxes to be `Ready`. A physical source name is never
accepted as a selector, and the foreign source is never inspected through VM-driver state.

For each sandbox, the preflight uses fixed read-only guest commands logically scoped to the exact
instance ID:

1. `/usr/bin/find /sandbox -xdev -printf ...` records NUL-delimited path, type, size, mode,
   hard-link count, device ID, and symlink target.
2. A single `/bin/sh -c` stream runs `/usr/bin/find /sandbox -xdev ... -print0`, applies the same
   credential and Tier1-managed exclusions, and pipes eligible paths to
   `/usr/bin/xargs -0 -r /usr/bin/sha256sum --zero`. This is one OpenShell guest execution per
   inventory pass; `xargs` may batch internally without creating additional OpenShell calls.

OpenShell `0.1.11` accepts a physical sandbox name for `sandbox exec`, not a gateway instance ID.
ODS therefore reads an ID/name/phase summary, requires the exact ID and a unique physical name,
invokes the upstream command with that derived name using `--no-tty --no-login-shell`, and rechecks
the exact ID, name, and phase afterward. The physical name is never accepted as the migration
selector, the preflight does not query per-sandbox providers or VM-driver state for the foreign
source, and login-shell startup output cannot pollute the machine-readable inventory.

The preflight performs two complete inventory passes for both source and target and fails closed if
metadata, paths, targets, or checksums differ. It rejects special files, unreadable eligible files,
zero hard-link counts, duplicate or unnormalized paths, nested directory mount points, non-UTF-8
output, paths outside the normalized `/sandbox` tree, and empty or unsafe symlink targets. A
bind-mounted regular file is inventoryable because it has no subtree to omit. Hard-linked regular
files are valid and are checksummed as distinct logical paths; the dry-run plan does not
reconstruct their link topology. Valid symlinks are inventory entries with their exact targets,
including external or escaping targets, and are never followed or checksummed. Credential-shaped
paths and paths managed by the Tier1 plan are excluded before checksumming. Eligible files and
symlinks are
classified as user content, dotfiles, tool caches, or generated state; file entries record path,
size, canonical octal mode, SHA-256, and classification, while symlink entries record path, size,
mode, target, and classification. Excluded entries record their path and reason.
The reviewed inventory limit is 250,000 records and 64 MiB of command output per pass; larger
inventories fail closed without truncation.

Each inventory pass uses one metadata OpenShell execution and one streamed checksum OpenShell
execution. ODS still performs its exact-ID gateway recheck around each guest execution. The total
preflight OpenShell call count is therefore about two dozen calls, independent of
the inventory size.

The result is a canonical typed dry-run plan with a plan hash and zero commands. It reports path
collisions against the managed-default destination but does not resolve them. M5.1 does not copy,
upload, backup, restore, adopt, mutate, or delete either sandbox and does not start Tier2. A future
migration milestone must treat every reported collision as blocking and must never make `default`
deletable.

### M5.2 Mac migration-preflight acceptance gate

The completed M5.2 Mac acceptance command was:

```sh
ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" \
  "$CHECKOUT/scripts/mac-migration-preflight-gate.sh"
```

`ODS` and `CHECKOUT` are explicit inputs. The gate verifies the reviewed Apple Silicon binary
checksum and profile manifest digest, requires OpenShell `0.1.11`, rejects a dirty checkout, and
captures gateway, sandbox, provider, base-policy, effective-policy, and ODS-state snapshots. It
then runs only `ods t1 migration-preflight --instance
4071fa3f-2a21-4108-8d50-d122eafac2c8`, requires a dry-run plan with zero commands, captures the
snapshots again, and proves the exact foreign instance and `ods-tier1-default` remain unchanged.
The gate never selects the foreign sandbox by name, copies, uploads, backs up, restores, adopts,
mutates, deletes either sandbox, makes the default deletable, or starts Tier2. Where OpenShell
`0.1.11` requires a physical name for guest execution, ODS derives it only from the exact gateway
instance ID and rechecks the exact identity after every read-only command. It emits one concise
`PASS` or `FAIL` result and preserves the complete log.

### `ods t1 backup`

Create and verify a quiesced foreign-to-managed-default backup:

```sh
ods t1 backup --instance <exact-foreign-instance-id>
```

The command has no destination argument. The destination root is fixed to
`$HOME/.local/state/ods/backups/tier1`, and each verified backup is published atomically under
`<source-instance-id>/<archive-sha256>/`. A failed run removes its staging directory and never
publishes an archive/manifest pair.

The source is selected only by its exact gateway instance ID. The target is resolved only from the
complete managed `default` role in ODS state and is required to retain exact managed-default
occupancy throughout. Neither sandbox is adopted, uploaded to, copied into, reconciled, mutated, or
deleted. The existing foreign source is never selected by its physical name, and `default` never
becomes deletable.

The only allowlisted guest source root is `/sandbox`. The command performs three complete
metadata-and-checksum inventory passes around a single read-only tar stream. The first two passes
must match before streaming; the third must match after streaming and is used to verify the
archive. Every guest execution resolves the exact ID to its current unique physical name, uses
`--no-tty --no-login-shell`, and rechecks exact identity and `Ready` phase afterward.

Quiesced backup is intentionally stricter than migration preflight:

- every source symlink is recorded with its exact target but is never followed or placed in the
  archive;
- every FIFO, socket, block, or character device fails closed, and every symlink or special archive
  entry fails closed;
- hard-linked regular source files are valid and are archived as independent regular-file members;
  link topology is not reconstructed;
- eligible entries are regular files and directories only;
- credential-shaped files and Tier1-managed files are excluded from both checksumming and archive
  membership;
- duplicate, unnormalized, non-UTF-8, unsafe, unreadable, incomplete, and oversized inventory state
  fails closed.

The streamed archive contains only allowlisted directories and eligible regular files. The command
records each file's path, size, canonical octal mode, and SHA-256; records archive size and
SHA-256; records every source symlink's path, size, mode, and exact target without following it;
and verifies every archive member against the third quiesced pass without extracting the archive.
Hard-linked regular source paths remain distinct logical files in the archive. It writes
`backup.tar` and a closed `backup.json` manifest with mode `0600` inside a `0700`
destination directory. The manifest also records the exact source and target IDs, physical names,
reviewed manifest digest, creation plan hash, exclusions, three-pass count, and canonical backup
hash.

Restoration, migration execution, adoption, deletion, and Tier2 work remain unimplemented. The
backup is never extracted automatically, and both sandboxes must remain preserved until a separate
reviewed migration milestone.

### M5.3 Mac quiesced-backup acceptance gate

The current Mac acceptance command is:

```sh
ODS=/tmp/ods CHECKOUT="$HOME/src/openshell-dev-setup" \
  SOURCE_INSTANCE_ID=4071fa3f-2a21-4108-8d50-d122eafac2c8 \
  "$CHECKOUT/scripts/mac-quiesced-backup-gate.sh"
```

`ODS`, `CHECKOUT`, and `SOURCE_INSTANCE_ID` are explicit inputs. The gate verifies the reviewed
binary checksum, profile manifest digest, clean checkout, and OpenShell `0.1.11`. It runs the
read-only M5.2 preflight before and after backup, requires the same plan hash, runs only the
exact-ID M5.3 backup command, verifies `backup.json` and the archive checksum, lists the tar
without extraction, and proves gateway, sandbox, provider, base-policy, and effective-policy
snapshots unchanged. It intentionally does not compare the entire ODS state directory because the
backup is the expected host-side state change. It emits one concise `PASS` or `FAIL` result and
preserves the complete log. It does not run the older drift-inducing `scripts/mac-gate.sh`.
Do not run the gate while the foreign source is in active use. A source that changes between
inventory passes must fail closed; quiescence is a prerequisite, not an optional retry behavior.

### `ods t1 migration-plan`

The current implementation is M5.5. It is complete but transitional: its occupied-target overlay
model and closed managed-toolchain symlink allowlists are not the final migration design. Do not
extend those allowlists or treat every same-path file overlap as a user-data collision. M5.6 will
replace this behavior with target-agnostic, classification-based, read-only planning while leaving
migration execution unimplemented.

Render a read-only, checksum-bound migration plan:

```sh
ods t1 migration-plan \
  --instance <exact-foreign-instance-id> \
  --backup-sha256 <sha256:accepted-backup-archive-checksum>
```

For the accepted M5.3 backup, the exact command is:

```sh
ods t1 migration-plan \
  --instance 4071fa3f-2a21-4108-8d50-d122eafac2c8 \
  --backup-sha256 sha256:408224de3c360eaf86ecd5bd76e2e6b8d50f3ebd97bd15eb410974f28c52269d
```

The command locates the backup only at the fixed ODS backup root using the exact source instance ID
and accepted archive checksum. It verifies the backup manifest's canonical hash, archive size,
archive checksum, file modes, file sizes, file checksums, directory set, exclusions, and archive
membership without extracting the archive. It also verifies that the backup binds to the exact
foreign source ID, the exact managed-default target ID and name, the reviewed manifest digest, and
the creation plan hash.

The source is selected only by its exact gateway instance ID. M5.5 never inventories or reads guest
content from the foreign source, so it does not assume that the live source is quiescent. The
managed default is resolved only from complete ODS state plus exact occupancy checks.

The command performs two complete managed-target metadata-and-checksum passes. Both passes must
match, and the target fails closed on unsafe paths, nested directory mount points, special files,
zero hard-link counts, duplicate paths, missing checksums, malformed records, or inventory output
above the reviewed 250,000-record or 64 MiB limits. Target files, directories, and symlinks are
recorded with paths, sizes, modes, classifications where applicable, checksums for eligible files,
exact targets for symlinks, credential-shaped exclusions, and Tier1-managed exclusions.

Target symlinks are eligible only when their path and target match one of these closed reviewed
managed-toolchain families:

- the standard Rustup proxies under `/sandbox/.cargo/bin/`, each with target `rustup`;
- installations of the tools declared by the reviewed `guest/mise/config.toml`, where a link must
  resolve within that tool's `/sandbox/.local/share/mise/installs/<tool>/` root; a Rust version
  directory may instead resolve to `/sandbox/.cargo/bin`;
- Mise tracked-config links under `/sandbox/.local/state/mise/tracked-configs/`, each pointing
  exactly to the reviewed Mise configuration destination;
- Mise shims under `/sandbox/.local/share/mise/shims/`, each with the exact reviewed base-image
  launcher target `/usr/local/bin/mise` or `/usr/local/sbin/mise`;
- Codex standalone-package links under `/sandbox/.codex/packages/standalone/` or
  `/sandbox/.local/bin/codex`, resolving within the standalone package root; and
- the `/sandbox/.local/bin/claude` launcher, resolving within
  `/sandbox/.local/share/claude/versions/`.

An internal target link must recursively resolve through complete inventory state to an existing
regular file or directory, remain inside its family root, and avoid cycles and special files.
External targets are rejected except for the exact reviewed Mise launcher pair above. Unsafe,
unknown, external, special, duplicate, incomplete, or oversized target state fails closed.

Any backup content path that collides with an incompatible existing target path is reported as a
blocking collision. Identical backup and target directory paths are not collisions because the
future restore can populate the existing directory. Identical backup and target symlink records
are not collisions. Collisions do not prevent M5.5 from emitting a plan, but every future
migration executor must treat a blocking collision as a precondition failure.

The output is a canonical typed plan containing the exact source and target identities, reviewed
and creation hashes, accepted archive and backup hashes, backup counts, target counts, backup and
target exclusions, blocking collisions, exact future restore and verification commands, and a
canonical plan hash. M5.5 executes zero commands. It does not extract, restore, copy, upload,
adopt, reconcile, mutate, stop, or delete either sandbox, and it does not make `default` deletable.
The planned `migration-restore` and `migration-verify` commands are unimplemented future commands.

### `ods t1 verify`

Compare live tier1 state against the reviewed manifest.

It should report:

- image reference and VM image identity,
- base policy,
- effective policy,
- attached providers,
- managed guest files,
- pinned adapter,
- exact tool versions,
- unknown extra providers or policy layers,
- whether the state is healthy, drifted, incomplete, or unauditable.

Guest-reported hashes and tool versions are informational. Security-sensitive image and provider
checks must use host-side metadata wherever possible; the guest marker is not part of the trust
decision.

## 7. Drift and Remediation Matrix

| Drift class | Example | Expected action |
| --- | --- | --- |
| Immutable security state | Image digest or filesystem policy mismatch | Explicit migrate; never hot-edit |
| Base network policy | Curated egress rule mismatch | Explicit reviewed policy apply |
| Effective policy | Provider layers or local overlays differ | Explicit reconcile or removal |
| Managed guest file | Pinned dotfile or adapter mismatch | Explicit reconcile |
| Mutable userland | Tool version differs after `mise upgrade` | Advisory unless pinned by the manifest |
| Provider identity | Same name but different profile or endpoint | Fail closed |
| Extra provider | Unlisted provider attached | Explicit removal plan |
| Unknown or unauditable | State cannot be reconstructed from host metadata | Fail closed |

`ods` must never silently heal drift.

## 8. Provider Identity

Attaching a provider by name is insufficient.

For every required provider, `ods` must verify:

- provider name,
- profile ID,
- profile hash,
- provider type,
- endpoint host,
- credential placement,
- workspace,
- attachment state.

If the live provider has the expected name but a different profile, scope, endpoint, or placement, `ods` must fail closed and print the mismatch.

`ods` must never create providers, read Keychain entries, or receive real credentials.

### Future tier1 deletion

Deletion is intentionally deferred from the initial implementation. When added, it should support only:

```text
ods t1 delete --role test --instance <exact-instance-id>
```

Before showing the plan, `ods` must cross-check all of these values from host state and gateway metadata:

- host-state instance ID,
- gateway sandbox ID,
- logical role,
- manifest digest and plan hash,
- provider identities,
- creation metadata.

If any value is missing, mismatched, ambiguous, or unauditable, deletion fails closed. The command must refuse for `default`, adopted sandboxes, foreign sandboxes, and any sandbox whose host-state provenance is not `ods`-created `test`.

The deletion plan may contain only fixed `sync`, `stop`, and `delete` operations against that exact ID. It must require the operator to type the exact instance ID, and it must never accept a prefix, name-only selector, wildcard, or `--all`.

## 9. Future Tier2 Flow

Tier2 automation is intentionally deferred. The future design must satisfy these constraints first.

### Request files are untrusted

A sandbox may write a bounded, canonical JSON request under a fixed path. The request may contain only:

- request ID,
- profile enum,
- reason,
- desired lease duration,
- task label.

It must not contain:

- filesystem paths,
- commands,
- environment variables,
- provider names,
- image refs,
- policy names,
- host destinations.

### Approval is hash-bound

`ods` must snapshot the request file, validate it, display it with control characters escaped, and bind approval to both:

- the request snapshot hash,
- the generated plan hash.

Before execution, `ods` revalidates the request and plan. Any mismatch requires a new review.

### Seed and harvest are profile-fixed

Seed and harvest filenames must be fixed in the manifest, not selected by the guest. A tier2 profile defines:

- sandbox name prefix,
- policy,
- providers,
- image digest,
- seed bundle name,
- harvest bundle name,
- maximum lease,
- allowed task commands.

### Cleanup is exact-ID

All future deletion, tier1 or tier2, must cross-check:

- host state instance ID,
- gateway sandbox ID,
- logical role,
- provider set,
- profile,
- creation time,
- harvest status.

It must never infer ownership from a name prefix. Until automatic enforcement exists, the field is “cleanup due,” not “expiry.”

The tier1 rule is narrower still: ordinary tier1 deletion is never implemented. Only the `test` role can be deleted, and only after the exact-ID checks above succeed.

## 10. Backup and Migration

Migration execution remains a future phase. M5.1 supplies the read-only preflight and M5.3 supplies
the quiesced backup described in the command surface.

M5.6 must replace the transitional M5.5 occupied-target overlay direction with target-agnostic,
classification-based planning:

- backup must use a fixed destination root and allowlisted source paths,
- reject special files and archive symlinks while recording source symlinks without following them,
- exclude credential-shaped files,
- require a quiesced source,
- record checksums,
- verify the backup,
- never extract untrusted archives automatically,
- treat historical target, manifest, and creation-plan fields as provenance rather than future-target
  requirements,
- restore only user-created state,
- let the current base image, reviewed profile, policies, providers, ODS-managed files, and
  generated tool state remain target-authoritative,
- classify collisions rather than treating every file overlap as a hard blocker,
- bound human-readable collision output while preserving a canonical hash over the complete plan,
- retain the old sandbox until a separate exact-ID delete.

Migration should model `tier1` as a logical role with instance UIDs, not a fixed physical name.

## 11. Guest Adapter

The existing `guest/llm-scrubd.py` is an availability adapter, not a trust boundary.

The design must:

- pin its source hash,
- verify the installed copy,
- require loopback binding in production,
- bound request and decompressed body sizes,
- restrict accepted methods and path prefixes,
- fail closed on malformed framing,
- identify the running daemon, not just a listening port.

OpenShell remains the credential and network-policy boundary.

## 12. Safety Rules

- `ods` is an allowlist front end, not a parameter passthrough.
- Every mutating command prints the exact typed `argv` plan before execution.
- Execution requires interactive confirmation.
- Non-TTY execution must fail rather than bypass confirmation.
- No `--yes` flag.
- Destructive commands require typing the exact sandbox instance ID.
- No arbitrary commands, environment variables, policies, providers, image refs, or host paths.
- No host bind mounts.
- No daemon or network endpoint.
- Missing secrets fail closed.
- Drift is reported, not silently repaired.
- No name-prefix or `--all` cleanup.
- Foreign and adopted sandboxes are never mutated by lifecycle commands.
- `default` is never eligible for deletion.
- Test-role deletion is unavailable until create, resume, and verify are proven.
- The repo runbooks remain the source of truth.

## 13. Implementation Phases

The implementation language is Rust. `docs/ods-implementation.md` is the durable milestone tracker and must be updated in the same commit as each implementation change.

### Phase 0 — Manifest and state

- Define `ods.lock.yaml`.
- Define host-state schema.
- Implement canonical policy hashing.
- Implement provider identity validation.

### Phase 1 — Read-only core

- Implement `ods status`.
- Verify the Mac VM driver's host-side image identity.
- Implement `ods t1 plan`.
- Compare rendered commands against a mock OpenShell CLI.

### Phase 2 — Tier1 creation

- Implement explicit transaction journaling.
- Implement metadata-only `t1 adopt` for the protected `default` role.
- Implement `t1 create`.
- Implement `t1 resume`.
- Implement `t1 verify`.

### Phase 3 — Disposable test-role deletion

- Implement `t1 delete --role test` only.
- Prove that `default`, adopted, foreign, missing, and ambiguous state cannot be selected.

### Phase 4 — Tier1 lifecycle

- Add named policy variants.
- Add explicit profile resolution, installation, and release packaging.
- Make the protected `default` daily-driver role operational.
- Add explicit reconciliation.

### Phase 5 — Backup and migration

- Add exact-instance, read-only migration preflight.
- Add quiesced backup.
- Add target-agnostic, classification-based, read-only migration planning.
- Add migration execution only after the classified plan is reviewed.

### Phase 6 — Tier2 pilot

- Add request-file schema and snapshot hashing.
- Add plan-bound approval.
- Add fixed seed/harvest paths.
- Add exact-ID cleanup.

## 14. Verification Strategy

- Offline schema fuzzing must reject unknown fields, mutable tags, relative paths, oversized strings, and secret-shaped values.
- Plan tests must compare typed command objects, not shell strings.
- State-machine tests must inject failure after every phase.
- Provider tests must simulate same-name/different-profile collisions.
- VM identity tests must simulate exact matches, identity drift, missing state, unsafe IDs, and
  symlinked metadata. They must also treat a stopped managed sandbox as unauditable.
- Drift tests must distinguish immutable, policy, provider, guest-file, and userland drift.
- Adoption tests must prove the operation writes metadata only and refuses role collisions.
- Cleanup tests must prove default, adopted, foreign, missing, ambiguous, and mismatched-ID sandboxes cannot be selected.
- Migration-preflight tests must prove exact foreign-instance selection, exact managed-default
  resolution, two-pass checksum stability, unsafe-file rejection, credential and managed-path
  exclusion, classification, destination collisions, and zero executed commands.
- Adapter tests must cover body limits, malformed framing, loopback enforcement, and stale-process detection.
- End-to-end acceptance must start with `status` and `plan`, which cause no mutation.

### M1.3 read-only host gate

The M1.3 host gate runs from the Mac host, not from inside the current tier1. It proves that
`status` and `plan` are read-only and that the existing sandbox remains untouched.

First create the host-local endpoint configuration without committing it:

```sh
mkdir -p "$HOME/.config/ods"
chmod 0700 "$HOME/.config/ods"
cat > "$HOME/.config/ods/config.yaml" <<'EOF'
llm_host: <internal-endpoint-host>
vm:
  state_dir: /opt/homebrew/var/openshell/vm-driver
  image_account: image-account
EOF
chmod 0600 "$HOME/.config/ods/config.yaml"
```

Then capture before/after snapshots and run the two read-only commands:

```sh
cargo build --locked

openshell sandbox list -o json --workspace default --color never > /tmp/ods-sandboxes.before.json
openshell sandbox provider list tier1 -o json --workspace default --color never > /tmp/ods-tier1-providers.before.json
if [ -d "$HOME/.local/state/ods" ]; then
  find "$HOME/.local/state/ods" -type f -exec shasum -a 256 {} + | sort > /tmp/ods-state.before
else
  printf '%s\n' 'no-ods-state' > /tmp/ods-state.before
fi

./target/debug/ods status
./target/debug/ods t1 plan --role test

openshell sandbox list -o json --workspace default --color never > /tmp/ods-sandboxes.after.json
openshell sandbox provider list tier1 -o json --workspace default --color never > /tmp/ods-tier1-providers.after.json
if [ -d "$HOME/.local/state/ods" ]; then
  find "$HOME/.local/state/ods" -type f -exec shasum -a 256 {} + | sort > /tmp/ods-state.after
else
  printf '%s\n' 'no-ods-state' > /tmp/ods-state.after
fi

cmp /tmp/ods-sandboxes.before.json /tmp/ods-sandboxes.after.json
cmp /tmp/ods-tier1-providers.before.json /tmp/ods-tier1-providers.after.json
cmp /tmp/ods-state.before /tmp/ods-state.after
```

`ods status` must report the existing `tier1` as `foreign`, and both command outputs must leave the
sandbox and host-state snapshots byte-for-byte unchanged.

The later end-to-end host smoke test extends this gate with adoption, create, verify, and exact-ID
delete only after those milestones are implemented and their gates pass.

### M1.4 provider-identity host gate

The Mac does not install Rust, Cargo, or other development dependencies. Build the universal macOS
archive in the Linux development environment, copy both files to the same Mac directory, and run:

```sh
chmod +x run-ods-m14.sh
bash ./run-ods-m14.sh ./ods-provider-identity-macos-universal.tar.gz
```

The script verifies the archive checksum, extracts a self-contained repository snapshot and binary,
ad-hoc signs the binary, and writes the host-local LLM configuration with `0700`/`0600` modes. It
captures gateway, provider-list, provider-profile, and host-state snapshots before and after
`ods status` and `ods t1 plan --role test`. The gate passes only when both commands exit zero, all
three provider profiles are fully verified, the existing tier1 remains foreign, the plan hash matches
the M1.3 record, the internal host is absent from command output, and every snapshot is unchanged.

### M1.5 VM identity host gate

The Mac still does not need Rust, Cargo, or other development dependencies. Build the universal
archive in the development sandbox, copy both files to the same Mac directory, and run:

```sh
chmod +x run-ods-m15.sh
bash ./run-ods-m15.sh ./ods-m15-macos-universal.tar.gz
```

The script verifies the archive checksum, extracts a self-contained repository snapshot and binary,
ad-hoc signs the binary, and updates the ODS host configuration with the exact gateway VM state
directory. It requires a single `Ready` `tier1`, reads the current VM metadata, stages a temporary
`adopted-as-is` ODS state record so the read-only status command exercises the managed-sandbox
path, and removes that synthetic state afterward. It snapshots the gateway, VM metadata, and ODS
state before and after. The gate passes only when the ready-sandbox, image-reference,
image-identity, and recorded-digest checks are all `ok`, and every snapshot is restored unchanged.
Overall status may still fail the synthetic record's provider-identity check; that does not invalidate
the M1.5 image gate.

For a positive Gate G1 fixture without touching the protected `tier1`, create the disposable test
role manually from the manifest's immutable image reference:

```sh
openshell sandbox create --name ods-tier1-test --detach \
  --policy policies/tier1.yaml \
  --from ghcr.io/bbrowning/openshell-dev-base@sha256:42ea2d10bbab1fb0d74fe2ef1fbf8ad499efb06e723723095be109f14a1de79d
```

Wait until its OpenShell phase is `Ready`, then run the gate with:

```sh
ODS_M15_SANDBOX=ods-tier1-test ODS_M15_ROLE=test \
  bash ./run-ods-m15.sh ./ods-m15-macos-universal.tar.gz
```

This operator-created fixture is only for validating M1.5 before M2. It is not an `ods` create or
resume transaction. Preserve the gate output before any manual cleanup of the disposable sandbox.

## 15. Open Questions

- Should the manifest stay in one `ods.lock.yaml` or use `config/ods/`?
- Should tier2 request files be JSON or YAML?
- Should backup use OpenShell file transfer or direct VM-to-VM streaming?
- Which upstream API should expose the requested image, resolved index digest, and selected platform digest so the Mac VM compatibility verifier can become a public, cross-driver check?
