# `ods` Named Tier1 Model

`ods` is a narrow host-side manager for OpenShell sandboxes. It renders and executes reviewed
`openshell` command sequences; it is not a generic OpenShell proxy, daemon, or guest-facing API.

## Current state

The named vertical slice described below is the only tier1 lifecycle implementation. The legacy
fixed `default`/`test` role pair and its foreign-to-`default` migration path have been removed,
along with the fixed-role `plan`, `resume`, `migration-preflight`, and `migration-plan` commands.
Schema-v1 host state remains unsupported.

The historical gate scripts and progress ledgers were removed so this document is the single
source of truth. The named state and CLI vertical slice is implemented, including managed
exact-ID deletion.

The schema-v2 named-state and reusable-template data model is implemented.
It supports zero, one, or many tier1 records and the named lifecycle commands `list`, `show`,
`create`, `rename`, `verify`, `reconcile`, `backup`, `preflight`, `restore`, and `delete`.
Profile-free source-only backup and restore preflight and plan-hash-gated restore are implemented;
managed exact-ID deletion is too. `ods status` remains as the transitional, schema-v1-manifest
status report; it will move to the named model when the manifest moves to schema v2.

The schema-v3 catalog/sandbox surface (`ods sandbox`) implements the same named lifecycle against
catalog-pinned templates, including digest-pinned same-template `ods sandbox preflight` and
plan-hash-gated `ods sandbox restore` (see docs/environment-catalog-migration.md). The tier1
plumbing below stays for the coexisting legacy surface until the legacy-removal milestone.

## Profile selection

Normal work selects an installed profile with `--profile <alias>` or `ODS_PROFILE`.
`--profile-path <directory>` is a development override that points directly at a profile
directory; use it for local checkout testing. It is not an installed-profile alias, and it does
not change the host state or gateway identity used for exact-instance safety checks.

During the transition, a development profile may contain the checked-in schema-v1
`ods.lock.yaml`; named commands roll that manifest up to one tier1 template. This manifest
transition does not make schema-v1 host state acceptable.

`backup`, `preflight`, and `restore` are profile-free. A profile describes the managed target and
is selected when creating, verifying, or reconciling that target; restore preflight and restore use
the exact target record in schema-v2 host state rather than a profile.

## Core model

A tier1 sandbox has three distinct identifiers:

- **Logical name:** the mutable human-friendly label used by operator tooling, such as `foo`.
- **Gateway physical name:** the immutable OpenShell sandbox name used by `openshell` commands.
- **Gateway instance ID:** the immutable safety handle used for every selection, mutation, and
  audit record.

ODS state is keyed by an internal `managed_id`, with unique indexes on the current logical name and
instance ID:

```yaml
schema_version: 2
sandboxes:
  - managed_id: t1_018f01...
    name: foo
    gateway_name: ods-foo-7f3a
    instance_id: 018f01...
    provenance: ods-created
    transaction_phase: complete
    template_name: tier1
    manifest_digest: sha256:...
    plan_hash: sha256:...
    template_digest: sha256:...
    resolved_image_digest: sha256:...
```

Every record also carries provider identities, approved requests, backup and restore metadata
where present, and creation/update timestamps. The internal `managed_id` is `t1_` followed by 64 lowercase
hexadecimal characters. State validation enforces unique `managed_id`, logical-name, and
instance-ID indexes. Name lookup fails closed on absence or ambiguity, while rename and recreate
use the exact `managed_id` of the selected record.

ODS state is schema v2 only. A stale schema-v1 state file that contains no surviving managed
records may be removed before the first named lifecycle operation; otherwise named lifecycle fails
closed rather than adopting or inferring ownership from schema-v1 records.

There is no implicit default and no fixed count. There may be zero, one, five, or more tier1
records. A command that accepts `--name foo` must resolve exactly one current record; ambiguity or
absence fails closed. Renaming `foo` to `bar` changes only ODS state and never mutates the gateway
sandbox or its recorded creation-plan hash. Creating a new `foo` is possible after the previous
`foo` record is renamed or retired.

The reviewed profile describes a tier1 **template**, not a fixed set of roles. `ods.lock.yaml` must
therefore move from `roles:` to a reusable `sandbox_templates:` section. A created instance records
the template digest, its logical name, physical name, and exact instance ID.

The v2 template manifest uses the same reviewed image, policy, guest-file, provider, and host
substitution data, but replaces role entries with:

```yaml
schema_version: 2
sandbox_templates:
  - name: tier1
    gateway_name_prefix: ods-tier1
    deletion_policy: managed
    policy_variant: tier1
    providers: [...]
```

Template names and provider identities are unique. A template digest is the canonical SHA-256 of
the selected template. The checked-in `ods.lock.yaml` remains schema 1 while the manifest moves
to schema v2; the schema-v2 parser and legacy manifest roll-up are available for the transition.

## Target commands

```text
ods status
ods t1 list [--managed|--foreign]
ods t1 show --name <name>
ods t1 create --name <name> [--gateway-name <physical-name>]
ods t1 rename --name <old-name> --to <new-name>
ods t1 verify --name <name>
ods t1 reconcile --name <name>
ods t1 backup --name <name>
ods t1 backup --instance <exact-instance-id>
ods t1 preflight --backup <backup-id> --target-name <name>
ods t1 restore --backup <backup-id> --target-name <name> --plan-hash <plan-hash>
ods t1 delete --name <name> --instance <exact-instance-id>
ods t1 ssh-config --name <name> [--write]
```

`backup --instance` accepts any exact gateway source, managed or foreign. It never adopts or
mutates the source. `delete` is available only for ODS-managed records and always requires the
exact instance ID; see the delete contract below. Foreign sandboxes are retired with explicit
operator-reviewed OpenShell commands after the managed replacement has been verified.

`backup --name` resolves exactly one complete ODS-managed record. `backup --instance` resolves the
exact gateway ID without using a logical or physical name as an ownership signal. If the ID is
present in tier1 state, ODS records the accepted backup metadata on that managed record; otherwise
the source remains foreign and host state is unchanged.

`list`, `show`, `rename`, `backup`, `preflight`, `restore`, `delete`, and `ssh-config` remain
profile-free: they operate on host state, the backup, and gateway summaries without loading a
reviewed profile.
`create`, `verify`, and `reconcile` require an explicit profile selection because they validate or
execute the reviewed template.

## SSH aliases

OpenShell renders a usable `ssh_config` block for any name it is given without verifying that the
sandbox exists, so the immutable gateway physical name is the only safe input. ODS maintains a
derived fragment at `~/.config/ods/ssh_config` with one `Host ods-<logical>` block per managed
record: it is the OpenShell-rendered physical-name block with only the `Host` line rewritten,
marker-tagged by managed ID, and regenerated from host state on `create`, `rename`, and
`ssh-config --write`. The alias fails closed at connect time like any stale block, and recreate
re-renders it automatically; no manual ssh_config maintenance is required. The `openshell
ssh-proxy` `ProxyCommand` re-verifies the gateway-published host key on every connection, so
recreate never leaves a stale key. `~/.ssh/config` is never modified by ODS; wiring is a one-time
operator choice:

- `Include /absolute/path/to/.config/ods/ssh_config` as the first line of `~/.ssh/config`
  (tilde in the `Include` path is unreliable, and placement matters because the first value
  obtained for a parameter wins), or
- `ssh -F ~/.config/ods/ssh_config <alias>` per invocation, or
- `git config --global core.sshCommand 'ssh -F ~/.config/ods/ssh_config'` for git remotes.

`ods t1 ssh-config --name <name>` prints the block without writing anything; `--write`
regenerates the fragment. Records that fail to render keep their previous block; removed records
are dropped. The fragment contains no secrets.

## Safety invariants

- Never infer ownership from a name, physical-name prefix, role, or tier.
- Never select a sandbox by a name when executing a mutation; resolve the name to an exact instance
  ID and revalidate it immediately before each command.
- Never assume there is only one tier1 sandbox.
- Keep source and target records independent; `foo`, `bar`, and a foreign `tier` can coexist.
- Bind every restore plan to the target manifest digest, source instance ID, target instance ID,
  backup checksum, and canonical plan hash.
- Make backup manifests target-independent so a backup can be restored to any compatible managed
  tier1 target.
- Store all state and backups under the host ODS state root with strict path, symlink, permission,
  schema, and duplicate-ID validation.
- Fail closed on duplicate names, duplicate instance IDs, ambiguous gateway summaries, incomplete
  transactions, state drift, or malformed command output.

## Backup contract

Backups live in a content-addressed directory:

```text
~/.local/state/ods/backups/tier1/<backup-id>/
  backup.tar
  backup.json
  inventory.bin
  checksums.bin
```

A backup records:

- exact source instance ID and physical name,
- streamed source inventory with regular-file checksums, modes, hard-link counts, and exact symlink
  targets,
- the backup tar checksum and byte size,
- counts and checksums for every streamed sidecar,
- the quiescence protocol and pass hashes.

The source backup manifest is schema v4. It is profile-independent, stores compact counts and
sidecar checksums, and contains no target instance ID, target name, creation-plan hash, template
digest, or profile manifest digest. The backup ID is the exact source instance ID plus the archive
SHA-256.

The source root is `/sandbox`. Every ordinary regular file is archived, including `.pem`, `.crt`,
`.key`, `.p12`, `.pfx`, `.npmrc`, `.llm.env`, and session-key files. Directories are archived and
symlinks are recorded. Devices, sockets, FIFOs, unreadable files, and unsafe tar paths fail
closed. No file is omitted because of its path or profile. The backup never contains a target
instance ID.

The consistency protocol is:

1. Ask the operator to stop agents and save interactive sessions.
2. Resolve and revalidate the exact source instance ID.
3. Run `sync` in the source.
4. Perform two complete streaming metadata-and-checksum inventory passes.
5. Stream a deterministic tar archive while the second inventory remains valid.
6. Perform a third complete inventory pass and fail if either boundary changed.
7. Verify archive entries against the manifest and SHA-256 checksum.
8. Atomically publish `backup.tar`, `backup.json`, and the two sidecars.

This is a stable-inventory backup, not a filesystem snapshot. A source that keeps writing can make
it fail; it cannot make it silently succeed. If OpenShell later exposes a stopped-sandbox snapshot
API, it can replace steps 4–6 without changing the backup format.

Interrupting a backup (for example with Ctrl-C or a kill) publishes nothing. At most a `.tmp*`
staging directory holding in-progress inventory sidecars is left under the backup root; it is
safe to remove when no backup is running.

Source backup has no file-count cap. Metadata, checksums, archive creation, archive verification,
and drift comparison stream one record at a time; growth is bounded by available host disk, guest
sort capacity, and time rather than an inventory-entry limit.

The backup is target-independent and profile-independent. It preserves source code, tests,
documentation, tokenizer metadata, model caches, public certificates, private keys, session keys,
and every other ordinary regular file regardless of path names. Backup makes no restore or
profile policy decision.

Source backup has these operational limits:

- A nested directory on a different device under `/sandbox` fails closed; remove the mount before
  backing up the source.
- Paths and symlink targets must be valid UTF-8 and cannot contain control characters. A `0x1e`
  byte also cannot be represented in inventory framing.
- Symlinks are recorded but not archived. Restore recreates them from the recorded targets.
- Hard-linked regular files are archived as independent regular files.
- Extended attributes and POSIX ACLs are not preserved.
- Drift checks compare paths, file types, sizes, modes, and content checksums, but not mtimes.
- The stable-inventory protocol performs approximately four to five full tree reads and three guest
  SHA-256 passes. It can take minutes for hundreds of thousands of entries and hours for tens of
  millions. Guest sorting uses a 64 MiB buffer and can spill into guest `/tmp`.

## Restore contract

`preflight` is read-only with respect to both sandboxes. It:

1. Resolves the target logical name to one complete ODS-managed record.
2. Revalidates the exact source and target gateway instance IDs and physical names.
3. Verifies the backup manifest and archive checksum.
4. Compares the archived regular files against the pinned target-managed guest paths and reports
   a collision for each pinned file whose bytes differ from the profile's. Pinned files whose
   checksums match are counted, not reported. The target-managed file is always preserved; the
   differing source file is not restored over it.
5. Writes an informational `review.jsonl` and emits a canonical plan hash.

Restore planning does not classify, scan, or redact file contents. Agents see OpenShell
placeholders, never real secrets, so placeholder-heavy files such as `.llm.env` must restore
verbatim instead of tripping content heuristics. ODS is a fleet manager, not an enforcement
layer; secret injection and egress mediation are OpenShell's job.

The review manifest lives at
`~/.local/state/ods/backups/tier1/restore-reviews/<plan-hash-digest>/review.jsonl`. Every line is
schema v2 and carries the plan hash, guest path, and record kind (`managed_collision`). The plan
hash binds the backup ID, backup hash, archive checksum, exact source identity, exact target
identity and digests, and every reported collision. Identical pinned files carry no decision and
are only counted in the output.

The restore policy is deliberately simple:

- Restore the archive faithfully, including placeholder credential files and session keys.
- Preserve target-managed pinned files and providers; report source differences as reviewable
  collisions.
- Preserve generated target state when replacing it could break architecture- or image-specific
  tooling; report the collision without a path-specific special case.
- Fail closed on unsafe paths, symlink topology, special files, missing parents, or an unmatched
  plan hash.

`restore` executes only after the operator supplies the accepted `--plan-hash`. It:

1. Recomputes and fully re-verifies the restore plan from the backup, re-hashing the archive.
   The supplied hash must match or restore fails closed before any write. A drifted target
   profile/manifest digest also fails closed.
2. Revalidates the exact managed target record (managed ID, name, physical name, instance ID,
   complete transaction phase) and the gateway identity before any write; the logical name alone
   never authorizes a mutation.
3. Checks restore topology against the live target inventory before any write: no restore path may
   traverse a target or restored symlink or a non-directory parent, no restore directory may land
   on a target non-directory, and no restore file or symlink may land on a target directory.
   Missing parents fail closed.
4. Uploads the already-verified archive into the guest (the gateway `exec` stdin pipe is capped at
   a few MiB, so streaming is impossible) to a backup-derived staging path under `/sandbox`,
   re-hashes it inside the guest and fails closed unless it equals the backup archive SHA-256, then
   extracts it, skipping the pinned managed files (the target copies stay untouched) and never
   applying the source root's mode. The staged archive is always removed afterwards. Directory
   modes and file contents are restored faithfully.
5. Recreates the recorded symlinks last, after every archive member is in place, so the extraction
   never writes through a restored symlink.
6. Syncs the target, records the backup metadata and the accepted restore plan (backup ID, plan
   hash, timestamp) in host state schema v2, and only then runs the normal tier1 verification.
   State is recorded before verification so it stays truthful even if verification reports drift;
   an unhealthy post-restore verification exits non-zero.

Restore recreates missing directories, files, modes, and symlinks, and ordinary unpinned files are
overwritten with the source versions. It is re-runnable against the same target. The source
sandbox need not exist at restore time; the verified archive is the source of truth. Restore never
writes the pinned managed files, and it never mutates the source. The backup ID and restore plan
are recorded in host state schema v2 as `restore` metadata on the target record.

## Delete contract

`delete` retires one ODS-managed record together with its exact gateway sandbox. It is
profile-free and always requires the exact gateway instance ID as the safety token:

```text
ods t1 delete --name foo-retired-20261216 --instance <retired-instance-id>
```

If the gateway no longer reports the exact instance of a `Complete` record at all — for example
the sandbox was deleted out of band — the deletion cannot proceed, and fails closed. Pass
`--retire-stale-record` to acknowledge that the gateway sandbox is gone and retire only the
managed record; the recorded backup and restore pointers are discarded, no gateway mutation is
performed, and no other safety check is relaxed. An interrupted retirement (`deleting` phase)
always completes without the flag.

It:

1. Resolves the logical name to exactly one ODS-managed record in schema-v2 host state; absence
   or ambiguity fails closed. The instance ID argument must equal the record's instance ID;
   anything else fails closed without touching the gateway or the record.
2. Requires a complete transaction (an interrupted retirement left in the `deleting` phase resumes
   instead) and ODS-created provenance; anything else fails closed.
3. Revalidates the exact identity at the gateway immediately before deleting: summaries must be
   unambiguous, the exact instance must be present with the recorded physical name, and it must
   be `Ready` (a `Stopped` sandbox is tolerated only when resuming a tombstoned retirement).
4. Tombstones the record into the `deleting` phase in host state before the gateway is mutated.
5. Runs `sync`, `stop`, and `delete` against the exact instance (a resumed retirement whose
   sandbox is already `Stopped` runs only `delete`), revalidating the identity before and after
   each command.
6. Fails closed if the gateway still reports the exact instance after deletion; the tombstoned
   record is kept and re-running the command completes the retirement.
7. Removes the managed record from host state only after the gateway no longer reports the
   instance, then refreshes the managed SSH fragment so the alias disappears.

Deleting the last record leaves a valid empty state; the logical name is reusable afterwards.
Foreign sandboxes are never selected, mutated, or deleted by `delete`; retire them with explicit
operator-reviewed OpenShell commands. If a tombstoned instance is absent from the gateway, the
deletion already happened at the gateway and re-running completes the record removal.

## Replacement workflow

For a managed sandbox currently named `foo`:

```text
rename foo -> foo-retired-20261216
backup foo-retired-20261216
create foo
verify foo
preflight backup -> foo
restore backup into foo
verify foo
retain foo-retired-20261216 as rollback
delete foo-retired-20261216 only after acceptance
```

The retired record may be renamed again or retained indefinitely. Deleting it requires its exact
instance ID and does not affect any other tier1 sandbox.

## Mac runtime validation

The Linux builder is authoritative. Build and test the Apple Silicon binary locally before
requesting Mac runtime validation, and record the binary path and SHA-256 in the handoff message.
The Mac is runtime-only: never ask its operator to install Rust, Cargo, Zig, another development
toolchain, or to build `ods`.

Send one focused runtime request at a time. Each request must state its purpose, one concise
`ods` command, the exact expected output, and the one artifact to return if it fails. Wait for the
previous result before sending another request. Accept exact instance IDs as explicit parameters
when a real-host test genuinely needs them. Never ask the Mac operator to mutate the foreign
source sandbox.

## Implementation milestones

1. **Complete: clean baseline** — remove stale role-based migration gates, progress ledgers, and
   path-specific exception work.
2. **Complete: schema v2** — add named sandbox records, uniqueness indexes, and managed IDs.
3. **Complete: template profile** — add reusable tier1 templates and the legacy manifest roll-up.
4. **Complete: named lifecycle** — implement `list`, `show`, `create`, `rename`, `verify`, and
   `reconcile` against arbitrary named records.
5. **Complete: source-only backup** — decouple backup from any target and implement the
   stable-inventory contract.
6. **Complete: restore** — implement preflight, managed-collision planning, plan-hash execution,
   symlink recreation, and post-restore verification.
7. **Complete: replacement safety** — managed exact-ID delete with transactional retirement of
   old records (tombstoned `deleting` phase, exact-ID revalidation at the gateway, resumable
   after partial failure).
8. **Complete: acceptance** — exercised on the real host: zero, one, and multiple managed
   records coexisting with a foreign sandbox; foreign source preservation throughout;
   rename/recreate with the restore bound to the recreated exact instance; interrupted backup
   failing closed with no partial publish (only pass-1 sidecar staging files are left behind,
   which may be removed when no backup is running); corrupt-archive fail-closed coverage in the
   integration suite; collision review; and rollback.
9. **Complete: legacy removal** — the fixed-role `default`/`test` lifecycle, creation journal,
   occupancy gate, role-based verification, and the fixed-role `plan`, `resume`,
   `migration-preflight`, and `migration-plan` commands were removed. The schema-v1 manifest
   roll-up and the transitional `ods status` report remain until the manifest moves to schema v2.
