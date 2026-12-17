# Tier1 Foreign-to-Managed Migration

This is the target workflow for moving a hand-created OpenShell tier1 sandbox, such as `tier`, into
a fresh ODS-managed tier1 sandbox while preserving `/sandbox` user content. It works identically
whether the gateway has zero, one, or many tier1 sandboxes.

The command names below are the target `ods` interface described in [`ods.md`](ods.md). The named
lifecycle, source-only backup, restore, and managed exact-ID deletion are implemented, so this
workflow is runnable end to end. The fixed-role migration path is legacy and is not part of this
workflow.

Normal target work uses an installed profile selected with `--profile <alias>` or `ODS_PROFILE`.
`--profile-path <directory>` is a development override that points directly at a profile directory
for `migrate-legacy` development or local checkout testing; it is not an installed-profile alias.
Backup itself is profile-free and can run before any profile is selected.
Restore preflight is also profile-free and uses the exact managed target record.

## 1. Baseline requirements

The migration implementation must:

- remove stale planning notes, delivery ledgers, and role-based migration gates;
- discard path-specific migration exceptions;
- make the named-sandbox design the only migration design;
- do not adopt, rename, stop, or mutate the foreign source.

The foreign source remains foreign and untouched throughout the backup. ODS host state is schema v2
only. A stale schema-v1 state file with no surviving managed records may be removed before the first
named lifecycle operation; otherwise named lifecycle fails closed instead of adopting fixed-role
records.

## 2. Identify the exact source

```text
ods status
ods t1 list --foreign
```

Copy the exact gateway instance ID of the hand-created `tier` sandbox. Do not use its physical name
as a mutation selector. If multiple foreign sandboxes have the same physical name, the instance ID
disambiguates them.

## 3. Quiesce and back up the source

Stop agents, save editor/tmux state, and avoid active builds. Then:

```text
ods t1 backup --instance <source-instance-id>
```

ODS runs `sync`, performs two stable inventory passes, streams `/sandbox`, performs a third pass,
streams the inventory into sidecars, verifies the archive, and prints:

```text
Backup ID: <backup-id>
Archive: ~/.local/state/ods/backups/tier1/<backup-id>/backup.tar
Archive SHA-256: sha256:...
Inventory: inventory.bin
Inventory SHA-256: sha256:...
```

Save the backup ID. The source remains running and unchanged.

The source backup is schema v4 and captures every ordinary regular file, including `.pem`, `.crt`,
`.key`, `.p12`, `.pfx`, `.npmrc`, `.llm.env`, and session-key files. Source code, tests,
documentation, tokenizer metadata, model caches, public certificates, private keys, and every
other ordinary regular file are preserved regardless of path names. Backup does not classify or
drop credentials.

The source backup has no file-count cap; large inventories stream to sidecars and are verified one
record at a time. This is a stable-inventory backup, not a filesystem snapshot:

- a nested mount under `/sandbox` on a different device fails closed; remove the mount first;
- paths and symlink targets must be valid UTF-8 and cannot contain control characters, including a
  `0x1e` inventory delimiter;
- symlinks are recorded but not archived; restore recreates them from the recorded targets;
- hard links are archived as independent regular files;
- extended attributes and ACLs are not preserved;
- drift checks use paths, file types, sizes, modes, and checksums, but not mtimes;
- the protocol performs approximately four to five tree reads and three guest SHA-256 passes, so it
  can take minutes at hundreds of thousands of entries and hours at tens of millions;
- guest sorting uses a 64 MiB buffer and may spill into guest `/tmp`.

No `ODS_PROFILE`, `--profile`, or `--profile-path` option is required for this step.

## 4. Create the managed target

Use the stable logical name you want your tooling to retain. For the first migration this can also
be `tier` even though the foreign source is physically named `tier`, because logical and gateway
names are independent:

```text
ods t1 create --name tier
```

ODS selects a unique immutable gateway physical name unless `--gateway-name` is supplied. It records
the logical name, physical name, exact instance ID, profile digest, image digest, policy, providers,
and creation plan hash. The record is created in the `Verifying` transaction phase; run
`ods t1 verify --name tier` to complete it. A healthy verify flips the record to `Complete`, and
`preflight` and `restore` fail closed on anything less than `Complete`.

## 5. Plan the restore

```text
ods t1 preflight --backup <backup-id> --target-name tier
```

Review:

- source and target exact instance IDs;
- the informational `review.jsonl` manifest at
  `~/.local/state/ods/backups/tier1/restore-reviews/<plan-hash-digest>/review.jsonl`;
- managed-path collisions, where the target-managed file is preserved and the source file is not
  restored over it (only pinned files whose bytes differ from the profile are reported; matching
  pinned files are counted, not reported);
- the decisions bound to the plan hash;
- the plan hash.

Every review line carries the plan hash, guest path, and record kind (`managed_collision`). The
plan hash binds the backup checksum, exact source and target identities, target digests, and every
reported collision. Restore performs no content classification or scanning; placeholder files such
as `.llm.env` restore verbatim. Do not restore until the listed target-managed collisions are the
ones you intend to keep.

No `ODS_PROFILE`, `--profile`, or `--profile-path` option is required for this step.

## 6. Restore and verify

```text
ods t1 restore --backup <backup-id> --target-name tier --plan-hash <plan-hash>
ods t1 verify --name tier
```

`restore` re-verifies the backup and recomputes the plan hash before any write; the supplied
`--plan-hash` must match or restore fails closed. It then revalidates the exact managed target
record and gateway identity, checks restore topology against the live target inventory, uploads the
verified archive into the guest (gateway `exec` stdin is capped at a few MiB), re-hashes it there
before extracting, extracts it skipping the pinned managed files (the target copies stay
untouched), removes the staged archive, recreates the recorded symlinks last, syncs the target,
records the backup ID and accepted restore plan in host state schema v2, and runs the normal
tier1 verification. It is re-runnable; ordinary unpinned files are overwritten with the
source versions. The source sandbox need not exist at restore time; the verified archive is the
source of truth. If post-restore verification reports drift, restore exits non-zero and the
restore is still recorded in host state. The target is the only sandbox mutated. After
verification, connect using the target record's SSH configuration and exercise representative
repos, toolchains, providers, tmux sessions, and harnesses.

`ods t1 verify --name tier` is run as part of restore, so the second command is only needed to
re-check the target later.

For a stable SSH alias that survives recreation, run `ods t1 ssh-config --name tier --write` once
and wire `~/.config/ods/ssh_config` into your SSH setup (one `Include` line, or `ssh -F` per
invocation). The alias `ods-<logical>` always tracks the current exact instance via the
OpenShell-rendered proxy block; see the SSH aliases section in [`ods.md`](ods.md).

## 7. Retain the source as rollback

Keep the foreign `tier` sandbox stopped or running for an agreed soak period. A successful managed
target does not justify deleting the source immediately.

When you are confident, retire the foreign source with an explicit operator-reviewed OpenShell
deletion. ODS does not delete foreign sandboxes.

## 8. Replace a managed sandbox later

To replace a managed sandbox named `foo`:

```text
ods t1 rename --name foo --to foo-retired-20261216
ods t1 backup --name foo-retired-20261216
ods t1 create --name foo
ods t1 verify --name foo
ods t1 preflight --backup <backup-id> --target-name foo
ods t1 restore --backup <backup-id> --target-name foo --plan-hash <plan-hash>
ods t1 verify --name foo
```

Only after acceptance:

```text
ods t1 delete --name foo-retired-20261216 --instance <retired-instance-id>
```

`delete` is profile-free. It resolves `foo-retired-20261216` to exactly one managed record,
requires the exact retired instance ID, tombstones the record into the `deleting` phase, deletes
the gateway sandbox only if that exact instance is still reported with the recorded physical
name, removes the record, and refreshes the managed SSH fragment. If the command is interrupted,
re-run it with the same `--name` and `--instance`; a tombstoned record whose gateway instance is
already gone is completed by the re-run. If the gateway sandbox is deleted out of band before
`delete` runs, the record is orphaned and `delete` fails closed; pass `--retire-stale-record` to
acknowledge the loss and retire only the managed record, discarding its backup and restore
pointers. The foreign source is never touched by `delete`.

This sequence preserves the stable `foo` name in tooling while every mutation remains bound to the
exact instance ID of the specific old or new sandbox.

The rename itself changes only the mutable ODS logical name. It does not stop, mutate, or rename the
gateway sandbox, and it does not invalidate the recorded creation-plan hash for the retired record.
