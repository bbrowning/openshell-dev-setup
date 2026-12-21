# `ods` Model

`ods` is a narrow host-side manager for OpenShell sandboxes. It renders and executes reviewed
`openshell` command sequences; it is not a generic OpenShell proxy, daemon, or guest-facing API. Sandbox templates —
image, policy, guest files, providers — live in the digest-pinned catalog (see the
[`openshell-sandbox-catalog`](https://github.com/bbrowning/openshell-sandbox-catalog) repository), not in this repository.

## Current state

The catalog/sandbox surface is the only implementation: `ods catalog ...` installs and validates catalogs, and
`ods sandbox ...` implements the full named lifecycle against catalog-pinned templates, including digest-pinned
same-template `ods sandbox preflight` and plan-hash-gated `ods sandbox restore`.

The pre-catalog fixed-role `default`/`test` implementation and the one-time `ods migrate` host migration have been
removed. Host state is schema v3; schema-v1 and schema-v2 state fail closed with a clear error. There is no automatic
rewrite of pre-catalog state.

## Catalog registry

`ods catalog install <https-git-url> --git-ref <ref> [--path <dir>] --alias <alias>` installs a catalog:

- The registry lives at `~/.config/ods/catalogs.yaml` (directory mode 0700, file mode 0600).
- Installed content is content-addressed under `~/.local/share/ods/catalogs/<catalog-digest>`; reinstalling the same
  digest never overwrites existing content.
- The record pins the source URL, the requested ref, the exact resolved commit, the path inside the repository, and
  the catalog digest (the canonical hash of the catalog manifest).
- `ods catalog list` re-hashes the installed root and prints the pinned identities; a content mismatch fails closed.
- `ods catalog validate [path]` validates a catalog checkout (defaults to the current directory) without installing it. Validation fails closed on an unusable gateway name prefix: `prefix + 1 byte separator + the 6-byte minimum unique suffix must fit OpenShell's 19-character gateway name limit`. The rule is checked before any gateway mutation, so an over-long prefix is a catalog authoring error, not a create-time surprise.

Every sandbox created from an installed catalog records the catalog digest, source, ref, commit, template name, the
template digest, and the resolved image digest. Verification and reconcile resolve content strictly through the
recorded catalog digest in the installed root — never through an alias, a name, or a re-resolved ref.

## Core model

A sandbox has three distinct identifiers:

- **Logical name:** the mutable human-friendly label used by operator tooling, such as `foo`.
- **Gateway physical name:** the immutable OpenShell sandbox name used by `openshell` commands.
- **Gateway instance ID:** the immutable safety handle used for every selection, mutation, and
  audit record.

ODS state is keyed by an internal `managed_id`, with unique indexes on the current logical name and
instance ID:

```yaml
schema_version: 3
sandboxes:
  - managed_id: sbx_018f01...
    name: foo
    gateway_name: ods-foo-7f3a
    instance_id: 018f01...
    provenance: ods-created
    transaction_phase: complete
    catalog_digest: sha256:...
    catalog_source: https://github.com/example/openshell-sandbox-catalog.git
    catalog_ref: v1.0.0
    catalog_commit: 018f01...
    template_name: alpha
    template_digest: sha256:...
    plan_hash: sha256:...
    resolved_image_digest: sha256:...
```

Every record also carries provider identities, approved requests, backup and restore metadata
where present, and creation/update timestamps. The internal `managed_id` is `sbx_` followed by 64 lowercase
hexadecimal characters. State validation enforces unique `managed_id`, logical-name, and
instance-ID indexes. Name lookup fails closed on absence or ambiguity, while rename and recreate
use the exact `managed_id` of the selected record.

There is no implicit default and no fixed count. There may be zero, one, five, or more managed
records. A command that accepts `--name foo` must resolve exactly one current record; ambiguity or
absence fails closed. Renaming `foo` to `bar` changes only ODS state and never mutates the gateway
sandbox or its recorded creation-plan hash. Creating a new `foo` is possible after the previous
`foo` record is renamed or retired.

A sandbox template is reusable and names its image, policy, guest files, providers, and host substitutions. A template may also
declare an optional `guest_environment` artifact (a host-substituted guest file, e.g. `/sandbox/.llm.env`). When declared, the
create plan renders it with the template's host substitutions (fail-closed: every `<...>` span in the artifact that is non-empty and contains no
ASCII whitespace must be a declared substitution — a malformed or mistyped token such as `<llm_host>` is rejected at catalog validation;
spans with whitespace (`a < b > c`, `< >`, `<>`) are treated as shell syntax and are not tokens; the declared file hash pins the pre-render source), uploads it with its declared mode, and the rendered
bytes are pinned into the plan hash at creation time. The `verify` command does not audit the rendered artifact (same as before this
section existed). When absent, the create plan renders the legacy default (`export LLM_BASE_URL=https://<llm_host>`),
byte-identical to previous catalogs. A
created instance records the template digest, its logical name, physical name, and exact instance ID.

Planned external commands (profile lint/import, provider creation, gateway operations, guest uploads, policy set) all execute with the digest-pinned installed catalog root as their working directory — never with the caller's current directory. Relative catalog paths in the plan (`providers/...`, `policies/...`, `.llm.env`) therefore always resolve against the pinned content that was validated and hashed at install time.

## Command surface

```text
ods catalog install <https-git-url> --git-ref <ref> [--path <dir>] --alias <alias>
ods catalog list
ods catalog validate [path]
ods sandbox list [--managed|--foreign]
ods sandbox show --name <name>
ods sandbox create --catalog <alias> --template <name> --name <name> [--gateway-name <physical-name>]
ods sandbox rename --name <old-name> --to <new-name>
ods sandbox verify --name <name>
ods sandbox reconcile --name <name>
ods sandbox stop --name <name>
ods sandbox start --name <name>
ods sandbox backup --name <name>
ods sandbox backup --instance <exact-instance-id>
ods sandbox preflight --backup <backup-id> --target-name <name>
ods sandbox restore --backup <backup-id> --target-name <name> --plan-hash <plan-hash>
ods sandbox delete --name <name> --instance <exact-instance-id> [--retire-stale-record]
ods sandbox ssh-config --name <name> [--write]
```

`backup`, `preflight`, `restore`, `delete`, `stop`, `start`, `list`, `show`, `rename`, and `ssh-config` are catalog-free: they operate on
host state, the backup, and gateway summaries without loading a catalog. `create` selects the installed catalog by
alias; `verify` and `reconcile` resolve content through the record's pinned catalog digest, with no alias required.

`backup --instance` accepts any exact gateway source, managed or foreign. It never adopts or
mutates the source. `backup --name` resolves exactly one complete ODS-managed record. If the ID is
present in ODS state, ODS records the accepted backup metadata on that managed record; otherwise
the source remains foreign and host state is unchanged. `delete` is available only for ODS-managed records and always
requires the exact instance ID; see the delete contract below. Foreign sandboxes are retired with explicit
operator-reviewed OpenShell commands.

## Host layout

- `~/.config/ods/config.yaml` — host configuration (`llm_host`; the `vm` section — `vm.state_dir` and `vm.image_account` — is optional and only read by hosts running the Apple Silicon `vm` driver, where the `vm-image-identity` verify check applies; `vm.image_account` must be `image-account` when present). Directory mode 0700, file mode 0600. A host without a `vm` section loads fine; `ods sandbox verify` reports `vm-image-identity` as `skipped` and does not fail the health verdict on it.
- `~/.config/ods/catalogs.yaml` — the catalog registry.
- `~/.config/ods/ssh_config` — the managed SSH fragment (see below).
- `~/.local/share/ods/catalogs/<catalog-digest>` — content-addressed catalog installs.
- `~/.local/state/ods/state.yaml` — host state (schema v3) and its mutation lock.
- `~/.local/state/ods/backups/<backup-id>/` — source backups.
- `~/.local/state/ods/backups/restore-reviews/<plan-hash-digest>/review.jsonl` — restore review manifests.

## SSH aliases

OpenShell renders a usable `ssh_config` block for any name it is given without verifying that the
sandbox exists, so the immutable gateway physical name is the only safe input. ODS maintains a
derived fragment at `~/.config/ods/ssh_config` with one `Host ods-<logical>` block per managed
record: it is the OpenShell-rendered physical-name block with only the `Host` line rewritten,
marker-tagged by managed ID, and regenerated from host state on `create`, `rename`, delete, and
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

`ods sandbox ssh-config --name <name>` prints the block without writing anything; `--write`
regenerates the fragment. Records that fail to render keep their previous block; removed records
are dropped. The fragment contains no secrets.

## Safety invariants

- Never infer ownership from a name, physical-name prefix, role, or tier.
- Never select a sandbox by a name when executing a mutation; resolve the name to an exact instance
  ID and revalidate it immediately before each command.
- Never assume there is only one managed sandbox.
- Keep source and target records independent; `foo`, `bar`, and a foreign `sandbox` can coexist.
- Foreign sources are read-only: never adopted, mutated, or deleted through `ods`.
- Bind every restore plan to the target template digest, source instance ID, target instance ID,
  backup checksum, and canonical plan hash.
- Make backup manifests target-independent, so a backup can be restored to any compatible managed
  target.
- Store all state and backups under the host ODS state root with strict path, symlink, permission,
  schema, and duplicate-ID validation.
- Fail closed on duplicate names, duplicate instance IDs, ambiguous gateway summaries, incomplete
  transactions, state drift, or malformed command output.

## Backup contract

Backups live in a content-addressed directory:

```text
~/.local/state/ods/backups/<backup-id>/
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

The source backup manifest is schema v4. It is catalog-independent, stores compact counts and
sidecar checksums, and contains no target instance ID, target name, creation-plan hash, template
digest, or catalog digest. The backup ID is the exact source instance ID plus the archive
SHA-256.

The source root is `/sandbox`. Every ordinary regular file is archived, including `.pem`, `.crt`,
`.key`, `.p12`, `.pfx`, `.npmrc`, `.llm.env`, and session-key files. Directories are archived and
symlinks are recorded. Devices, sockets, FIFOs, unreadable files, and unsafe tar paths fail
closed. No file is omitted because of its path. The backup never contains a target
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

The backup is target-independent and catalog-independent. It preserves source code, tests,
documentation, tokenizer metadata, model caches, public certificates, private keys, session keys,
and every other ordinary regular file regardless of path names. Backup makes no restore or
catalog policy decision.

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
   a collision for each pinned file whose bytes differ from the template's. Pinned files whose
   checksums match are counted, not reported. The target-managed file is always preserved; the
   differing source file is not restored over it.
5. Writes an informational `review.jsonl` and emits a canonical plan hash.

Restore planning does not classify, scan, or redact file contents. Agents see OpenShell
placeholders, never real secrets, so placeholder-heavy files such as `.llm.env` must restore
verbatim instead of tripping content heuristics. ODS is a fleet manager, not an enforcement
layer; secret injection and egress mediation are OpenShell's job.

The review manifest lives at
`~/.local/state/ods/backups/restore-reviews/<plan-hash-digest>/review.jsonl`. Every line is
schema v2 and carries the plan hash, guest path, and record kind (`managed_collision`). The plan
hash binds the backup ID, backup hash, archive checksum, exact source identity, exact target
identity and digests, and every reported collision. Identical pinned files carry no decision and
are only counted in the output.

The restore policy is deliberately simple:

- Restore the archive faithfully, including placeholder credential files and session keys.
- Preserve target-managed pinned files; never let a restore overwrite them.
- Restore symlinks deterministically after regular files, bound to their recorded targets.
- Record the accepted restore plan hash in host state before mutating anything; a restore whose
  recorded plan hash does not match the preflight output fails closed.

## Restore execution

`ods sandbox restore` executes a plan-hash-gated restore:

1. Requires the exact target logical name and the operator-accepted plan hash from `preflight`.
2. Re-resolves the target record, revalidates both exact instance IDs at the gateway, and
   re-verifies the backup manifest and archive checksum.
3. Re-derives the plan and fails closed unless it matches the accepted plan hash.
4. Syncs the target, records the backup metadata and the accepted restore plan (backup ID, plan
   hash, timestamp) in host state schema v3, and only then runs the normal verification.
   State is recorded before verification so it stays truthful even if verification reports drift;
   an unhealthy post-restore verification exits non-zero.

Restore recreates missing directories, files, modes, and symlinks, and ordinary unpinned files are
overwritten with the source versions. It is re-runnable against the same target. The source
sandbox need not exist at restore time; the verified archive is the source of truth. Restore never
writes the pinned managed files, and it never mutates the source. The backup ID and restore plan
are recorded in host state schema v3 as `restore` metadata on the target record.

## Stop and start

`ods sandbox stop --name <name>` and `ods sandbox start --name <name>` stop and start one managed sandbox without
changing host state:

1. The logical name resolves to exactly one ODS-managed record; absence or ambiguity fails closed. Only ODS-created
   records in the `Complete` transaction phase are eligible, and foreign sandboxes are never selected.
2. The recorded exact instance ID is revalidated at the gateway immediately before any mutation; the physical name
   must match the record. Ambiguous or missing instances fail closed without touching the gateway.
3. `stop` syncs the guest first when the phase is `Ready`; an `Error` sandbox is stopped without a sync because the
   guest may be unreachable. `stop` transitions the sandbox to `Stopped`. An already-`Stopped` sandbox is a no-op
   that only revalidates the exact gateway identity.
4. `start` accepts `Stopped` or `Error` and requires the gateway to report `Ready` afterwards. An already-`Ready`
   sandbox is a no-op that only revalidates the exact gateway identity.
5. Neither command modifies host state, the managed SSH fragment, or the recorded creation-plan hash.
6. A failed `start` surfaces the openshell error and leaves the managed record unchanged. When the failure mentions
   an overlay disk size mismatch, follow the recovery steps in `gateway/macos-vm/README.md` and retry.

## Delete contract

`delete` retires one ODS-managed record together with its exact gateway sandbox. It is
catalog-free and always requires the exact gateway instance ID as the safety token:

```text
ods sandbox delete --name foo-retired-20261216 --instance <retired-instance-id>
```

If the gateway no longer reports the exact instance of a `Complete` record at all — for example
the sandbox was deleted out of band — the deletion cannot proceed, and fails closed. Pass
`--retire-stale-record` to acknowledge that the gateway sandbox is gone and retire only the
managed record; the recorded backup and restore pointers are discarded, no gateway mutation is
performed, and no other safety check is relaxed. An interrupted retirement (`deleting` phase)
always completes without the flag.

It:

1. Resolves the logical name to exactly one ODS-managed record in schema-v3 host state; absence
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
instance ID and does not affect any other managed sandbox.

## Mac runtime validation

The Linux builder is authoritative. Build and test the Apple Silicon binary locally before
requesting Mac runtime validation, and record the binary path and SHA-256 in the handoff message.
The Mac is runtime-only: never ask its operator to install Rust, Cargo, Zig, another development
toolchain, or to build `ods`.

Send one focused runtime request at a time. Each request must state its purpose, one concise
`ods` command, the exact expected output, and the one artifact to return if it fails. Wait for the
previous result before sending another request. Accept exact instance IDs as explicit parameters
when a real-host test genuinely needs them. Never ask the Mac operator to mutate a foreign
source sandbox.
