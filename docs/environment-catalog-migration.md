# Environment Catalog Migration

This document is the source of truth for replacing the tier1-specific ODS vertical slice with a generic sandbox catalog and sandbox lifecycle model.

The goal is one team-shared Git repository containing N fully independent sandbox templates. A template may differ in base image, VM resources, policy, providers, guest files, mise toolset, host substitutions, and OpenShell CLI version. Templates may reference common files from the catalog repository, but there is no implicit shared base and no template inheritance.

## Decision summary

- Use `ods catalog` for catalog installation and validation.
- Use `ods sandbox` for sandbox lifecycle commands.
- Keep `sandbox_templates` as the manifest array name.
- Treat each `sandbox_templates` entry as a self-contained environment definition.
- Use one catalog repo named `openshell-sandbox-catalog`.
- Restore only to the exact same template digest in v1.
- Perform local migration with a separate one-time host-side migration flow. The user is the only current operator of this tool.
- Prefer backup-and-restore into a sandbox created from the newly extracted catalog. A new environment may also be created manually and files copied if that proves cleaner.
- Keep `ods status` only if it can become a small, generic, read-only summary. It is not a migration blocker.
- Extract the current tier1 environment into a separate catalog repo rather than continuing to dogfood it from the CLI repo.
- Do not keep legacy tier1 compatibility paths in the long-term implementation.
- Do not infer ownership, restore compatibility, or deletion eligibility from names, prefixes, tags, labels, or catalogs.

## Product model

```text
openshell-sandbox-catalog
  = team-reviewed distribution unit, pinned by commit and manifest digest

  sandbox_templates[]
    = independent environment definitions, each with a canonical template digest

      installed catalog
        = local digest-verified copy referenced by a friendly alias

          ods-managed sandbox
            = one concrete gateway instance tracked by ODS state
```

## CLI shape

Catalog commands:

```text
ods catalog install <git-url> --git-ref <tag-or-branch-or-commit> --alias <alias> [--path <dir>]
ods catalog list
ods catalog validate [<path>]
```

Sandbox commands:

```text
ods sandbox list [--managed|--foreign]
ods sandbox show --name <name>
ods sandbox create --catalog <alias> --template <name> --name <name> [--gateway-name <physical-name>]
ods sandbox rename --name <old-name> --to <new-name>
ods sandbox verify --name <name>
ods sandbox reconcile --name <name>
ods sandbox backup --name <name>
ods sandbox backup --instance <exact-instance-id>
ods sandbox preflight --backup <backup-id> --target-name <name>
ods sandbox restore --backup <backup-id> --target-name <name> --plan-hash <plan-hash>
ods sandbox delete --name <name> --instance <exact-instance-id>
ods sandbox ssh-config --name <name> [--write]
```

Host migration command (one-time, explicit):

```text
ods migrate --from-profile-path <dir> --from-template <name> --catalog <alias> --to-template <name> (--dry-run | --execute)
```

`--dry-run` verifies and prints the plan without writing; `--execute` backs up host state first and rolls back on any failure. Exactly one of the two modes is required. The mapping is always explicit: `--from-template` is the old profile template the managed records pin and `--to-template` is the catalog template it maps onto; nothing is inferred from names, prefixes, roles, or aliases, and anything ambiguous fails closed.

`backup` remains catalog-free and works on foreign or managed sources. `create` requires an explicit catalog and template. `verify`, `reconcile`, and restore resolve the installed content matching the target record's recorded template digest rather than using the caller's current directory. Missing content fails closed with instructions to install the exact catalog revision.

## Installed catalog registry

- `ods catalog install <git-url> --git-ref <tag-or-branch-or-commit> --alias <alias> [--path <dir>]` clones an HTTPS Git repository at `--git-ref`, resolves the ref to an exact commit, and validates the schema-v3 catalog at `--path`. `--path` is a repo-relative directory inside the cloned repository (the repository root by default), with the same semantics as `ods profile install --path`.
- `--git-ref` accepts a tag, a branch, or a full commit SHA. Tags and branches are installed with a single-branch clone; a commit SHA is fetched directly (`git fetch --depth 1 origin <sha>`) and checked out detached. Either way the install records the resolved commit and the catalog digest.
- There is no local-install path. Local checkout validation is `ods catalog validate [<path>]` (default `.`), which validates a checkout in place without installing it.
- The registry lives at `~/.config/ods/catalogs.yaml` (schema version 1, file mode 0600 under a 0700 config directory) and maps a friendly alias to the source URL, ref, resolved commit, repo-relative catalog path, and catalog digest.
- The installed catalog is a local digest-verified copy at `~/.local/share/ods/catalogs/<catalog_digest>/` (mode 0700); the distribution unit is pinned by commit and `catalog_digest`. Reinstalling the same content never overwrites an existing digest root.
- The installed copy is verified against the recorded catalog digest whenever the registry is read (install-time registry validation, `ods catalog list`, and alias resolution); a mismatch fails closed.
- The catalog digest covers the whole semantic catalog manifest and is used for installation, provenance, and audit. Template digests remain the sandbox compatibility boundary.
- Aliases are mutable, human-friendly labels. Ownership and compatibility never derive from the alias, the source URL, or the catalog digest.

## Catalog schema v3

```yaml
schema_version: 3
sandbox_templates:
  - name: tier1
    gateway_name_prefix: ods-tier1
    deletion_policy: managed
    openshell_cli:
      version: "0.1.11"
    image:
      registry: ghcr.io
      repository: example/dev-base
      index_digest: sha256:...
      platform_digests:
        - architecture: amd64
          digest: sha256:...
        - architecture: arm64
          digest: sha256:...
    resources:
      vcpus: 8
      memory_mib: 16384
      overlay_disk_mib: 65536
    base_policy:
      source: repo://policies/base.yaml
      semantic_hash: sha256:...
    guest_adapter:
      source: repo://guest/llm-scrubd.py
      destination: /sandbox/.local/bin/llm-scrubd.py
      hash: sha256:...
      mode: "0755"
    guest_files:
      - source: repo://guest/dev/mise.toml
        destination: /sandbox/.config/mise/config.toml
        hash: sha256:...
        mode: "0644"
    host_substitutions:
      - placeholder: <llm-host>
        host_config_key: llm_host
    policy:
      source: repo://policies/tier1.yaml
      semantic_hash: sha256:...
    providers:
      - source: repo://providers/github.profile.yaml
        id: github
        provider_name: github
        provider_type: github
        credential: GITHUB_TOKEN
        import_global: true
        profile_hash: sha256:...
        category: source_control
        endpoints: [...]
        credentials: [...]
```

Rules:

- Every template is self-contained. No common image, policy, guest files, resources, CLI version, or substitutions at the catalog root.
- Template names are unique within a catalog.
- Provider IDs are unique within a template.
- Names never authorize mutations or restore compatibility.
- Template digest covers the complete selected template entry and is the target compatibility boundary.
- Catalog digest covers the complete semantic catalog manifest and is used for installation/provenance/audit.
- Guest paths, provider paths, and policy paths must remain strict `repo://` references with regular files, valid hashes, and no symlink escapes.
- Unrelated edits to other templates must not alter the selected template's digest.
- Initial restore compatibility is exact template digest equality. Do not fall back to name, source repo, policy name, or shared files.

## Repository split

### `openshell-sandbox-catalog`

Move the team sandbox definition here:

- transformed schema-v3 `ods.lock.yaml`
- `policies/`
- `providers/`
- `guest/`
- `images/` (catalog-owned; extracted with the catalog repo)
- environment-specific runbooks and gotchas
- catalog validation CI

This repo is the shared release artifact. It may later contain `tier1`, `restricted`, `locked-down`, and other independent environments.

### `openshell-dev-setup`

Keep this repository generic:

- `ods` source and tests
- generic safety/lifecycle documentation
- catalog schema documentation
- synthetic fixtures used by tests
- no production `ods.lock.yaml` for the real tier1 environment

The real catalog should not remain duplicated in the CLI repo.

## Managed state migration

State moves to schema v3 with generic `sandboxes` records:

```yaml
schema_version: 3
sandboxes:
  - managed_id: sbx_<64-lowercase-hex>
    name: current
    gateway_name: ods-tier1-current
    instance_id: <exact-instance-id>
    provenance: ods-created
    transaction_phase: complete
    catalog_digest: sha256:...
    catalog_source: https://example.invalid/catalog.git
    catalog_ref: v1.0.0
    catalog_commit: <commit>
    catalog_path: <repo-relative path, when recorded>
    template_name: tier1
    template_digest: sha256:...
    resolved_image_digest: sha256:...
    provider_identities: []
    approved_requests: []
    backup: null
    restore: null
    plan_hash: sha256:...
    created_at: ...
    updated_at: ...
```

`plan_hash` binds the exact creation command sequence to the pinned catalog content (it covers the
gateway physical name, template name/digest, catalog digest, image reference, policy, resources, and
commands); `reconcile` and `verify` recompute it rather than trusting the record, and it is absent
(null) for adopted records that never ran a reviewed creation plan. The managed ID prefix is `sbx_`;
`plan_hash` is recorded on every ODS-created record.

Migration requirements:

- Explicit dry-run and execute modes.
- Backup existing `state.yaml`, `profiles.yaml`, installed catalog/profile metadata, SSH fragment, and backup root before mutation.
- Migrate only complete `Complete` records. Fail closed on `Deleting`, incomplete create, drifted transaction phase, duplicate identity, or invalid v2 state.
- Map old template `tier1` to the extracted catalog's `tier1` through explicitly supplied arguments, not inference.
- Verify semantic equivalence of image, resources, CLI version, policies, guest files, substitutions, and providers before changing digests.
- Preserve logical name, gateway name, exact instance ID, provider identities, approved requests, backup/restore metadata, and timestamps.
- Prefix new managed IDs with `sbx_`. Because managed IDs are local safety handles rather than gateway IDs, migration may rewrite `t1_<suffix>` to `sbx_<suffix>` while preserving suffix uniqueness and audit correlation.
- Keep old binary and host-state backup untouched until the new ODS verifies the target.

## Backup and restore migration

- Keep source backup manifest schema v4 initially; it is already target-independent and source/profile-independent.
- Move `~/.local/state/ods/backups/tier1/<backup-id>/` to `~/.local/state/ods/backups/<backup-id>/`.
- Move `restore-reviews/` with the same validation.
- Verify every moved backup's root directory, manifest checksum, and archive availability before accepting the migration.
- Restore uses target template digest, never catalog alias or catalog name.
- Old accepted restore metadata may retain historical hashes; the next restore computes a new plan hash.
- Same-template restore only in v1.

## Current managed tier1 cutover

The running sandbox is the migration target, not the migration host. Host-side commands must run from the Mac/host.

Preferred path:

1. Quiesce agents and builds in the current sandbox.
2. Back up the current sandbox with the old ODS.
3. Build/cross-build the new `ods` and catalog.
4. Extract the catalog and publish/install an immutable tag.
5. Migrate host-side registry, state, backups, and SSH fragment.
6. Create a new sandbox from the extracted catalog using the same desired environment.
7. Restore the backup into the new sandbox.
8. Verify it from the host.
9. Cut over SSH/shell usage at a session boundary.
10. Keep or delete the old sandbox only after the new one is accepted.

If the extracted `tier1` template is semantically identical and verification is healthy, retaining the current sandbox may be possible. If equivalence is uncertain, recreate-and-restore is the cleaner path.

## `ods status`

Keep `status` only as a generic, read-only summary after the core migration is complete. It may report ODS state schema, catalog registry health, managed record counts by phase, foreign sandbox count, and gateway reachability. It must not select a sandbox by name, mutate anything, infer ownership, or print secrets. If it cannot be made generic without preserving legacy code, remove it. It is not a migration blocker.

## Legacy removal checklist

- Remove `t1_` ID acceptance for new records and remove tier1-specific state names.
- Remove `Tier1*` command/state/module naming.
- Remove schema-v1 fixed-role state/status code.
- Remove schema-v2 thin-template roll-up and `load_transitional`.
- Remove `ods t1` commands; do not add hidden aliases.
- Remove `backups/tier1` references.
- Remove `ods.lock.yaml` from the CLI repo after extracting the catalog.
- Replace `docs/ods.md`, `docs/tier1-migration.md`, README tier1 framing, and AGENTS.md tier1 wording with generic catalog/sandbox language. Environment-specific docs move to the catalog repo.
- Add only explicitly reviewed no-legacy exceptions, none expected.

## Validation matrix

Implementation tests must cover:

- zero, one, and many managed records;
- independent templates with different image, resources, policy, providers, guest files, mise config, substitutions, and CLI version;
- unrelated template edit leaves selected template digest unchanged;
- selected template edit changes digest and blocks restore/reconcile that depends on the old pin set;
- create/verify/reconcile per selected template;
- managed and foreign sources coexisting;
- foreign source preservation;
- backup and restore across catalog revision with unchanged selected template;
- same-template restore success and cross-template restore fail-closed;
- registry/state/backups/SSH migration success and failure rollback;
- no incomplete or deleting record migration;
- exact-instance deletion after migration;
- `cargo fmt --check`, `cargo test`, and `cargo zigbuild --release --target aarch64-apple-darwin`.

## Implementation status

- Milestone 2 complete (schema-v3 catalog manifest library, `catalog_digest`/`template_digest`,
  `ods catalog validate`).
- Milestone 3 complete (`ods catalog install`/`list`/`validate`, digest-verified registry at
  `~/.config/ods/catalogs.yaml`, installed copies at `~/.local/share/ods/catalogs/<catalog_digest>/`).
- Milestone 4 complete (generic `ods sandbox` lifecycle): schema-v3 `sandboxes` state keyed by
  `sbx_<64-lowercase-hex>` managed IDs; `list`, `show`, `create`, `rename`, `verify`, `reconcile`,
  `backup`, `delete`, and `ssh-config`. `create` resolves `--catalog <alias>` through the installed
  registry and pins the catalog source/ref/commit, the optional registered repo-relative `--path`, and
  digests into the record. `verify` and
  `reconcile` resolve installed content pinned by the record's `catalog_digest` (never a name, prefix,
  or alias) and fail closed with an install instruction reinstalling the pinned `catalog_commit`
  (plus the recorded `--path` when one is recorded) when the installed catalog is missing or the
  recorded `template_name`/`template_digest` does not re-hash. `backup` stays catalog-free and works on managed and foreign sources.
  Schema-v2 `state.yaml` fails closed everywhere in the new surface; the one-time `ods migrate`
  rewrite is a later milestone.
  `ods profile`, `ods t1`, and the legacy global flags are untouched and coexist until the
  legacy-removal milestone.
- Milestone 5 complete (digest-pinned same-template `ods sandbox preflight`/`restore`): the
  restore plan binds the target record's exact `template_digest`, the exact source instance ID,
  the exact target instance ID and physical name, the backup checksum, the pinned
  `catalog_digest`, and a canonical plan hash; content is resolved strictly through the record's
  `catalog_digest` (installed copy at
  `~/.local/share/ods/catalogs/<catalog_digest>/`, re-hashed, then `template_name`/
  `template_digest` re-hashed), never through `--catalog`, an alias, or a name, and preflight and
  restore take no profile flags. Missing or tampered installed catalogs fail closed with the exact
  `ods catalog install <source> --git-ref <catalog_commit> [--path <catalog_path>] --alias <alias>`
  instruction (commit-pinned, plus the recorded repo-relative `--path` when one exists).
  Preflight is read-only w.r.t. both sandboxes and revalidates the exact source and target gateway
  identities before hashing the archive; it writes `restore-reviews/<plan-hash>/review.jsonl`
  under the generic `~/.local/state/ods/backups/restore-reviews/` root (the `ods sandbox` surface uses
  the generic backups root from the host migration milestone onwards) and emits the canonical plan hash. Restore recomputes
  and re-verifies the plan (archive re-hash), fails closed on plan-hash mismatch or target drift
  (record or gateway physical name), skips pinned managed files during extraction, recreates
  recorded symlinks last, syncs the target, records backup/restore metadata in schema-v3 state
  before running the normal sandbox verification, and never mutates the foreign source.
  Cross-template restore fails closed; the legacy `ods t1 preflight`/`restore` are unchanged.
- Milestone 6 complete (`ods migrate`, the one-time host migration): `ods migrate --from-profile-path
  <dir> --from-template <name> --catalog <alias> --to-template <name> [--dry-run | --execute]`
  (exactly one of `--dry-run`/`--execute`, conflicts rejected at parse time, absence rejected at run
  time). Both modes share one read-only preflight: the supplied old profile is loaded transitionally
  (schema v2, or a schema-v1 manifest that rolls up to one), the installed catalog is resolved strictly
  alias -> registry -> digest-verified copy (never a name or prefix), and every record must pin
  `--from-template` and the supplied profile's semantic and template digests. The catalog template must
  be semantically equivalent (image, resources, CLI version, policies, guest files, substitutions,
  providers, deletion policy, gateway-name prefix) before any digest changes. Only `Complete` records
  migrate; `Deleting`, incomplete creates, drifted transaction phases, duplicate identities, schema-v1
  or schema-v3 state, and invalid v2 state all fail closed before any mutation. Managed IDs are
  rewritten `t1_<suffix>` -> `sbx_<suffix>` preserving suffix uniqueness and audit correlation; logical
  name, gateway name, exact instance ID, provenance, phase, resolved image digest, provider
  identities, approved requests, backup/restore metadata, and timestamps are preserved; ODS-created
  plan hashes are recomputed against the pinned catalog content (adopted-as-is records keep a null
  plan hash). Execute takes the ODS mutation lock and first backs up `state.yaml`, `profiles.yaml`,
  `catalogs.yaml`, the SSH fragment, the installed `profiles/` and `catalogs/` trees, and the legacy
  `backups/tier1` tree into `~/.local/state/ods/migration-backups/migration-backup-<unix-seconds>/`
  (mode 0700, with a `migration-backup.json` marker recording the args, digests, record mappings,
  and backup hashes). It then moves `backups/tier1/<backup-id>/` to `backups/<backup-id>/` and
  `backups/tier1/restore-reviews/<hex>/` to `backups/restore-reviews/<hex>/`, re-verifies every moved
  backup (root directory mode, manifest checksum, archive SHA-256) and every moved review (directory
  modes, `review.jsonl` plan hash) before accepting the migration, retags the managed SSH fragment
  markers in-process (aliases and manual blocks byte-for-byte unchanged; rerun
  `ods sandbox ssh-config --name <name> --write` to re-render from the gateway), writes schema-v3
  state atomically, and rolls everything back on any failure, keeping the migration backup either
  way. Zero, one, or many complete records are supported; foreign sandboxes are never contacted.
  The legacy `ods t1` surface, `ods profile`, and the global flags are untouched; the legacy
  `backups/tier1` root only ever holds pre-migration data and is removed by the migration. New
  `ods sandbox` backups and restore reviews already use the generic `backups/` root.
  Legacy schema-v1 restore-review entries (pre-`93c48e5` preflight) are accepted by reading only the
  plan-hash binding; all bytes are moved verbatim and the migration report notes the count. The
  reader can be tightened back to the strict current schema after the one-time migration with no
  behavioral change.

## Phased execution

1. Design review and naming decisions.
2. Create `openshell-sandbox-catalog` and extract/validate catalog content.
3. Implement schema-v3 manifest/catalog installation.
4. Generalize state and lifecycle implementation.
5. Reimplement restore against target template digest.
6. Implement one-time migration and host-side backup/cutover.
7. Validate on the host with one focused Mac test request at a time.
8. Remove legacy paths, update docs, and cut the release/tag.
