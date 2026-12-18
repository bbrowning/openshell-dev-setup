//! One-time, explicit host-side migration from schema-v2 tier1 state to the
//! schema-v3 catalog/sandbox model (`ods migrate`).
//!
//! The command never infers anything from names, prefixes, roles, or tiers.
//! The operator explicitly supplies the template mapping (the profile template
//! the managed records pin and the catalog template it maps onto), the catalog
//! alias, and the pre-migration profile checkout. Anything ambiguous fails
//! closed before a single byte is mutated. Dry-run performs the same checks
//! and reports the plan without writing; execute backs up the host state,
//! migrates it, and rolls back on any failure. The foreign source is never
//! contacted: the command takes no OpenShell adapter and mutates no sandbox.

use std::{
    collections::BTreeMap,
    fmt, fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    catalog::{self, CatalogManifest},
    host_state::{HostStateError, HostStateStore, TransactionPhase},
    manifest::Digest,
    migration,
    plan::{self, HostConfig},
    sandbox::{self, SandboxRecord, SandboxState, SANDBOX_STATE_SCHEMA_VERSION},
    ssh_config,
    tier1::{self, Tier1Sandbox, Tier1State, Tier1TemplateManifest},
};

const STATE_FILE_NAME: &str = "state.yaml";
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MIGRATION_BACKUP_PARENT: &str = "migration-backups";
const MIGRATION_BACKUP_MARKER: &str = "migration-backup.json";
const LEGACY_BACKUP_ROOT: [&str; 5] = [".local", "state", "ods", "backups", "tier1"];
const CURRENT_BACKUP_ROOT: [&str; 4] = [".local", "state", "ods", "backups"];
const BACKUP_ID_ARCHIVE: &str = "backup.tar";
const BACKUP_ID_MANIFEST: &str = "backup.json";
const RESTORE_REVIEWS: &str = "restore-reviews";

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error("invalid migration input: {message}")]
    Validation { message: String },
    #[error("invalid schema-v2 host state: {message}")]
    State { message: String },
    #[error("the supplied pre-migration profile does not match the managed records: {message}")]
    ProfileMismatch { message: String },
    #[error(
        "the catalog template is not semantically equivalent to the profile template: {sections}"
    )]
    Equivalence { sections: String },
    #[error("backup migration failed: {message}")]
    Backups { message: String },
    #[error("the managed SSH fragment could not be retagged: {message}")]
    Ssh { message: String },
    #[error(transparent)]
    Catalog(#[from] catalog::CatalogError),
    #[error(transparent)]
    Tier1(#[from] tier1::Tier1Error),
    #[error(transparent)]
    Sandbox(#[from] sandbox::SandboxError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error(transparent)]
    Migration(#[from] migration::MigrationError),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn invalid<T>(message: impl Into<String>) -> Result<T, MigrateError> {
    Err(MigrateError::Validation {
        message: message.into(),
    })
}

fn invalid_state<T>(message: impl Into<String>) -> Result<T, MigrateError> {
    Err(MigrateError::State {
        message: message.into(),
    })
}

fn invalid_backups<T>(message: impl Into<String>) -> Result<T, MigrateError> {
    Err(MigrateError::Backups {
        message: message.into(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrateMode {
    /// Validate everything and print the plan; change nothing.
    DryRun,
    /// Back up host state, then migrate it, rolling back on failure.
    Execute,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateArgs {
    /// Checkout of the pre-migration profile (the schema-v2 manifest or a
    /// schema-v1 manifest that rolls up to one), used to verify equivalence.
    pub from_profile_path: PathBuf,
    /// Template in the old profile that the managed records pin.
    pub from_template: String,
    /// Alias of the installed catalog supplying the target template.
    pub catalog_alias: String,
    /// Template in the catalog the old template maps onto.
    pub to_template: String,
    pub mode: MigrateMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateRecordOutcome {
    pub name: String,
    pub instance_id: String,
    pub managed_id_from: String,
    pub managed_id_to: String,
    pub plan_hash_recomputed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateBackupOutcome {
    pub backup_id: String,
    pub from: PathBuf,
    pub to: PathBuf,
    pub archive_sha256: String,
    pub archive_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateReport {
    pub mode: MigrateMode,
    pub records: Vec<MigrateRecordOutcome>,
    pub backups: Vec<MigrateBackupOutcome>,
    pub restore_reviews_moved: usize,
    /// Count of restore review lines in legacy schema-v1 format, moved with
    /// plan-hash verification only.
    pub legacy_restore_review_entries: usize,
    /// `None` when the host has no managed SSH fragment.
    pub ssh_blocks_retagged: Option<usize>,
    /// `Some` only after a successful execute.
    pub migration_backup: Option<PathBuf>,
}

impl fmt::Display for MigrateReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dry_run = self.mode == MigrateMode::DryRun;
        writeln!(
            formatter,
            "ods migrate\nMode: {}\n{}",
            if dry_run {
                "dry-run; no files were changed"
            } else {
                "execute"
            },
            if dry_run {
                "Planned changes:"
            } else {
                "Applied changes:"
            }
        )?;
        writeln!(
            formatter,
            "- state.yaml: schema v2 -> schema v3 ({} record{})",
            self.records.len(),
            if self.records.len() == 1 { "" } else { "s" }
        )?;
        for record in &self.records {
            writeln!(
                formatter,
                "  - {} (instance {}): managed ID {} -> {}{}",
                record.name,
                record.instance_id,
                record.managed_id_from,
                record.managed_id_to,
                if record.plan_hash_recomputed {
                    "; plan hash recomputed against the pinned catalog"
                } else {
                    ""
                }
            )?;
        }
        if self.backups.is_empty() && self.restore_reviews_moved == 0 {
            writeln!(formatter, "- backups: nothing to move")?;
        } else {
            writeln!(
                formatter,
                "- backups: {} backup{} and {} restore review{} move to the generic backups root",
                self.backups.len(),
                if self.backups.len() == 1 { "" } else { "s" },
                self.restore_reviews_moved,
                if self.restore_reviews_moved == 1 {
                    ""
                } else {
                    "s"
                }
            )?;
            for backup in &self.backups {
                writeln!(
                    formatter,
                    "  - {} -> {} ({} bytes, {})",
                    backup.from.display(),
                    backup.to.display(),
                    backup.archive_size,
                    backup.archive_sha256
                )?;
            }
        }
        if self.legacy_restore_review_entries > 0 {
            writeln!(
                formatter,
                "- restore reviews: {} legacy schema-v1 {} moved with plan-hash verification only (content preserved verbatim)",
                self.legacy_restore_review_entries,
                if self.legacy_restore_review_entries == 1 {
                    "entry"
                } else {
                    "entries"
                }
            )?;
        }
        match self.ssh_blocks_retagged {
            Some(count) => writeln!(
                formatter,
                "- ssh fragment: {count} managed block{} retagged t1_ -> sbx_; Host aliases unchanged",
                if count == 1 { "" } else { "s" }
            )?,
            None => writeln!(formatter, "- ssh fragment: absent; nothing to retag")?,
        }
        if let Some(backup) = &self.migration_backup {
            writeln!(
                formatter,
                "- host-state backup kept at {} until the new ods verifies the target",
                backup.display()
            )?;
        }
        if dry_run {
            write!(formatter, "Rerun with --execute to apply the migration.\n")
        } else {
            write!(
                formatter,
                "Next steps:\n- ods sandbox list\n- ods sandbox verify --name <name> for each migrated record\n- ods sandbox ssh-config --name <name> --write to re-render managed blocks from the gateway\n- 'ods t1' now fails closed because state.yaml is schema v3; keep the migration backup until the target is verified\n"
            )
        }
    }
}

fn home_path(home: &Path, components: &[&str]) -> PathBuf {
    let mut path = home.to_path_buf();
    for component in components {
        path.push(component);
    }
    path
}

fn managed_id_suffix(managed_id: &str) -> &str {
    managed_id
        .strip_prefix("t1_")
        .expect("schema-v2 managed IDs were validated to use the t1_ prefix")
}

struct BackupMove {
    backup_id: String,
    from: PathBuf,
    to: PathBuf,
    archive_sha256: String,
    archive_size: u64,
}

struct RestoreReviewMove {
    plan_hash_dir: String,
    from: PathBuf,
    to: PathBuf,
    legacy_entries: usize,
}

// The one-time migration may encounter restore reviews written by the
// pre-93c48e5 preflight, whose schema-v1 entries carry `sha256`,
// `classification`, `decision`, and `evidence` fields. Read only the
// plan-hash binding from each line — the one invariant verifiable for any
// schema version — and move every byte verbatim. This reader can be
// tightened back to the strict `migration::RestoreReviewEntry` once the
// one-time migration is complete and no legacy reviews remain (or left in
// place; it enforces the same plan-hash invariant with no measurable cost).
#[derive(Deserialize)]
struct RestoreReviewPlanHash {
    plan_hash: Digest,
    #[serde(default)]
    schema_version: Option<u32>,
}

fn verify_review_lines(
    contents: &str,
    expected_plan_hash: &str,
    review_file: &Path,
) -> Result<usize, MigrateError> {
    let mut legacy_entries = 0_usize;
    for (index, line) in contents.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let entry: RestoreReviewPlanHash =
            serde_json::from_str(line).map_err(|error| MigrateError::Backups {
                message: format!(
                    "restore review file '{}' line {} is not valid: {error}",
                    review_file.display(),
                    index + 1
                ),
            })?;
        if entry.plan_hash.as_ref() != expected_plan_hash {
            return Err(MigrateError::Backups {
                message: format!(
                    "restore review file '{}' line {} references plan hash '{}' instead of '{}'",
                    review_file.display(),
                    index + 1,
                    entry.plan_hash,
                    expected_plan_hash
                ),
            });
        }
        if entry.schema_version == Some(1) {
            legacy_entries += 1;
        }
    }
    Ok(legacy_entries)
}

struct SshRetag {
    path: PathBuf,
    mapping: BTreeMap<String, String>,
    blocks: usize,
}

struct Preflight {
    state: Option<Tier1State>,
    catalog_record: catalog::CatalogRecord,
    manifest: CatalogManifest,
    catalog_digest: Digest,
    catalog_root: PathBuf,
    to_template: crate::catalog::SandboxTemplate,
    new_template_digest: Digest,
    old_semantic_digest: Digest,
    old_template_digest: Digest,
    host_config: HostConfig,
    backups: Vec<BackupMove>,
    restore_reviews: Vec<RestoreReviewMove>,
    ssh: Option<SshRetag>,
    legacy_root: PathBuf,
    current_root: PathBuf,
    current_root_exists: bool,
    state_preexisted: bool,
}

fn legacy_root(home: &Path) -> PathBuf {
    home_path(home, &LEGACY_BACKUP_ROOT)
}

fn current_root(home: &Path) -> PathBuf {
    home_path(home, &CURRENT_BACKUP_ROOT)
}

fn plan_hash_for_record(
    preflight: &Preflight,
    record: &Tier1Sandbox,
) -> Result<Option<Digest>, MigrateError> {
    if record.provenance != crate::host_state::Provenance::OdsCreated {
        return Ok(None);
    }
    let plan = sandbox::SandboxCreationPlan::new(
        &preflight.catalog_root,
        &preflight.manifest,
        &preflight.to_template.name,
        &preflight.host_config,
        &record.name,
        &record.gateway_name,
    )?;
    Ok(Some(plan.plan_hash))
}

fn build_v3_state(
    preflight: &Preflight,
    plan_hashes: &BTreeMap<String, Option<Digest>>,
) -> Result<SandboxState, MigrateError> {
    let mut state = SandboxState::empty();
    debug_assert_eq!(state.schema_version, SANDBOX_STATE_SCHEMA_VERSION);
    let source = preflight.catalog_record.source().to_string();
    let git_ref = preflight.catalog_record.git_ref().to_string();
    let commit = preflight.catalog_record.commit().to_string();
    let catalog_path = preflight.catalog_record.path().map(str::to_string);
    let records = preflight
        .state
        .as_ref()
        .map(|state| state.sandboxes.as_slice())
        .unwrap_or(&[]);
    for record in records {
        let managed_id = format!("sbx_{}", managed_id_suffix(&record.managed_id));
        let plan_hash = plan_hashes.get(&record.managed_id).cloned().flatten();
        state.insert(SandboxRecord {
            managed_id,
            name: record.name.clone(),
            gateway_name: record.gateway_name.clone(),
            instance_id: record.instance_id.clone(),
            provenance: record.provenance,
            transaction_phase: record.transaction_phase,
            catalog_digest: preflight.catalog_digest.clone(),
            catalog_source: source.clone(),
            catalog_ref: git_ref.clone(),
            catalog_commit: commit.clone(),
            catalog_path: catalog_path.clone(),
            template_name: preflight.to_template.name.clone(),
            template_digest: preflight.new_template_digest.clone(),
            plan_hash,
            resolved_image_digest: record.resolved_image_digest.clone(),
            provider_identities: record.provider_identities.clone(),
            approved_requests: record.approved_requests.clone(),
            backup: record.backup.clone(),
            restore: record.restore.clone(),
            created_at: record.created_at,
            updated_at: record.updated_at,
        })?;
    }
    Ok(state)
}

fn managed_id_mapping(state: Option<&Tier1State>) -> BTreeMap<String, String> {
    let mut mapping = BTreeMap::new();
    if let Some(state) = state {
        for record in &state.sandboxes {
            mapping.insert(
                record.managed_id.clone(),
                format!("sbx_{}", managed_id_suffix(&record.managed_id)),
            );
        }
    }
    mapping
}

fn resolved_policy<'a>(
    templates: &'a Tier1TemplateManifest,
    template: &'a tier1::SandboxTemplate,
) -> Result<&'a crate::manifest::PolicyArtifact, MigrateError> {
    match (&template.policy, &template.policy_variant) {
        (Some(policy), None) => Ok(policy),
        (None, Some(variant)) => templates
            .policy_variants
            .iter()
            .find(|candidate| &candidate.name == variant)
            .map(|candidate| &candidate.policy)
            .ok_or_else(|| MigrateError::ProfileMismatch {
                message: format!(
                    "template '{}' references unknown policy variant '{variant}'",
                    template.name
                ),
            }),
        (Some(_), Some(_)) => invalid(format!(
            "template '{}' sets both policy and policy_variant",
            template.name
        )),
        (None, None) => invalid(format!(
            "template '{}' sets neither policy nor policy_variant",
            template.name
        )),
    }
}

fn json_eq<T: Serialize, U: Serialize>(left: &T, right: &U) -> bool {
    match (serde_json::to_value(left), serde_json::to_value(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn verify_equivalence(
    old_templates: &Tier1TemplateManifest,
    old_template_name: &str,
    new_template: &catalog::SandboxTemplate,
) -> Result<(), MigrateError> {
    let old_template = old_templates.template(old_template_name)?;
    let old_policy = resolved_policy(old_templates, old_template)?;

    let mut mismatches = Vec::new();
    let mut check = |section: &str, equal: bool| {
        if !equal {
            mismatches.push(section.to_string());
        }
    };
    check(
        "openshell_cli",
        json_eq(&old_templates.openshell_cli, &new_template.openshell_cli),
    );
    check("image", json_eq(&old_templates.image, &new_template.image));
    check(
        "resources",
        json_eq(&old_templates.resources, &new_template.resources),
    );
    check(
        "base_policy",
        json_eq(&old_templates.base_policy, &new_template.base_policy),
    );
    check(
        "guest_adapter",
        json_eq(&old_templates.guest_adapter, &new_template.guest_adapter),
    );
    check(
        "guest_files",
        json_eq(&old_templates.guest_files, &new_template.guest_files),
    );
    check(
        "host_substitutions",
        json_eq(
            &old_templates.host_substitutions,
            &new_template.host_substitutions,
        ),
    );
    check("policy", json_eq(old_policy, &new_template.policy));
    check(
        "providers",
        json_eq(&old_template.providers, &new_template.providers),
    );
    check(
        "deletion_policy",
        json_eq(&old_template.deletion_policy, &new_template.deletion_policy),
    );
    check(
        "gateway_name_prefix",
        old_template.gateway_name_prefix == new_template.gateway_name_prefix,
    );
    if mismatches.is_empty() {
        return Ok(());
    }
    Err(MigrateError::Equivalence {
        sections: mismatches.join(", "),
    })
}

fn validate_identifier_input(value: &str, label: &str) -> Result<(), MigrateError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return invalid(format!(
            "{label} '{value}' must be a non-empty ASCII identifier (letters, digits, '-', '.', '_')"
        ));
    }
    Ok(())
}

fn read_v2_state(home: &Path) -> Result<Option<Tier1State>, MigrateError> {
    let store = tier1::Tier1StateStore::for_home(home);
    match store.read() {
        Ok(state) => Ok(state),
        Err(error) => {
            let detail = error.to_string();
            let message = if detail.contains("schema v1") {
                format!(
                    "state.yaml uses schema v1, which this migration does not rewrite; the schema-v1 file must be handled before schema-v2 migration ({detail})"
                )
            } else if detail.contains("version 3") {
                format!(
                    "state.yaml is already schema v3; the host migration has already run or was applied by hand ({detail})"
                )
            } else {
                format!("{detail}")
            };
            invalid_state(message)
        }
    }
}

fn verify_v2_records(
    state: &Tier1State,
    from_template: &str,
    old_semantic_digest: &Digest,
    old_template_digest: &Digest,
) -> Result<(), MigrateError> {
    for record in &state.sandboxes {
        if record.transaction_phase != TransactionPhase::Complete {
            return invalid_state(format!(
                "sandbox '{}' (instance '{}') is in transaction phase '{}'; only complete records can be migrated; delete or repair it first",
                record.name,
                record.instance_id,
                phase_label(record.transaction_phase)
            ));
        }
        if record.template_name != from_template {
            return invalid_state(format!(
                "sandbox '{}' pins template '{}', but this migration maps '--from-template {from_template}'; supply a separate migration or recreate the record from the mapped template",
                record.name, record.template_name
            ));
        }
        if &record.manifest_digest != old_semantic_digest {
            return Err(MigrateError::ProfileMismatch {
                message: format!(
                    "sandbox '{}' was created from manifest digest {record_md}, but the profile at the supplied checkout has semantic digest {old_semantic_digest}; point --from-profile-path at the exact profile revision the record pins",
                    record.name,
                    record_md = record.manifest_digest
                ),
            });
        }
        if &record.template_digest != old_template_digest {
            return Err(MigrateError::ProfileMismatch {
                message: format!(
                    "sandbox '{}' pins template digest {record_td}, but template '{from_template}' in the supplied profile has digest {old_template_digest}; the profile content has drifted from the record",
                    record.name,
                    record_td = record.template_digest
                ),
            });
        }
    }
    Ok(())
}

fn phase_label(phase: TransactionPhase) -> &'static str {
    match phase {
        TransactionPhase::Complete => "complete",
        TransactionPhase::Creating => "creating",
        TransactionPhase::Verifying => "verifying",
        TransactionPhase::Deleting => "deleting",
        other => match other {
            TransactionPhase::Idle => "idle",
            TransactionPhase::Preflight => "preflight",
            TransactionPhase::RecordedPlan => "recorded plan",
            TransactionPhase::Created => "created",
            TransactionPhase::Uploading => "uploading",
            TransactionPhase::Installing => "installing",
            TransactionPhase::AttachingProviders => "attaching providers",
            TransactionPhase::Failed => "failed",
            TransactionPhase::Complete
            | TransactionPhase::Creating
            | TransactionPhase::Verifying
            | TransactionPhase::Deleting => unreachable!(),
        },
    }
}

fn verify_backup_entry(entry: &Path, current_root: &Path) -> Result<BackupMove, MigrateError> {
    let backup_id = entry
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| MigrateError::Backups {
            message: format!("backup entry '{}' has no valid name", entry.display()),
        })?
        .to_string();
    migration::validate_backup_id(&backup_id).map_err(|error| MigrateError::Backups {
        message: format!(
            "backup entry '{}' is not a valid backup ID: {error}",
            entry.display()
        ),
    })?;
    let metadata = fs::symlink_metadata(entry)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid_backups(format!(
            "backup entry '{}' must be a directory, not a symlink or file",
            entry.display()
        ));
    }
    if mode_of(&metadata) != 0o700 {
        return invalid_backups(format!(
            "backup entry '{}' must use mode 0700",
            entry.display()
        ));
    }
    let archive = entry.join(BACKUP_ID_ARCHIVE);
    let manifest_path = entry.join(BACKUP_ID_MANIFEST);
    let manifest = migration::verify_source_backup(&archive, &manifest_path).map_err(|error| {
        MigrateError::Backups {
            message: format!("backup '{backup_id}' failed verification before the move: {error}"),
        }
    })?;
    let to = current_root.join(&backup_id);
    if fs::symlink_metadata(&to).is_ok() {
        return invalid_backups(format!(
            "backup '{backup_id}' already exists at '{}'; refusing to overwrite it",
            to.display()
        ));
    }
    Ok(BackupMove {
        backup_id,
        from: entry.to_path_buf(),
        to,
        archive_sha256: manifest.archive_sha256.to_string(),
        archive_size: manifest.archive_size,
    })
}

fn verify_restore_review(
    entry: &Path,
    current_reviews: &Path,
) -> Result<RestoreReviewMove, MigrateError> {
    let dir_name = entry
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| MigrateError::Backups {
            message: format!(
                "restore review entry '{}' has no valid name",
                entry.display()
            ),
        })?
        .to_string();
    if dir_name.len() != 64
        || !dir_name
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return invalid_backups(format!(
            "restore review entry '{}' must be a 64-character lowercase hex plan-hash digest directory",
            entry.display()
        ));
    }
    let metadata = fs::symlink_metadata(entry)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid_backups(format!(
            "restore review entry '{}' must be a directory, not a symlink or file",
            entry.display()
        ));
    }
    if mode_of(&metadata) != 0o700 {
        return invalid_backups(format!(
            "restore review directory '{}' must use mode 0700",
            entry.display()
        ));
    }
    let review_path = entry.join("review.jsonl");
    let review_metadata = fs::symlink_metadata(&review_path)?;
    if review_metadata.file_type().is_symlink() || !review_metadata.is_file() {
        return invalid_backups(format!(
            "restore review file '{}' must be a regular file, not a symlink",
            review_path.display()
        ));
    }
    if mode_of(&review_metadata) != 0o600 {
        return invalid_backups(format!(
            "restore review file '{}' must use mode 0600",
            review_path.display()
        ));
    }
    let contents = fs::read_to_string(&review_path)?;
    let expected_plan_hash = format!("sha256:{dir_name}");
    let legacy_entries = verify_review_lines(&contents, &expected_plan_hash, &review_path)?;
    let to = current_reviews.join(&dir_name);
    if fs::symlink_metadata(&to).is_ok() {
        return invalid_backups(format!(
            "restore review '{}' already exists at '{}'; refusing to overwrite it",
            dir_name,
            to.display()
        ));
    }
    Ok(RestoreReviewMove {
        plan_hash_dir: dir_name,
        from: entry.to_path_buf(),
        to,
        legacy_entries,
    })
}

fn mode_of(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

fn preflight(home: &Path, args: &MigrateArgs) -> Result<Preflight, MigrateError> {
    validate_identifier_input(&args.from_template, "--from-template")?;
    validate_identifier_input(&args.to_template, "--to-template")?;
    validate_identifier_input(&args.catalog_alias, "--catalog")?;

    let profile_metadata = fs::symlink_metadata(&args.from_profile_path).map_err(|error| {
        MigrateError::Validation {
            message: format!(
                "--from-profile-path '{}' is not readable: {error}",
                args.from_profile_path.display()
            ),
        }
    })?;
    if profile_metadata.file_type().is_symlink() || !profile_metadata.is_dir() {
        return invalid(format!(
            "--from-profile-path '{}' must be a directory, not a symlink or file",
            args.from_profile_path.display()
        ));
    }

    let state = read_v2_state(home)?;
    let state_preexisted = home.join(".local/state/ods").join(STATE_FILE_NAME).exists();
    let mapping = managed_id_mapping(state.as_ref());

    // Load the pre-migration profile; a schema-v1 manifest rolls up to the
    // schema-v2 template in memory, matching how the records were created.
    let old_templates = Tier1TemplateManifest::load_transitional(&args.from_profile_path)
        .map_err(|error| MigrateError::ProfileMismatch {
            message: format!(
                "the pre-migration profile at '{}' is not valid or does not match the managed records: {error}",
                args.from_profile_path.display()
            ),
        })?;
    // Fail closed early when the supplied template does not exist.
    let old_template = old_templates.template(&args.from_template)?;
    let _ = old_template;
    let old_semantic_digest = old_templates.semantic_digest()?;
    let old_template_digest = old_templates.template_digest(&args.from_template)?;

    if let Some(state) = state.as_ref() {
        verify_v2_records(
            state,
            &args.from_template,
            &old_semantic_digest,
            &old_template_digest,
        )?;
    }

    // Resolve the installed catalog strictly through the alias -> registry ->
    // digest-addressed copy chain; the aliases, names, and prefixes never
    // authorize the migration.
    let store = catalog::CatalogStore::load(home)?;
    let installed = store.resolve(home, &args.catalog_alias)?;
    let catalog_digest = installed.catalog_digest().clone();
    let (catalog_root, manifest) = catalog::load_installed(home, &catalog_digest)?;
    let catalog_record = installed.record().cloned().ok_or_else(|| {
        MigrateError::Validation {
            message: format!(
                "catalog alias '{}' does not record its provenance in {}; reinstall it with 'ods catalog install'",
                args.catalog_alias,
                home.join(".config/ods/catalogs.yaml").display()
            ),
        }
    })?;
    let to_template = manifest.template(&args.to_template)?.clone();
    let new_template_digest = manifest.template_digest(&args.to_template)?;

    verify_equivalence(&old_templates, &args.from_template, &to_template)?;

    let host_config = HostConfig::load(home)?;

    // Inventory and fully verify every backup before anything moves.
    let legacy = legacy_root(home);
    let current = current_root(home);
    let mut backups = Vec::new();
    let mut restore_reviews = Vec::new();
    let current_root_exists = fs::symlink_metadata(&current).is_ok();
    if current_root_exists {
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return invalid_backups(format!(
                "backup path '{}' must be a directory, not a symlink or file",
                current.display()
            ));
        }
        if mode_of(&metadata) != 0o700 {
            return invalid_backups(format!(
                "backup root '{}' must use mode 0700",
                current.display()
            ));
        }
    }
    match fs::symlink_metadata(&legacy) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return invalid_backups(format!(
                    "backup path '{}' must be a directory, not a symlink or file",
                    legacy.display()
                ));
            }
            if mode_of(&metadata) != 0o700 {
                return invalid_backups(format!(
                    "backup root '{}' must use mode 0700",
                    legacy.display()
                ));
            }
            let mut entries = fs::read_dir(&legacy)?.collect::<Result<Vec<_>, _>>()?;
            entries.sort_by_key(|entry| entry.file_name());
            for entry in entries {
                let path = entry.path();
                if path.file_name().and_then(|name| name.to_str()) == Some(RESTORE_REVIEWS) {
                    let reviews_metadata = fs::symlink_metadata(&path)?;
                    if reviews_metadata.file_type().is_symlink() || !reviews_metadata.is_dir() {
                        return invalid_backups(format!(
                            "restore review path '{}' must be a directory, not a symlink or file",
                            path.display()
                        ));
                    }
                    if mode_of(&reviews_metadata) != 0o700 {
                        return invalid_backups(format!(
                            "restore review path '{}' must use mode 0700",
                            path.display()
                        ));
                    }
                    let current_reviews = current.join(RESTORE_REVIEWS);
                    let mut reviews = fs::read_dir(&path)?.collect::<Result<Vec<_>, _>>()?;
                    reviews.sort_by_key(|entry| entry.file_name());
                    for review in reviews {
                        restore_reviews
                            .push(verify_restore_review(&review.path(), &current_reviews)?);
                    }
                    continue;
                }
                backups.push(verify_backup_entry(&path, &current)?);
            }
        }
    }

    if !restore_reviews.is_empty() {
        verify_current_reviews_root(&current)?;
    }

    // SSH fragment: every managed marker must belong to a migrating record.
    let ssh = plan_ssh_retag(home, &mapping)?;

    Ok(Preflight {
        state,
        catalog_record,
        manifest,
        catalog_digest,
        catalog_root,
        to_template,
        new_template_digest,
        old_semantic_digest,
        old_template_digest,
        host_config,
        backups,
        restore_reviews,
        ssh,
        legacy_root: legacy,
        current_root: current,
        current_root_exists,
        state_preexisted,
    })
}

fn plan_ssh_retag(
    home: &Path,
    mapping: &BTreeMap<String, String>,
) -> Result<Option<SshRetag>, MigrateError> {
    let path = ssh_config::managed_file_path(home);
    let metadata = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) => metadata,
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(MigrateError::Ssh {
            message: format!(
                "the managed SSH fragment '{}' must be a regular file, not a symlink or directory",
                path.display()
            ),
        });
    }
    let contents = fs::read_to_string(&path)?;
    let blocks = ssh_config::parse_marked_blocks(&contents);
    for id in blocks.keys() {
        if !id.starts_with("t1_") {
            return Err(MigrateError::Ssh {
                message: format!(
                    "the managed SSH fragment contains marker '{id}', which is not a tier1 managed ID; repair the fragment and rerun the migration"
                ),
            });
        }
        if !mapping.contains_key(id) {
            return Err(MigrateError::Ssh {
                message: format!(
                    "the managed SSH fragment references marker '{id}', which no migrating record owns; repair the fragment and rerun the migration"
                ),
            });
        }
    }
    Ok(Some(SshRetag {
        path,
        mapping: mapping.clone(),
        blocks: blocks.len(),
    }))
}

fn verify_current_reviews_root(current: &Path) -> Result<(), MigrateError> {
    let current_reviews = current.join(RESTORE_REVIEWS);
    if let Ok(metadata) = fs::symlink_metadata(&current_reviews) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return invalid_backups(format!(
                "restore review path '{}' must be a directory, not a symlink or file",
                current_reviews.display()
            ));
        }
        if mode_of(&metadata) != 0o700 {
            return invalid_backups(format!(
                "restore review path '{}' must use mode 0700",
                current_reviews.display()
            ));
        }
    }
    Ok(())
}

struct Rollback {
    home: PathBuf,
    migration_backup: PathBuf,
    state_preexisted: bool,
    state_replaced: bool,
    fragment_preexisted: bool,
    fragment_rewritten: bool,
    moved_backups: Vec<(PathBuf, PathBuf)>,
    moved_reviews: Vec<(PathBuf, PathBuf)>,
    created_current_root: bool,
    created_reviews_root: bool,
}

impl Rollback {
    fn failed(self, error: MigrateError) -> MigrateError {
        let mut message = format!("{error}\nrollback attempted:\n");
        let mut manual = false;

        if self.fragment_rewritten {
            match restore_fragment(&self.home, &self.migration_backup, self.fragment_preexisted) {
                Ok(()) => message
                    .push_str("- restored the managed SSH fragment from the migration backup\n"),
                Err(rollback_error) => {
                    manual = true;
                    message.push_str(&format!(
                        "- FAILED to restore the managed SSH fragment: {rollback_error}\n"
                    ));
                }
            }
        }
        if self.state_replaced {
            match restore_state(&self.home, &self.migration_backup, self.state_preexisted) {
                Ok(()) => message.push_str("- restored state.yaml from the migration backup\n"),
                Err(rollback_error) => {
                    manual = true;
                    message.push_str(&format!(
                        "- FAILED to restore state.yaml: {rollback_error}\n"
                    ));
                }
            }
        }
        for (from, to) in self.moved_reviews.iter().rev() {
            match move_back(to, from) {
                Ok(()) => message.push_str(&format!(
                    "- restore review {} moved back to {}\n",
                    to.display(),
                    from.display()
                )),
                Err(rollback_error) => {
                    manual = true;
                    message.push_str(&format!(
                        "- FAILED to move restore review {} back to {}: {rollback_error}\n",
                        to.display(),
                        from.display()
                    ));
                }
            }
        }
        for (from, to) in self.moved_backups.iter().rev() {
            match move_back(to, from) {
                Ok(()) => message.push_str(&format!(
                    "- backup {} moved back to {}\n",
                    to.display(),
                    from.display()
                )),
                Err(rollback_error) => {
                    manual = true;
                    message.push_str(&format!(
                        "- FAILED to move backup {} back to {}: {rollback_error}\n",
                        to.display(),
                        from.display()
                    ));
                }
            }
        }
        if self.created_reviews_root {
            let reviews = current_root(&self.home).join(RESTORE_REVIEWS);
            match fs::remove_dir(&reviews) {
                Ok(()) => message.push_str(
                    "- removed the empty restore-reviews directory the migration created\n",
                ),
                Err(rollback_error) if rollback_error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    message.push_str("- kept restore-reviews directory (not empty)\n");
                }
            }
        }
        if self.created_current_root {
            let current = current_root(&self.home);
            match fs::remove_dir(&current) {
                Ok(()) => message
                    .push_str("- removed the empty backups directory the migration created\n"),
                Err(rollback_error) if rollback_error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    message.push_str("- kept backups directory (not empty)\n");
                }
            }
        }
        message.push_str(&format!(
            "- migration backup kept at {}\n",
            self.migration_backup.display()
        ));
        if manual {
            message.push_str(
                "MANUAL RECOVERY REQUIRED: some rollback steps failed; restore the host state from the migration backup directory listed above, then rerun 'ods migrate'.\n",
            );
        } else {
            message.push_str("Rollback complete; the host is back on schema v2.\n");
        }
        MigrateError::Backups { message }
    }
}

fn move_back(moved: &Path, original: &Path) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut cursor = original.parent();
    while let Some(directory) = cursor {
        if directory.exists() {
            break;
        }
        missing.push(directory.to_path_buf());
        cursor = directory.parent();
    }
    for directory in missing.iter().rev() {
        fs::create_dir(directory)?;
        set_mode_0700(directory)?;
    }
    fs::rename(moved, original)
}

fn restore_state(home: &Path, migration_backup: &Path, preexisted: bool) -> std::io::Result<()> {
    let state_path = home.join(".local/state/ods").join(STATE_FILE_NAME);
    if preexisted {
        let backup_state = migration_backup.join(STATE_FILE_NAME);
        fs::copy(&backup_state, &state_path)?;
        set_mode_0600(&state_path)?;
        Ok(())
    } else {
        match fs::remove_file(&state_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn restore_fragment(home: &Path, migration_backup: &Path, preexisted: bool) -> std::io::Result<()> {
    let fragment = ssh_config::managed_file_path(home);
    if preexisted {
        let backup_fragment = migration_backup.join(ssh_config::MANAGED_FILE_NAME);
        fs::copy(&backup_fragment, &fragment)?;
        set_mode_0600(&fragment)?;
        Ok(())
    } else {
        match fs::remove_file(&fragment) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn set_mode_0700(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

fn set_mode_0600(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

fn copy_tree(source: &Path, destination: &Path) -> Result<(), MigrateError> {
    fs::create_dir(destination)?;
    set_mode_0700(destination)?;
    let mut entries = fs::read_dir(source)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&from)?;
        if metadata.file_type().is_symlink() {
            return Err(MigrateError::Validation {
                message: format!(
                    "refusing to back up '{}': symlinks are not followed by the migration",
                    from.display()
                ),
            });
        }
        if metadata.is_dir() {
            copy_tree(&from, &to)?;
            continue;
        }
        if !metadata.is_file() {
            return Err(MigrateError::Validation {
                message: format!(
                    "refusing to back up '{}': only regular files and directories are supported",
                    from.display()
                ),
            });
        }
        copy_file_checked(&from, &to, mode_of(&metadata))?;
    }
    Ok(())
}

fn copy_file_checked(from: &Path, to: &Path, mode: u32) -> Result<(), MigrateError> {
    let mut source = fs::File::open(from)?;
    let mut destination = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)?;
    std::io::copy(&mut source, &mut destination)?;
    destination.sync_all()?;
    drop(destination);
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(to, fs::Permissions::from_mode(mode))?;
    let source_len = fs::metadata(from)?.len();
    let destination_len = fs::metadata(to)?.len();
    if source_len != destination_len {
        return Err(MigrateError::Validation {
            message: format!(
                "backing up '{}' was truncated (expected {source_len} bytes, copied {destination_len})",
                from.display()
            ),
        });
    }
    Ok(())
}

fn copy_optional_file(source: &Path, destination: &Path) -> Result<bool, MigrateError> {
    match fs::symlink_metadata(source) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(MigrateError::Validation {
                    message: format!(
                        "refusing to back up '{}': expected a regular file",
                        source.display()
                    ),
                });
            }
            copy_file_checked(source, destination, mode_of(&metadata))?;
            Ok(true)
        }
    }
}

fn copy_optional_tree(source: &Path, destination: &Path) -> Result<bool, MigrateError> {
    match fs::symlink_metadata(source) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(MigrateError::Validation {
                    message: format!(
                        "refusing to back up '{}': expected a directory",
                        source.display()
                    ),
                });
            }
            copy_tree(source, destination)?;
            Ok(true)
        }
    }
}

fn create_migration_backup(
    home: &Path,
    args: &MigrateArgs,
    preflight: &Preflight,
    plan_hashes: &BTreeMap<String, Option<Digest>>,
) -> Result<PathBuf, MigrateError> {
    let parent = home.join(".local/state/ods").join(MIGRATION_BACKUP_PARENT);
    match fs::symlink_metadata(&parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&parent)?;
            set_mode_0700(&parent)?;
        }
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(MigrateError::Validation {
                    message: format!(
                        "migration backup parent '{}' must be a directory, not a symlink or file",
                        parent.display()
                    ),
                });
            }
            if mode_of(&metadata) != 0o700 {
                return Err(MigrateError::Validation {
                    message: format!(
                        "migration backup parent '{}' must use mode 0700",
                        parent.display()
                    ),
                });
            }
        }
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let mut index = 0_u32;
    let backup_dir = loop {
        let candidate = if index == 0 {
            parent.join(format!("migration-backup-{stamp}"))
        } else {
            parent.join(format!("migration-backup-{stamp}-{index}"))
        };
        if fs::symlink_metadata(&candidate).is_err() {
            break candidate;
        }
        index += 1;
        if index > 1000 {
            return Err(MigrateError::Validation {
                message: format!(
                    "could not allocate a migration backup directory under '{}'",
                    parent.display()
                ),
            });
        }
    };
    fs::create_dir(&backup_dir)?;
    set_mode_0700(&backup_dir)?;

    let mut copied = Vec::new();
    let mut record = |name: &str, result: Result<bool, MigrateError>| -> Result<(), MigrateError> {
        match result {
            Ok(true) => {
                copied.push(name.to_string());
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => Err(error),
        }
    };

    let result = (|| -> Result<(), MigrateError> {
        record(
            STATE_FILE_NAME,
            copy_optional_file(
                &home.join(".local/state/ods").join(STATE_FILE_NAME),
                &backup_dir.join(STATE_FILE_NAME),
            ),
        )?;
        record(
            "profiles.yaml",
            copy_optional_file(
                &home.join(".config/ods/profiles.yaml"),
                &backup_dir.join("profiles.yaml"),
            ),
        )?;
        record(
            "catalogs.yaml",
            copy_optional_file(
                &home.join(".config/ods/catalogs.yaml"),
                &backup_dir.join("catalogs.yaml"),
            ),
        )?;
        record(
            ssh_config::MANAGED_FILE_NAME,
            copy_optional_file(
                &ssh_config::managed_file_path(home),
                &backup_dir.join(ssh_config::MANAGED_FILE_NAME),
            ),
        )?;
        record(
            "profiles",
            copy_optional_tree(
                &home.join(".local/share/ods/profiles"),
                &backup_dir.join("profiles"),
            ),
        )?;
        record(
            "catalogs",
            copy_optional_tree(
                &home.join(".local/share/ods/catalogs"),
                &backup_dir.join("catalogs"),
            ),
        )?;
        record(
            "backups-tier1",
            copy_optional_tree(&preflight.legacy_root, &backup_dir.join("backups-tier1")),
        )?;
        Ok(())
    })();

    if let Err(error) = result {
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(error);
    }

    let marker = MigrationBackupMarker {
        schema_version: 1,
        tool: "ods migrate".to_string(),
        created_at_unix_seconds: stamp,
        args: MigrationBackupArgs {
            from_profile_path: args.from_profile_path.display().to_string(),
            from_template: args.from_template.clone(),
            to_template: args.to_template.clone(),
            catalog_alias: args.catalog_alias.clone(),
            catalog_source: preflight.catalog_record.source().to_string(),
            catalog_ref: preflight.catalog_record.git_ref().to_string(),
            catalog_commit: preflight.catalog_record.commit().to_string(),
            old_manifest_digest: preflight.old_semantic_digest.to_string(),
            old_template_digest: preflight.old_template_digest.to_string(),
            catalog_digest: preflight.catalog_digest.to_string(),
            new_template_digest: preflight.new_template_digest.to_string(),
        },
        records: preflight
            .state
            .as_ref()
            .map(|state| {
                state
                    .sandboxes
                    .iter()
                    .map(|record| MigrationBackupRecord {
                        name: record.name.clone(),
                        instance_id: record.instance_id.clone(),
                        managed_id_from: record.managed_id.clone(),
                        managed_id_to: format!("sbx_{}", managed_id_suffix(&record.managed_id)),
                        plan_hash_recomputed: plan_hashes
                            .get(&record.managed_id)
                            .cloned()
                            .flatten()
                            .is_some(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        backups_moved: preflight
            .backups
            .iter()
            .map(|backup| MigrationBackupBackup {
                backup_id: backup.backup_id.clone(),
                from: backup.from.display().to_string(),
                to: backup.to.display().to_string(),
                archive_sha256: backup.archive_sha256.clone(),
                archive_size: backup.archive_size,
            })
            .collect(),
        restore_reviews_moved: preflight.restore_reviews.len(),
        copied,
        preserved_until: "the new ods verifies the migrated target".to_string(),
    };
    let marker_text = serde_json::to_vec_pretty(&marker)?;
    let mut marker_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(backup_dir.join(MIGRATION_BACKUP_MARKER))?;
    use std::io::Write;
    marker_file.write_all(&marker_text)?;
    marker_file.sync_all()?;
    drop(marker_file);
    set_mode_0600(&backup_dir.join(MIGRATION_BACKUP_MARKER))?;

    Ok(backup_dir)
}

#[derive(Serialize)]
struct MigrationBackupMarker {
    schema_version: u32,
    tool: String,
    created_at_unix_seconds: u64,
    args: MigrationBackupArgs,
    records: Vec<MigrationBackupRecord>,
    backups_moved: Vec<MigrationBackupBackup>,
    restore_reviews_moved: usize,
    copied: Vec<String>,
    preserved_until: String,
}

#[derive(Serialize)]
struct MigrationBackupArgs {
    from_profile_path: String,
    from_template: String,
    to_template: String,
    catalog_alias: String,
    catalog_source: String,
    catalog_ref: String,
    catalog_commit: String,
    old_manifest_digest: String,
    old_template_digest: String,
    catalog_digest: String,
    new_template_digest: String,
}

#[derive(Serialize)]
struct MigrationBackupRecord {
    name: String,
    instance_id: String,
    managed_id_from: String,
    managed_id_to: String,
    plan_hash_recomputed: bool,
}

#[derive(Serialize)]
struct MigrationBackupBackup {
    backup_id: String,
    from: String,
    to: String,
    archive_sha256: String,
    archive_size: u64,
}

fn move_backups(
    _home: &Path,
    preflight: &Preflight,
    rollback: &mut Rollback,
) -> Result<(), MigrateError> {
    if !preflight.current_root_exists && !preflight.backups.is_empty() {
        // ensure the generic root exists with mode 0700
        fs::create_dir_all(&preflight.current_root)?;
        set_mode_0700(&preflight.current_root)?;
        rollback.created_current_root = true;
    } else if !preflight.current_root_exists && !preflight.restore_reviews.is_empty() {
        fs::create_dir_all(&preflight.current_root)?;
        set_mode_0700(&preflight.current_root)?;
        rollback.created_current_root = true;
    }

    for review in &preflight.restore_reviews {
        let parent = review.to.parent().expect("review destination has a parent");
        if !parent.exists() {
            fs::create_dir(parent)?;
            set_mode_0700(parent)?;
            rollback.created_reviews_root = true;
        }
        fs::rename(&review.from, &review.to)?;
        rollback
            .moved_reviews
            .push((review.from.clone(), review.to.clone()));
    }

    for backup in &preflight.backups {
        fs::rename(&backup.from, &backup.to)?;
        rollback
            .moved_backups
            .push((backup.from.clone(), backup.to.clone()));
    }

    // Every moved backup is re-verified at its new path before the migration
    // is accepted.
    for backup in &preflight.backups {
        let metadata = fs::symlink_metadata(&backup.to)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return invalid_backups(format!(
                "moved backup '{}' must be a directory, not a symlink or file",
                backup.to.display()
            ));
        }
        if mode_of(&metadata) != 0o700 {
            return invalid_backups(format!(
                "moved backup '{}' must use mode 0700",
                backup.to.display()
            ));
        }
        migration::verify_source_backup(
            &backup.to.join(BACKUP_ID_ARCHIVE),
            &backup.to.join(BACKUP_ID_MANIFEST),
        )
        .map_err(|error| MigrateError::Backups {
            message: format!(
                "backup '{}' failed verification at its new path: {error}",
                backup.backup_id
            ),
        })?;
    }
    for review in &preflight.restore_reviews {
        let metadata = fs::symlink_metadata(&review.to)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return invalid_backups(format!(
                "moved restore review '{}' must be a directory",
                review.to.display()
            ));
        }
        let review_file = review.to.join("review.jsonl");
        let review_metadata = fs::symlink_metadata(&review_file)?;
        if review_metadata.file_type().is_symlink() || !review_metadata.is_file() {
            return invalid_backups(format!(
                "moved restore review file '{}' must be a regular file",
                review_file.display()
            ));
        }
        let contents = fs::read_to_string(&review_file)?;
        let expected_plan_hash = format!("sha256:{}", review.plan_hash_dir);
        verify_review_lines(&contents, &expected_plan_hash, &review_file)?;
    }

    // Remove the legacy restore-reviews directory when it is empty;
    // anything unexpected fails closed and triggers a rollback.
    let legacy_reviews = preflight.legacy_root.join(RESTORE_REVIEWS);
    match fs::remove_dir(&legacy_reviews) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return invalid_backups(format!(
                "restore-reviews directory '{}' is not empty after the migration; refusing to remove it",
                legacy_reviews.display()
            ))
        }
    }

    // Remove the legacy root only when it is empty; anything unexpected fails
    // closed and triggers a rollback.
    match fs::remove_dir(&preflight.legacy_root) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => invalid_backups(format!(
            "backup directory '{}' is not empty after the migration; refusing to remove it",
            preflight.legacy_root.display()
        )),
    }
}

fn write_v3_state(home: &Path, state: &SandboxState) -> Result<(), MigrateError> {
    let state_directory = home.join(".local/state/ods");
    match fs::symlink_metadata(&state_directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&state_directory)?;
            set_mode_0700(&state_directory)?;
        }
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(MigrateError::State {
                    message: format!(
                        "state directory '{}' must be a directory, not a symlink or file",
                        state_directory.display()
                    ),
                });
            }
        }
    }
    let store = HostStateStore::new(&state_directory);
    store.write_yaml_file(STATE_FILE_NAME, state, MAX_STATE_BYTES, |_| Ok(()))?;
    Ok(())
}

fn record_plan_hashes(
    preflight: &Preflight,
) -> Result<BTreeMap<String, Option<Digest>>, MigrateError> {
    let mut plan_hashes = BTreeMap::new();
    if let Some(state) = preflight.state.as_ref() {
        for record in &state.sandboxes {
            plan_hashes.insert(
                record.managed_id.clone(),
                plan_hash_for_record(preflight, record)?,
            );
        }
    }
    Ok(plan_hashes)
}

fn build_report(
    mode: MigrateMode,
    preflight: &Preflight,
    plan_hashes: &BTreeMap<String, Option<Digest>>,
    migration_backup: Option<PathBuf>,
) -> MigrateReport {
    let records = preflight
        .state
        .as_ref()
        .map(|state| {
            state
                .sandboxes
                .iter()
                .map(|record| MigrateRecordOutcome {
                    name: record.name.clone(),
                    instance_id: record.instance_id.clone(),
                    managed_id_from: record.managed_id.clone(),
                    managed_id_to: format!("sbx_{}", managed_id_suffix(&record.managed_id)),
                    plan_hash_recomputed: plan_hashes
                        .get(&record.managed_id)
                        .cloned()
                        .flatten()
                        .is_some(),
                })
                .collect()
        })
        .unwrap_or_default();
    MigrateReport {
        mode,
        records,
        backups: preflight
            .backups
            .iter()
            .map(|backup| MigrateBackupOutcome {
                backup_id: backup.backup_id.clone(),
                from: backup.from.clone(),
                to: backup.to.clone(),
                archive_sha256: backup.archive_sha256.clone(),
                archive_size: backup.archive_size,
            })
            .collect(),
        restore_reviews_moved: preflight.restore_reviews.len(),
        legacy_restore_review_entries: preflight
            .restore_reviews
            .iter()
            .map(|review| review.legacy_entries)
            .sum(),
        ssh_blocks_retagged: preflight.ssh.as_ref().map(|ssh| ssh.blocks),
        migration_backup,
    }
}

/// Run the one-time host migration. Dry-run performs the full verification
/// and reports the plan without writing; execute backs up host state, then
/// migrates it, rolling back on any failure.
pub fn migrate(home: &Path, args: &MigrateArgs) -> Result<MigrateReport, MigrateError> {
    // Both modes run the same read-only preflight exactly once. Dry-run runs
    // it unlocked and reports the plan without writing; execute takes the
    // mutation lock first so nothing can interleave with the migration, then
    // validates once.
    if args.mode == MigrateMode::DryRun {
        let preflight = preflight(home, args)?;
        let plan_hashes = record_plan_hashes(&preflight)?;
        return Ok(build_report(
            MigrateMode::DryRun,
            &preflight,
            &plan_hashes,
            None,
        ));
    }

    let _guard = HostStateStore::new(home.join(".local/state/ods")).try_acquire_mutation_lock()?;
    let preflight = preflight(home, args)?;
    let plan_hashes = record_plan_hashes(&preflight)?;

    let mut rollback = Rollback {
        home: home.to_path_buf(),
        migration_backup: PathBuf::new(),
        state_preexisted: preflight.state_preexisted,
        state_replaced: false,
        fragment_preexisted: preflight.ssh.is_some(),
        fragment_rewritten: false,
        moved_backups: Vec::new(),
        moved_reviews: Vec::new(),
        created_current_root: false,
        created_reviews_root: false,
    };

    let migration_backup = match create_migration_backup(home, args, &preflight, &plan_hashes) {
        Ok(path) => path,
        Err(error) => {
            return Err(MigrateError::Validation {
                message: format!(
                    "the host-state backup failed before any migration step ran; nothing was changed: {error}"
                ),
            })
        }
    };
    rollback.migration_backup = migration_backup.clone();

    let outcome = (|| -> Result<(), MigrateError> {
        move_backups(home, &preflight, &mut rollback)?;
        let state = build_v3_state(&preflight, &plan_hashes)?;
        rollback.state_replaced = true;
        write_v3_state(home, &state)?;

        if let Some(ssh) = preflight.ssh.as_ref() {
            let contents = fs::read_to_string(&ssh.path)?;
            let retagged =
                ssh_config::retag_managed_ids(&contents, &ssh.mapping).map_err(|error| {
                    MigrateError::Ssh {
                        message: format!(
                            "the managed SSH fragment '{}' could not be retagged: {error}",
                            ssh.path.display()
                        ),
                    }
                })?;
            rollback.fragment_rewritten = true;
            fs::write(&ssh.path, &retagged)?;
            if let Ok(file) = fs::File::open(&ssh.path) {
                let _ = file.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(error) = outcome {
        return Err(rollback.failed(error));
    }

    Ok(build_report(
        MigrateMode::Execute,
        &preflight,
        &plan_hashes,
        Some(migration_backup),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_home() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("temporary home");
        let path = directory.path().to_path_buf();
        (directory, path)
    }

    #[test]
    fn rollback_restores_state_fragment_and_backups() {
        let (temporary, home) = fixture_home();
        let state_directory = home.join(".local/state/ods");
        fs::create_dir_all(&state_directory).expect("state directory");
        let migration_backup = state_directory
            .join(MIGRATION_BACKUP_PARENT)
            .join("migration-backup-1000");
        fs::create_dir_all(&migration_backup).expect("migration backup directory");
        fs::write(
            migration_backup.join(STATE_FILE_NAME),
            "schema_version: 2\n",
        )
        .expect("state backup");
        fs::write(
            migration_backup.join(ssh_config::MANAGED_FILE_NAME),
            "fragment backup\n",
        )
        .expect("fragment backup");

        fs::write(state_directory.join(STATE_FILE_NAME), "schema_version: 3\n")
            .expect("written state");
        let fragment = ssh_config::managed_file_path(&home);
        fs::create_dir_all(fragment.parent().expect("fragment parent"))
            .expect("fragment directory");
        fs::write(&fragment, "retagged fragment\n").expect("written fragment");

        let legacy = legacy_root(&home);
        let current = current_root(&home);
        let backup_id = format!("instance-{}", "f".repeat(64));
        let moved = current.join(&backup_id);
        fs::create_dir_all(&moved).expect("moved backup");
        fs::write(moved.join("backup.json"), "{}").expect("moved manifest");
        let original = legacy.join(&backup_id);

        let rollback = Rollback {
            home: home.clone(),
            migration_backup: migration_backup.clone(),
            state_preexisted: true,
            state_replaced: true,
            fragment_preexisted: true,
            fragment_rewritten: true,
            moved_backups: vec![(original.clone(), moved.clone())],
            moved_reviews: Vec::new(),
            created_current_root: true,
            created_reviews_root: false,
        };
        let error = rollback.failed(MigrateError::Backups {
            message: "boom".to_string(),
        });
        let text = error.to_string();
        assert!(text.contains("boom"), "{text}");
        assert!(text.contains("restored state.yaml"), "{text}");
        assert!(text.contains("restored the managed SSH fragment"), "{text}");
        assert!(text.contains("moved back to"), "{text}");
        assert!(text.contains("Rollback complete"), "{text}");

        assert_eq!(
            fs::read_to_string(state_directory.join(STATE_FILE_NAME)).expect("state"),
            "schema_version: 2\n"
        );
        assert_eq!(
            fs::read_to_string(&fragment).expect("fragment"),
            "fragment backup\n"
        );
        assert!(original.is_dir());
        assert!(original.join("backup.json").is_file());
        assert!(!moved.exists());
        if current.exists() {
            // The rollback recreates the legacy root inside the backups root
            // when it moves the backup back, so the backups root is kept.
            assert!(current.join("tier1").is_dir());
        }
        assert!(migration_backup.is_dir(), "migration backup kept");
        drop(temporary);
    }

    #[test]
    fn rollback_removes_state_and_fragment_when_they_did_not_exist() {
        let (_temporary, home) = fixture_home();
        let state_directory = home.join(".local/state/ods");
        fs::create_dir_all(&state_directory).expect("state directory");
        let migration_backup = state_directory
            .join(MIGRATION_BACKUP_PARENT)
            .join("migration-backup-1000");
        fs::create_dir_all(&migration_backup).expect("migration backup directory");

        let state_path = state_directory.join(STATE_FILE_NAME);
        fs::write(&state_path, "schema_version: 3\n").expect("written state");
        let fragment = ssh_config::managed_file_path(&home);
        fs::create_dir_all(fragment.parent().expect("fragment parent"))
            .expect("fragment directory");
        fs::write(&fragment, "new fragment\n").expect("written fragment");

        let rollback = Rollback {
            home: home.clone(),
            migration_backup,
            state_preexisted: false,
            state_replaced: true,
            fragment_preexisted: false,
            fragment_rewritten: true,
            moved_backups: Vec::new(),
            moved_reviews: Vec::new(),
            created_current_root: false,
            created_reviews_root: false,
        };
        let error = rollback.failed(MigrateError::Backups {
            message: "boom".to_string(),
        });
        let text = error.to_string();
        assert!(text.contains("Rollback complete"), "{text}");
        assert!(!state_path.exists(), "created state must be removed");
        assert!(!fragment.exists(), "created fragment must be removed");
    }

    #[test]
    fn rollback_reports_manual_recovery_when_a_step_fails() {
        let (_temporary, home) = fixture_home();
        let state_directory = home.join(".local/state/ods");
        fs::create_dir_all(&state_directory).expect("state directory");
        // Migration backup has no state.yaml to restore from: the restore must
        // fail and the report must demand manual recovery.
        let migration_backup = state_directory
            .join(MIGRATION_BACKUP_PARENT)
            .join("migration-backup-1000");
        fs::create_dir_all(&migration_backup).expect("migration backup directory");
        fs::write(state_directory.join(STATE_FILE_NAME), "schema_version: 3\n")
            .expect("written state");

        let rollback = Rollback {
            home: home.clone(),
            migration_backup,
            state_preexisted: true,
            state_replaced: true,
            fragment_preexisted: false,
            fragment_rewritten: false,
            moved_backups: Vec::new(),
            moved_reviews: Vec::new(),
            created_current_root: false,
            created_reviews_root: false,
        };
        let error = rollback.failed(MigrateError::Backups {
            message: "boom".to_string(),
        });
        let text = error.to_string();
        assert!(text.contains("FAILED to restore state.yaml"), "{text}");
        assert!(text.contains("MANUAL RECOVERY REQUIRED"), "{text}");
    }
}
