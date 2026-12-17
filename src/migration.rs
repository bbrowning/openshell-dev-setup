use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
};

use crate::{
    host_state::{
        HostState, HostStateError, HostStateStore, Provenance, RoleState, TransactionPhase,
    },
    manifest::{Digest, GuestPath, Manifest, Role},
    occupancy, plan,
    status::{GatewaySandbox, GuestChecksum, GuestInventoryMetadata, OpenShellAdapter},
    tier1::{Tier1State, Tier1StateStore, Tier1TemplateManifest},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha256Digest, Sha256};
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Manifest(#[from] crate::manifest::ManifestError),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    Status(#[from] crate::status::StatusError),
    #[error(transparent)]
    Occupancy(#[from] occupancy::OccupancyError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error("tier1 migration preflight is invalid: {message}")]
    Validation { message: String },
    #[error("tier1 source backup is invalid: {message}")]
    BackupValidation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, MigrationError> {
    Err(MigrationError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationPreflightPlan {
    pub schema_version: u32,
    pub dry_run: bool,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_instance_id: String,
    pub target_name: String,
    pub manifest_digest: Digest,
    pub creation_plan_hash: Option<Digest>,
    pub inventory: Vec<InventoryEntry>,
    pub excluded: Vec<ExcludedEntry>,
    pub collisions: Vec<MigrationCollision>,
    pub commands: Vec<plan::PlanCommand>,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryEntry {
    pub path: GuestPath,
    pub kind: InventoryKind,
    pub size: u64,
    pub mode: String,
    pub link_target: Option<String>,
    pub sha256: Option<Digest>,
    pub classification: ContentClassification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryKind {
    File,
    Symlink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentClassification {
    UserContent,
    Dotfile,
    ToolCache,
    GeneratedState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedEntry {
    pub path: GuestPath,
    pub reason: ExclusionReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    ManifestManaged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationCollision {
    pub path: GuestPath,
    pub source: InventoryEntry,
    pub destination: InventoryEntry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InventoryPass {
    metadata: Vec<GuestInventoryMetadata>,
    checksums: Vec<GuestChecksum>,
    eligible_paths: Vec<GuestPath>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourcePassFiles {
    metadata_path: PathBuf,
    checksums_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourcePassSummary {
    entry_count: u64,
    file_count: u64,
    directory_count: u64,
    symlink_count: u64,
    metadata_sha256: Digest,
    metadata_size: u64,
    checksums_sha256: Digest,
    checksums_size: u64,
}

pub const BACKUP_SOURCE_ROOT: &str = "/sandbox";
const BACKUP_SCHEMA_VERSION: u32 = 1;
const SOURCE_BACKUP_SCHEMA_VERSION: u32 = 4;
const BACKUP_ARCHIVE_NAME: &str = "backup.tar";
const BACKUP_MANIFEST_NAME: &str = "backup.json";
const SOURCE_INVENTORY_NAME: &str = "inventory.bin";
const SOURCE_CHECKSUMS_NAME: &str = "checksums.bin";
const SOURCE_REVIEW_SCHEMA_VERSION: u32 = 2;
const SOURCE_REVIEW_NAME: &str = "review.jsonl";
const BACKUP_QUIESCENCE_PASSES: u32 = 3;
const MAX_INVENTORY_DRIFT_PATHS: usize = 10;
const MAX_HUMAN_ROOTS: usize = 10;
const MAX_HUMAN_BLOCKERS: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuiescedBackupManifest {
    pub schema_version: u32,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_instance_id: String,
    pub target_name: String,
    pub manifest_digest: Digest,
    pub creation_plan_hash: Option<Digest>,
    pub source_root: String,
    pub backup_id: String,
    pub archive_name: String,
    pub archive_sha256: Digest,
    pub archive_size: u64,
    pub files: Vec<BackupFileRecord>,
    pub directories: Vec<BackupDirectoryRecord>,
    pub symlinks: Vec<BackupSymlinkRecord>,
    pub excluded: Vec<ExcludedEntry>,
    pub quiescence_passes: u32,
    pub backup_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupFileRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupDirectoryRecord {
    pub path: GuestPath,
    pub mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSymlinkRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceBackup {
    pub manifest: SourceBackupManifest,
    pub archive_path: PathBuf,
    pub manifest_path: PathBuf,
    pub inventory_path: PathBuf,
    pub checksums_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBackupManifest {
    pub schema_version: u32,
    pub source_instance_id: String,
    pub source_name: String,
    pub source_root: String,
    pub backup_id: String,
    pub archive_name: String,
    pub archive_sha256: Digest,
    pub archive_size: u64,
    pub inventory_name: String,
    pub inventory_sha256: Digest,
    pub inventory_size: u64,
    pub checksums_name: String,
    pub checksums_sha256: Digest,
    pub checksums_size: u64,
    pub entry_count: u64,
    pub file_count: u64,
    pub directory_count: u64,
    pub symlink_count: u64,
    pub quiescence_passes: u32,
    pub backup_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RestorePreflightPlan {
    pub schema_version: u32,
    pub backup_id: String,
    pub backup_hash: Digest,
    pub archive_sha256: Digest,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_managed_id: String,
    pub target_name: String,
    pub target_gateway_name: String,
    pub target_instance_id: String,
    pub target_manifest_digest: Digest,
    pub target_template_digest: Digest,
    pub target_creation_plan_hash: Option<Digest>,
    pub review: Vec<RestoreReviewEntry>,
    pub review_path: PathBuf,
    pub pinned_identical: usize,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreReviewEntry {
    pub schema_version: u32,
    pub plan_hash: Digest,
    pub path: GuestPath,
    pub kind: RestoreReviewKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreReviewKind {
    ManagedCollision,
}

#[derive(Serialize)]
struct RestorePlanHashInput<'a> {
    schema_version: u32,
    backup_id: &'a str,
    backup_hash: &'a Digest,
    archive_sha256: &'a Digest,
    source_instance_id: &'a str,
    source_name: &'a str,
    target_managed_id: &'a str,
    target_name: &'a str,
    target_gateway_name: &'a str,
    target_instance_id: &'a str,
    target_manifest_digest: &'a Digest,
    target_template_digest: &'a Digest,
    target_creation_plan_hash: Option<&'a Digest>,
    collisions: &'a [String],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuiescedBackup {
    pub manifest: QuiescedBackupManifest,
    pub archive_path: std::path::PathBuf,
    pub manifest_path: std::path::PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassifiedMigrationPlan {
    pub schema_version: u32,
    pub read_only: bool,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_instance_id: String,
    pub target_name: String,
    pub manifest_digest: Digest,
    pub creation_plan_hash: Option<Digest>,
    pub backup: MigrationBackupPlan,
    pub target: MigrationTargetPlan,
    pub collisions: Vec<ClassifiedMigrationCollision>,
    pub commands: Vec<ClassifiedMigrationCommand>,
    pub counts: MigrationPlanCounts,
    pub backup_classifications: ClassificationCounts,
    pub target_classifications: ClassificationCounts,
    pub selected_restore_roots: Vec<GuestPath>,
    pub commands_executed: u32,
    pub blocking: bool,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationBackupPlan {
    pub archive_path: std::path::PathBuf,
    pub manifest_path: std::path::PathBuf,
    pub backup_id: String,
    pub archive_sha256: Digest,
    pub archive_size: u64,
    pub backup_hash: Digest,
    pub provenance: BackupProvenance,
    pub records: Vec<ClassifiedBackupRecord>,
    pub selected_restore: Vec<RestorePlanRecord>,
    pub excluded: Vec<MigrationExclusion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BackupProvenance {
    pub target_instance_id: String,
    pub target_name: String,
    pub manifest_digest: Digest,
    pub creation_plan_hash: Option<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationTargetPlan {
    pub inventory_passes: u32,
    pub records: Vec<ClassifiedTargetRecord>,
    pub excluded: Vec<MigrationExclusion>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionOrigin {
    Backup,
    Target,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationExclusion {
    pub origin: ExclusionOrigin,
    pub path: GuestPath,
    pub reason: ExclusionReason,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationPlanCounts {
    pub backup_files: usize,
    pub backup_directories: usize,
    pub backup_symlinks: usize,
    pub backup_excluded: usize,
    pub target_files: usize,
    pub target_directories: usize,
    pub target_symlinks: usize,
    pub target_excluded: usize,
    pub selected_restore_records: usize,
    pub collisions: usize,
    pub hard_blockers: usize,
    pub commands: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassificationCounts {
    pub user_created: usize,
    pub manifest_managed: usize,
    pub generated_tool_state: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationClassification {
    UserCreated,
    ManifestManaged,
    GeneratedToolState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum ClassifiedBackupRecord {
    File(BackupFilePlanRecord),
    Directory(BackupDirectoryPlanRecord),
    Symlink(BackupSymlinkPlanRecord),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BackupFilePlanRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub sha256: Digest,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BackupDirectoryPlanRecord {
    pub path: GuestPath,
    pub mode: String,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BackupSymlinkPlanRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub target: String,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum ClassifiedTargetRecord {
    File(TargetFilePlanRecord),
    Directory(TargetDirectoryPlanRecord),
    Symlink(TargetSymlinkPlanRecord),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetFilePlanRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub sha256: Option<Digest>,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetDirectoryPlanRecord {
    pub path: GuestPath,
    pub mode: String,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetSymlinkPlanRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub target: String,
    pub classification: MigrationClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RestorePlanRecord {
    File(BackupFilePlanRecord),
    Directory(BackupDirectoryPlanRecord),
    Symlink(BackupSymlinkPlanRecord),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClassifiedMigrationCollision {
    pub path: GuestPath,
    pub source: ClassifiedBackupRecord,
    pub target: ClassifiedTargetRecord,
    pub category: MigrationCollisionCategory,
    pub remediation: CollisionRemediation,
    pub blocking: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ClassifiedMigrationCommand {
    RestoreBackup {
        source_instance_id: String,
        target_instance_id: String,
        backup_sha256: Digest,
        plan_sha256: Digest,
    },
    VerifyMigration {
        source_instance_id: String,
        target_instance_id: String,
        backup_sha256: Digest,
        plan_sha256: Digest,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationCollisionCategory {
    Identical,
    GeneratedRootOverlap,
    TargetAuthoritativeOverlap,
    UserCreatedMismatch,
    TypeMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CollisionRemediation {
    None,
    PreserveTarget,
    ReviewBeforeTargetReplacement,
    RequiresReviewedRootReplacement,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum MigrationCommandTemplate {
    RestoreBackup {
        source_instance_id: String,
        target_instance_id: String,
        backup_sha256: Digest,
    },
    VerifyMigration {
        source_instance_id: String,
        target_instance_id: String,
        backup_sha256: Digest,
    },
}

pub fn preflight(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &plan::HostConfig,
    home: &Path,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<MigrationPreflightPlan, MigrationError> {
    validate_instance_id(source_instance_id)?;
    let rendered_plan = plan::render(repository_root, manifest, Role::Default, host_config)?;
    let managed_paths = managed_paths_from_plan(&rendered_plan);
    let target_name = physical_name(&rendered_plan)?;
    let host_state = crate::host_state::HostStateStore::for_home(home)
        .read()?
        .ok_or_else(|| MigrationError::Validation {
            message: "managed default target is absent from ODS state".to_string(),
        })?;
    let target_state = validate_target_state(&host_state, manifest, &rendered_plan)?;
    let target_instance_id = target_state.instance_id.clone();

    let initial_sandboxes = adapter.list_sandbox_summaries()?;
    let source = require_exact_sandbox(&initial_sandboxes, source_instance_id)?;
    let target = require_exact_sandbox(&initial_sandboxes, &target_instance_id)?;
    ensure_target_occupancy(
        &host_state,
        &initial_sandboxes,
        &target,
        target_name,
        &target_instance_id,
    )?;
    ensure_foreign_source(&host_state, &source, &target_instance_id)?;

    let first_source_pass = read_inventory_pass(adapter, source_instance_id, &managed_paths)?;
    let second_source_pass = read_inventory_pass(adapter, source_instance_id, &managed_paths)?;
    if first_source_pass != second_source_pass {
        return invalid(format!(
            "foreign source inventory changed between the two required passes: {}",
            inventory_drift_summary(&first_source_pass, &second_source_pass)
        ));
    }

    let first_target_pass = read_inventory_pass(adapter, &target_instance_id, &managed_paths)?;
    let second_target_pass = read_inventory_pass(adapter, &target_instance_id, &managed_paths)?;
    if first_target_pass != second_target_pass {
        return invalid(format!(
            "managed target inventory changed between the two required passes: {}",
            inventory_drift_summary(&first_target_pass, &second_target_pass)
        ));
    }

    let final_sandboxes = adapter.list_sandbox_summaries()?;
    let final_source = require_exact_sandbox(&final_sandboxes, source_instance_id)?;
    let final_target = require_exact_sandbox(&final_sandboxes, &target_instance_id)?;
    if final_source != source || final_target != target {
        return invalid("gateway identity changed during migration preflight");
    }

    let inventory = inventory_entries(&second_source_pass, &managed_paths)?;
    let excluded = excluded_entries(&second_source_pass, &managed_paths)?;
    let destination_inventory = inventory_entries(&second_target_pass, &managed_paths)?;
    let destination_by_path = destination_inventory
        .iter()
        .map(|entry| (entry.path.as_ref().to_string(), entry.clone()))
        .collect::<BTreeMap<_, _>>();
    let collisions = inventory
        .iter()
        .filter_map(|entry| {
            destination_by_path
                .get(entry.path.as_ref())
                .map(|destination| MigrationCollision {
                    path: entry.path.clone(),
                    source: entry.clone(),
                    destination: destination.clone(),
                })
        })
        .collect::<Vec<_>>();

    let plan_hash = canonical_plan_hash(PlanHashInput {
        schema_version: 1,
        dry_run: true,
        source_instance_id,
        source_name: &source.name,
        target_instance_id: &target_instance_id,
        target_name,
        manifest_digest: &rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.as_ref(),
        inventory: &inventory,
        excluded: &excluded,
        collisions: &collisions,
        commands: &[],
    });

    Ok(MigrationPreflightPlan {
        schema_version: 1,
        dry_run: true,
        source_instance_id: source_instance_id.to_string(),
        source_name: source.name.clone(),
        target_instance_id,
        target_name: target.name.clone(),
        manifest_digest: rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.clone(),
        inventory,
        excluded,
        collisions,
        commands: Vec::new(),
        plan_hash,
    })
}

pub fn classified_migration_plan(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &plan::HostConfig,
    home: &Path,
    source_instance_id: &str,
    accepted_backup_sha256: &Digest,
    adapter: &dyn OpenShellAdapter,
) -> Result<ClassifiedMigrationPlan, MigrationError> {
    validate_instance_id(source_instance_id)?;
    let rendered_plan = plan::render(repository_root, manifest, Role::Default, host_config)?;
    let managed_paths = managed_paths_from_plan(&rendered_plan);
    let target_name = physical_name(&rendered_plan)?;
    let host_state = crate::host_state::HostStateStore::for_home(home)
        .read()?
        .ok_or_else(|| MigrationError::Validation {
            message: "managed default target is absent from ODS state".to_string(),
        })?;
    let target_state = validate_target_state(&host_state, manifest, &rendered_plan)?;
    let target_instance_id = target_state.instance_id.clone();

    let initial_sandboxes = adapter.list_sandbox_summaries()?;
    let source = require_exact_sandbox(&initial_sandboxes, source_instance_id)?;
    let target = require_exact_sandbox(&initial_sandboxes, &target_instance_id)?;
    ensure_target_occupancy(
        &host_state,
        &initial_sandboxes,
        &target,
        target_name,
        &target_instance_id,
    )?;
    ensure_foreign_source(&host_state, &source, &target_instance_id)?;

    let (archive_path, manifest_path) =
        accepted_backup_paths(home, source_instance_id, accepted_backup_sha256)?;
    let backup_manifest = verify_backup(&archive_path, &manifest_path)?;
    validate_backup_binding(&backup_manifest, source_instance_id, accepted_backup_sha256)?;

    let first_target_pass = read_inventory_pass(adapter, &target_instance_id, &managed_paths)?;
    let second_target_pass = read_inventory_pass(adapter, &target_instance_id, &managed_paths)?;
    if first_target_pass != second_target_pass {
        return invalid(format!(
            "managed target inventory changed between the two required passes: {}",
            inventory_drift_summary(&first_target_pass, &second_target_pass)
        ));
    }

    let final_sandboxes = adapter.list_sandbox_summaries()?;
    let final_source = require_exact_sandbox(&final_sandboxes, source_instance_id)?;
    let final_target = require_exact_sandbox(&final_sandboxes, &target_instance_id)?;
    if final_source != source || final_target != target {
        return invalid("gateway identity changed during checksummed migration planning");
    }

    let backup_records = backup_classified_records(&backup_manifest, &rendered_plan)?;
    let target_records = target_classified_records(&second_target_pass, &rendered_plan)?;
    let target_excluded = migration_exclusions(
        &excluded_entries(&second_target_pass, &managed_paths)?,
        ExclusionOrigin::Target,
        &rendered_plan,
    );
    let backup_excluded = migration_exclusions(
        &backup_manifest.excluded,
        ExclusionOrigin::Backup,
        &rendered_plan,
    );
    let selected_restore = selected_restore_records(&backup_records);
    let selected_restore_roots = selected_restore_root_summaries(&selected_restore);
    let collisions = classified_migration_collisions(&backup_records, &target_records);
    let hard_blockers = collisions
        .iter()
        .filter(|collision| collision.blocking)
        .count();
    let command_templates = vec![
        MigrationCommandTemplate::RestoreBackup {
            source_instance_id: source_instance_id.to_string(),
            target_instance_id: target_instance_id.clone(),
            backup_sha256: backup_manifest.archive_sha256.clone(),
        },
        MigrationCommandTemplate::VerifyMigration {
            source_instance_id: source_instance_id.to_string(),
            target_instance_id: target_instance_id.clone(),
            backup_sha256: backup_manifest.archive_sha256.clone(),
        },
    ];
    let counts = MigrationPlanCounts {
        backup_files: backup_records
            .iter()
            .filter(|record| matches!(record, ClassifiedBackupRecord::File(_)))
            .count(),
        backup_directories: backup_records
            .iter()
            .filter(|record| matches!(record, ClassifiedBackupRecord::Directory(_)))
            .count(),
        backup_symlinks: backup_records
            .iter()
            .filter(|record| matches!(record, ClassifiedBackupRecord::Symlink(_)))
            .count(),
        backup_excluded: backup_manifest.excluded.len(),
        target_files: target_records
            .iter()
            .filter(|record| matches!(record, ClassifiedTargetRecord::File(_)))
            .count(),
        target_directories: target_records
            .iter()
            .filter(|record| matches!(record, ClassifiedTargetRecord::Directory(_)))
            .count(),
        target_symlinks: target_records
            .iter()
            .filter(|record| matches!(record, ClassifiedTargetRecord::Symlink(_)))
            .count(),
        target_excluded: target_excluded.len(),
        selected_restore_records: selected_restore.len(),
        collisions: collisions.len(),
        hard_blockers,
        commands: command_templates.len(),
    };
    let backup_classifications = classification_counts(&backup_records);
    let target_classifications = target_classification_counts(&target_records);
    let backup_plan = MigrationBackupPlan {
        archive_path,
        manifest_path,
        backup_id: backup_manifest.backup_id.clone(),
        archive_sha256: backup_manifest.archive_sha256.clone(),
        archive_size: backup_manifest.archive_size,
        backup_hash: backup_manifest.backup_hash.clone(),
        provenance: BackupProvenance {
            target_instance_id: backup_manifest.target_instance_id.clone(),
            target_name: backup_manifest.target_name.clone(),
            manifest_digest: backup_manifest.manifest_digest.clone(),
            creation_plan_hash: backup_manifest.creation_plan_hash.clone(),
        },
        records: backup_records,
        selected_restore,
        excluded: backup_excluded,
    };
    let target_plan = MigrationTargetPlan {
        inventory_passes: 2,
        records: target_records,
        excluded: target_excluded,
    };
    let blocking = hard_blockers > 0;
    let plan_hash = canonical_migration_plan_hash(MigrationPlanHashInput {
        schema_version: 3,
        read_only: true,
        source_instance_id,
        source_name: &backup_manifest.source_name,
        target_instance_id: &target_instance_id,
        target_name,
        manifest_digest: &rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.as_ref(),
        backup: &backup_plan,
        target: &target_plan,
        collisions: &collisions,
        commands: &command_templates,
        counts: &counts,
        backup_classifications: &backup_classifications,
        target_classifications: &target_classifications,
        selected_restore_roots: &selected_restore_roots,
        commands_executed: 0,
        blocking,
    });
    let commands = command_templates
        .into_iter()
        .map(|template| match template {
            MigrationCommandTemplate::RestoreBackup {
                source_instance_id,
                target_instance_id,
                backup_sha256,
            } => ClassifiedMigrationCommand::RestoreBackup {
                source_instance_id,
                target_instance_id,
                backup_sha256,
                plan_sha256: plan_hash.clone(),
            },
            MigrationCommandTemplate::VerifyMigration {
                source_instance_id,
                target_instance_id,
                backup_sha256,
            } => ClassifiedMigrationCommand::VerifyMigration {
                source_instance_id,
                target_instance_id,
                backup_sha256,
                plan_sha256: plan_hash.clone(),
            },
        })
        .collect::<Vec<_>>();

    Ok(ClassifiedMigrationPlan {
        schema_version: 3,
        read_only: true,
        source_instance_id: source_instance_id.to_string(),
        source_name: backup_manifest.source_name,
        target_instance_id,
        target_name: target.name.clone(),
        manifest_digest: rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.clone(),
        backup: backup_plan,
        target: target_plan,
        collisions,
        commands,
        counts,
        backup_classifications,
        target_classifications,
        selected_restore_roots,
        commands_executed: 0,
        blocking,
        plan_hash,
    })
}

pub fn quiesced_backup(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &plan::HostConfig,
    home: &Path,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<QuiescedBackup, MigrationError> {
    validate_instance_id(source_instance_id)?;
    let rendered_plan = plan::render(repository_root, manifest, Role::Default, host_config)?;
    let managed_paths = managed_paths_from_plan(&rendered_plan);
    let target_name = physical_name(&rendered_plan)?;
    let host_state =
        HostStateStore::for_home(home)
            .read()?
            .ok_or_else(|| MigrationError::Validation {
                message: "managed default target is absent from ODS state".to_string(),
            })?;
    let target_state = validate_target_state(&host_state, manifest, &rendered_plan)?;
    let target_instance_id = target_state.instance_id.clone();

    let initial_sandboxes = adapter.list_sandbox_summaries()?;
    let source = require_exact_sandbox(&initial_sandboxes, source_instance_id)?;
    let target = require_exact_sandbox(&initial_sandboxes, &target_instance_id)?;
    ensure_target_occupancy(
        &host_state,
        &initial_sandboxes,
        &target,
        target_name,
        &target_instance_id,
    )?;
    ensure_foreign_source(&host_state, &source, &target_instance_id)?;

    adapter.sync_guest(source_instance_id)?;
    let first_pass = read_inventory_pass(adapter, source_instance_id, &managed_paths)?;
    let second_pass = read_inventory_pass(adapter, source_instance_id, &managed_paths)?;
    if first_pass != second_pass {
        return invalid(format!(
            "foreign source inventory changed before the backup stream: {}",
            inventory_drift_summary(&first_pass, &second_pass)
        ));
    }
    let symlinks = backup_symlink_records(&second_pass)?;

    let backup_root = ensure_fixed_backup_root(home)?;
    let source_directory = ensure_backup_directory(&backup_root, source_instance_id)?;
    let staging = tempfile::tempdir_in(&source_directory)?;
    let archive_path = staging.path().join(BACKUP_ARCHIVE_NAME);
    let mut archive_file = tempfile::Builder::new()
        .prefix(".ods-backup-")
        .suffix(".tar")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(staging.path())?;
    let managed_exclusions = managed_exclusions(&second_pass, &managed_paths)?;
    adapter.stream_guest_backup(
        source_instance_id,
        &managed_exclusions,
        archive_file.as_file_mut(),
    )?;
    archive_file.flush()?;
    archive_file.as_file().sync_all()?;
    archive_file
        .persist(&archive_path)
        .map_err(|error| MigrationError::Io(error.error))?;

    let third_pass = read_inventory_pass(adapter, source_instance_id, &managed_paths)?;
    if second_pass != third_pass {
        return invalid(format!(
            "foreign source inventory changed during the backup stream: {}",
            inventory_drift_summary(&second_pass, &third_pass)
        ));
    }

    let final_sandboxes = adapter.list_sandbox_summaries()?;
    let final_source = require_exact_sandbox(&final_sandboxes, source_instance_id)?;
    let final_target = require_exact_sandbox(&final_sandboxes, &target_instance_id)?;
    if final_source != source || final_target != target {
        return invalid("gateway identity changed during quiesced backup");
    }

    let archive_sha256 = file_sha256(&archive_path)?;
    let archive_size = fs::metadata(&archive_path)?.len();
    let files = backup_file_records(&third_pass, &managed_paths)?;
    let directories = backup_directory_records(&third_pass)?;
    let excluded = excluded_entries(&third_pass, &managed_paths)?;
    let backup_id = format!(
        "{source_instance_id}-{}",
        archive_sha256
            .as_ref()
            .strip_prefix("sha256:")
            .unwrap_or_default()
    );
    let backup_hash = canonical_backup_hash(BackupHashInput {
        schema_version: BACKUP_SCHEMA_VERSION,
        source_instance_id,
        source_name: &source.name,
        target_instance_id: &target_instance_id,
        target_name: &target.name,
        manifest_digest: &rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.as_ref(),
        source_root: BACKUP_SOURCE_ROOT,
        backup_id: &backup_id,
        archive_name: BACKUP_ARCHIVE_NAME,
        archive_sha256: &archive_sha256,
        archive_size,
        files: &files,
        directories: &directories,
        symlinks: &symlinks,
        excluded: &excluded,
        quiescence_passes: BACKUP_QUIESCENCE_PASSES,
    });
    let backup_manifest = QuiescedBackupManifest {
        schema_version: BACKUP_SCHEMA_VERSION,
        source_instance_id: source_instance_id.to_string(),
        source_name: source.name.clone(),
        target_instance_id,
        target_name: target.name.clone(),
        manifest_digest: rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.clone(),
        source_root: BACKUP_SOURCE_ROOT.to_string(),
        backup_id,
        archive_name: BACKUP_ARCHIVE_NAME.to_string(),
        archive_sha256,
        archive_size,
        files,
        directories,
        symlinks,
        excluded,
        quiescence_passes: BACKUP_QUIESCENCE_PASSES,
        backup_hash,
    };

    verify_backup_archive(&archive_path, &backup_manifest, Some(&third_pass)).map_err(|error| {
        MigrationError::Validation {
            message: format!("backup verification failed: {error}"),
        }
    })?;
    let manifest_path = staging.path().join(BACKUP_MANIFEST_NAME);
    write_backup_manifest(&manifest_path, &backup_manifest)?;

    let final_directory = source_directory.join(
        backup_manifest
            .backup_id
            .strip_prefix(&format!("{source_instance_id}-"))
            .unwrap_or(&backup_manifest.backup_id),
    );
    if final_directory.exists() {
        let existing_archive = final_directory.join(BACKUP_ARCHIVE_NAME);
        let existing_manifest_path = final_directory.join(BACKUP_MANIFEST_NAME);
        let existing_manifest = read_backup_manifest(&existing_manifest_path)?;
        if existing_manifest != backup_manifest {
            return invalid("an existing backup directory does not match the verified backup");
        }
        verify_backup_file(&existing_archive, &existing_manifest)?;
        return Ok(QuiescedBackup {
            manifest: existing_manifest,
            archive_path: existing_archive,
            manifest_path: existing_manifest_path,
        });
    }

    fs::rename(staging.path(), &final_directory)?;
    set_mode(&final_directory, 0o700)?;
    set_mode(&final_directory.join(BACKUP_ARCHIVE_NAME), 0o600)?;
    set_mode(&final_directory.join(BACKUP_MANIFEST_NAME), 0o600)?;
    File::open(&source_directory)?.sync_all()?;

    Ok(QuiescedBackup {
        manifest: backup_manifest,
        archive_path: final_directory.join(BACKUP_ARCHIVE_NAME),
        manifest_path: final_directory.join(BACKUP_MANIFEST_NAME),
    })
}

pub fn source_backup(
    home: &Path,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<SourceBackup, MigrationError> {
    source_backup_inner(home, source_instance_id, adapter).map_err(as_backup_validation)
}

fn source_backup_inner(
    home: &Path,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<SourceBackup, MigrationError> {
    validate_instance_id(source_instance_id)?;

    let initial_summaries = adapter.list_sandbox_summaries()?;
    crate::status::validate_gateway_summaries(&initial_summaries).map_err(|_| {
        MigrationError::Validation {
            message: "gateway returned duplicate sandbox instance IDs or physical names"
                .to_string(),
        }
    })?;
    let source = require_exact_sandbox(&initial_summaries, source_instance_id)?.clone();
    adapter.sync_guest(source_instance_id)?;

    let backup_root = ensure_fixed_backup_root(home)?;
    let staging = tempfile::tempdir_in(&backup_root)?;
    let first_pass = stream_inventory_pass(adapter, source_instance_id, staging.path(), 1)?;
    let second_pass = stream_inventory_pass(adapter, source_instance_id, staging.path(), 2)?;
    validate_inventory_pass(&first_pass.metadata_path, &first_pass.checksums_path)?;
    validate_inventory_pass(&second_pass.metadata_path, &second_pass.checksums_path)?;
    if !source_pass_files_equal(&first_pass, &second_pass)? {
        return invalid(format!(
            "source inventory changed before the backup stream: {}",
            "metadata or checksum streams differ"
        ));
    }
    remove_source_pass_files(&first_pass)?;

    let archive_path = staging.path().join(BACKUP_ARCHIVE_NAME);
    let mut archive_file = tempfile::Builder::new()
        .prefix(".ods-backup-")
        .suffix(".tar")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(staging.path())?;
    adapter.stream_guest_backup(source_instance_id, &[], archive_file.as_file_mut())?;
    archive_file.flush()?;
    archive_file.as_file().sync_all()?;
    archive_file
        .persist(&archive_path)
        .map_err(|error| MigrationError::Io(error.error))?;

    let inventory_path = staging.path().join(SOURCE_INVENTORY_NAME);
    let checksums_path = staging.path().join(SOURCE_CHECKSUMS_NAME);
    stream_guest_inventory(
        adapter,
        source_instance_id,
        &inventory_path,
        &checksums_path,
    )?;
    let third_summary = validate_inventory_pass(&inventory_path, &checksums_path)?;
    let third_pass = SourcePassFiles {
        metadata_path: inventory_path.clone(),
        checksums_path: checksums_path.clone(),
    };
    if !source_pass_files_equal(&second_pass, &third_pass)? {
        return invalid(format!(
            "source inventory changed during the backup stream: {}",
            "metadata or checksum streams differ"
        ));
    }
    remove_source_pass_files(&second_pass)?;

    let final_summaries = adapter.list_sandbox_summaries()?;
    crate::status::validate_gateway_summaries(&final_summaries).map_err(|_| {
        MigrationError::Validation {
            message: "gateway returned duplicate sandbox instance IDs or physical names"
                .to_string(),
        }
    })?;
    let final_source = require_exact_sandbox(&final_summaries, source_instance_id)?;
    if final_source != source {
        return invalid("gateway source identity changed during the backup");
    }

    let archive_sha256 = file_sha256(&archive_path)?;
    let archive_size = fs::metadata(&archive_path)?.len();
    let checksum = archive_sha256
        .as_ref()
        .strip_prefix("sha256:")
        .unwrap_or_default();
    let backup_id = format!("{source_instance_id}-{checksum}");
    let backup_hash = canonical_source_backup_hash(SourceBackupHashInput {
        schema_version: SOURCE_BACKUP_SCHEMA_VERSION,
        source_instance_id,
        source_name: &source.name,
        source_root: BACKUP_SOURCE_ROOT,
        backup_id: &backup_id,
        archive_name: BACKUP_ARCHIVE_NAME,
        archive_sha256: &archive_sha256,
        archive_size,
        inventory_name: SOURCE_INVENTORY_NAME,
        inventory_sha256: &third_summary.metadata_sha256,
        inventory_size: third_summary.metadata_size,
        checksums_name: SOURCE_CHECKSUMS_NAME,
        checksums_sha256: &third_summary.checksums_sha256,
        checksums_size: third_summary.checksums_size,
        entry_count: third_summary.entry_count,
        file_count: third_summary.file_count,
        directory_count: third_summary.directory_count,
        symlink_count: third_summary.symlink_count,
        quiescence_passes: BACKUP_QUIESCENCE_PASSES,
    });
    let backup_manifest = SourceBackupManifest {
        schema_version: SOURCE_BACKUP_SCHEMA_VERSION,
        source_instance_id: source_instance_id.to_string(),
        source_name: source.name.clone(),
        source_root: BACKUP_SOURCE_ROOT.to_string(),
        backup_id,
        archive_name: BACKUP_ARCHIVE_NAME.to_string(),
        archive_sha256,
        archive_size,
        inventory_name: SOURCE_INVENTORY_NAME.to_string(),
        inventory_sha256: third_summary.metadata_sha256,
        inventory_size: third_summary.metadata_size,
        checksums_name: SOURCE_CHECKSUMS_NAME.to_string(),
        checksums_sha256: third_summary.checksums_sha256,
        checksums_size: third_summary.checksums_size,
        entry_count: third_summary.entry_count,
        file_count: third_summary.file_count,
        directory_count: third_summary.directory_count,
        symlink_count: third_summary.symlink_count,
        quiescence_passes: BACKUP_QUIESCENCE_PASSES,
        backup_hash,
    };

    verify_source_backup_file(&archive_path, &backup_manifest)?;
    let manifest_path = staging.path().join(BACKUP_MANIFEST_NAME);
    write_source_backup_manifest(&manifest_path, &backup_manifest)?;

    let final_directory = backup_root.join(&backup_manifest.backup_id);
    match fs::symlink_metadata(&final_directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return invalid("an existing backup ID must be a directory, not a symlink");
            }
            if permission_mode(&final_directory)? != 0o700 {
                return invalid("an existing backup ID directory must use mode 0700");
            }
            let existing_archive = final_directory.join(BACKUP_ARCHIVE_NAME);
            let existing_manifest_path = final_directory.join(BACKUP_MANIFEST_NAME);
            let existing_manifest = read_source_backup_manifest(&existing_manifest_path)?;
            if existing_manifest != backup_manifest {
                return invalid("an existing backup directory does not match the verified backup");
            }
            verify_source_backup_file(&existing_archive, &existing_manifest)?;
            return Ok(SourceBackup {
                manifest: existing_manifest,
                archive_path: existing_archive,
                manifest_path: existing_manifest_path,
                inventory_path: final_directory.join(SOURCE_INVENTORY_NAME),
                checksums_path: final_directory.join(SOURCE_CHECKSUMS_NAME),
            });
        }
    }

    set_mode(staging.path(), 0o700)?;
    set_mode(&archive_path, 0o600)?;
    set_mode(&manifest_path, 0o600)?;
    set_mode(&inventory_path, 0o600)?;
    set_mode(&checksums_path, 0o600)?;
    fs::rename(staging.path(), &final_directory)?;
    File::open(&backup_root)?.sync_all()?;

    Ok(SourceBackup {
        manifest: backup_manifest,
        archive_path: final_directory.join(BACKUP_ARCHIVE_NAME),
        manifest_path: final_directory.join(BACKUP_MANIFEST_NAME),
        inventory_path: final_directory.join(SOURCE_INVENTORY_NAME),
        checksums_path: final_directory.join(SOURCE_CHECKSUMS_NAME),
    })
}

pub fn verify_source_backup(
    archive_path: &Path,
    manifest_path: &Path,
) -> Result<SourceBackupManifest, MigrationError> {
    verify_source_backup_inner(archive_path, manifest_path).map_err(as_backup_validation)
}

fn verify_source_backup_inner(
    archive_path: &Path,
    manifest_path: &Path,
) -> Result<SourceBackupManifest, MigrationError> {
    let manifest = read_source_backup_manifest(manifest_path)?;
    verify_source_backup_file(archive_path, &manifest)?;
    Ok(manifest)
}

pub fn restore_preflight(
    repository_root: &Path,
    home: &Path,
    backup_id: &str,
    target_name: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<RestorePreflightPlan, MigrationError> {
    let plan = restore_plan(repository_root, home, backup_id, target_name, adapter)?;
    Ok(RestorePreflightPlan {
        schema_version: plan.schema_version,
        backup_id: plan.backup_id,
        backup_hash: plan.backup_hash,
        archive_sha256: plan.archive_sha256,
        source_instance_id: plan.source_instance_id,
        source_name: plan.source_name,
        target_managed_id: plan.target_managed_id,
        target_name: plan.target_name,
        target_gateway_name: plan.target_gateway_name,
        target_instance_id: plan.target_instance_id,
        target_manifest_digest: plan.target_manifest_digest,
        target_template_digest: plan.target_template_digest,
        target_creation_plan_hash: plan.target_creation_plan_hash,
        review: plan.review,
        review_path: plan.review_path,
        pinned_identical: plan.pinned_identical,
        plan_hash: plan.plan_hash,
    })
}

pub(crate) fn restore_plan(
    repository_root: &Path,
    home: &Path,
    backup_id: &str,
    target_name: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<RestorePlan, MigrationError> {
    validate_backup_id(backup_id)?;
    let backup_root = ensure_fixed_backup_root(home)?;
    let backup_directory = backup_root.join(backup_id);
    let archive_path = backup_directory.join(BACKUP_ARCHIVE_NAME);
    let manifest_path = backup_directory.join(BACKUP_MANIFEST_NAME);
    // Read and validate only the small manifest up front; defer archive
    // verification until after the inexpensive target and identity checks so
    // an unusable invocation fails fast instead of re-hashing the archive.
    let manifest = read_source_backup_manifest(&manifest_path).map_err(as_backup_validation)?;
    let backup_manifest = manifest.clone();

    let state = Tier1StateStore::for_home(home)
        .read()
        .map_err(|error| MigrationError::Validation {
            message: error.to_string(),
        })?
        .unwrap_or_else(Tier1State::empty);
    let target = state
        .find_by_name(target_name)
        .map_err(|error| MigrationError::Validation {
            message: error.to_string(),
        })?
        .clone();
    if target.transaction_phase != TransactionPhase::Complete {
        return invalid(format!(
            "sandbox '{}' is in an incomplete transaction phase",
            target.name
        ));
    }
    if target.instance_id == manifest.source_instance_id {
        return invalid("backup source and restore target must use different exact instance IDs");
    }

    let summaries = adapter.list_sandbox_summaries()?;
    crate::status::validate_gateway_summaries(&summaries).map_err(|error| {
        MigrationError::Validation {
            message: format!("{error:?}"),
        }
    })?;
    let source = require_exact_sandbox(&summaries, &manifest.source_instance_id)?;
    if source.name != manifest.source_name {
        return invalid(format!(
            "backup source '{}' has physical name '{}' instead of '{}'",
            source.id, source.name, manifest.source_name
        ));
    }
    let target_summary = require_exact_sandbox(&summaries, &target.instance_id)?;
    if target_summary.name != target.gateway_name {
        return invalid(format!(
            "restore target '{}' has physical name '{}' instead of '{}'",
            target.instance_id, target_summary.name, target.gateway_name
        ));
    }

    // The archive integrity check streams and re-hashes the full archive; run
    // it only after the exact source and target identities are known-good.
    // The same pass collects the archive entry metadata restore execution
    // needs, so restore performs no additional full archive read.
    let records = verify_source_backup_file_collecting(&archive_path, &manifest)
        .map_err(as_backup_validation)?;

    let templates = Tier1TemplateManifest::load_transitional(repository_root).map_err(|error| {
        MigrationError::Validation {
            message: error.to_string(),
        }
    })?;
    // Bind collision planning to the exact profile content the managed target was
    // created from; a drifted profile must fail closed rather than report a
    // collision set that does not describe the target.
    let manifest_digest =
        templates
            .semantic_digest()
            .map_err(|error| MigrationError::Validation {
                message: format!("tier1 template manifest digest is unavailable: {error}"),
            })?;
    if manifest_digest != target.manifest_digest {
        return invalid(format!(
            "the profile at {} has manifest digest {manifest_digest}, but the managed record for '{}' was created from {}; rerun preflight from the profile content used at create time",
            repository_root.display(),
            target.name,
            target.manifest_digest
        ));
    }
    let managed_digests = managed_guest_digests(&templates);
    let managed_paths = managed_digests
        .keys()
        .cloned()
        .collect::<BTreeSet<String>>();
    let checksums_path = backup_directory.join(&manifest.checksums_name);
    let backup_digests = backup_regular_file_digests(&checksums_path, &managed_digests)?;
    let mut collisions = Vec::new();
    let mut pinned_identical = 0_usize;
    for (path, pinned_hash) in &managed_digests {
        let Some(backup_hash) = backup_digests.get(path) else {
            continue;
        };
        if backup_hash == pinned_hash {
            pinned_identical += 1;
        } else {
            collisions.push(path.clone());
        }
    }
    let plan_hash = canonical_restore_plan_hash(RestorePlanHashInput {
        schema_version: SOURCE_REVIEW_SCHEMA_VERSION,
        backup_id: &manifest.backup_id,
        backup_hash: &manifest.backup_hash,
        archive_sha256: &manifest.archive_sha256,
        source_instance_id: &manifest.source_instance_id,
        source_name: &manifest.source_name,
        target_managed_id: &target.managed_id,
        target_name: &target.name,
        target_gateway_name: &target.gateway_name,
        target_instance_id: &target.instance_id,
        target_manifest_digest: &target.manifest_digest,
        target_template_digest: &target.template_digest,
        target_creation_plan_hash: target.plan_hash.as_ref(),
        collisions: &collisions,
    });
    let review = collisions
        .into_iter()
        .map(|path| {
            Ok(RestoreReviewEntry {
                schema_version: SOURCE_REVIEW_SCHEMA_VERSION,
                plan_hash: plan_hash.clone(),
                path: GuestPath::try_from(path)?,
                kind: RestoreReviewKind::ManagedCollision,
            })
        })
        .collect::<Result<Vec<_>, MigrationError>>()?;
    let review_path = backup_root
        .join("restore-reviews")
        .join(
            plan_hash
                .as_ref()
                .strip_prefix("sha256:")
                .unwrap_or_default(),
        )
        .join(SOURCE_REVIEW_NAME);
    write_restore_review(&review_path, &review)?;

    let mut skipped_pinned = 0_u64;
    let restore_files = records
        .files
        .into_iter()
        .filter(|record| {
            if managed_paths.contains(record.path.as_ref()) {
                skipped_pinned += 1;
                false
            } else {
                true
            }
        })
        .collect::<Vec<_>>();
    let restore_symlinks = restore_symlink_records(
        &backup_directory.join(&backup_manifest.inventory_name),
        &managed_paths,
        &mut skipped_pinned,
    )?;

    Ok(RestorePlan {
        schema_version: SOURCE_REVIEW_SCHEMA_VERSION,
        backup_id: manifest.backup_id,
        backup_hash: manifest.backup_hash,
        archive_sha256: manifest.archive_sha256,
        source_instance_id: manifest.source_instance_id,
        source_name: manifest.source_name,
        target_managed_id: target.managed_id,
        target_name: target.name,
        target_gateway_name: target.gateway_name,
        target_instance_id: target.instance_id,
        target_manifest_digest: target.manifest_digest,
        target_template_digest: target.template_digest,
        target_creation_plan_hash: target.plan_hash,
        review,
        review_path,
        pinned_identical,
        plan_hash,
        manifest: backup_manifest,
        backup_directory,
        managed_paths,
        directories: records.directories,
        files: restore_files,
        symlinks: restore_symlinks,
        skipped_pinned,
    })
}

impl RestorePreflightPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 preflight\n");
        output.push_str("Status: reviewed; ready for restore\n");
        output.push_str("Mode: read-only source; exact-instance target planning\n");
        output.push_str(&format!("Schema version: {}\n", self.schema_version));
        output.push_str(&format!("Backup ID: {}\n", self.backup_id));
        output.push_str(&format!("Backup hash: {}\n", self.backup_hash));
        output.push_str(&format!("Archive SHA-256: {}\n", self.archive_sha256));
        output.push_str(&format!(
            "Source instance ID: {}\n",
            self.source_instance_id
        ));
        output.push_str(&format!("Source physical name: {}\n", self.source_name));
        output.push_str(&format!("Target managed ID: {}\n", self.target_managed_id));
        output.push_str(&format!("Target logical name: {}\n", self.target_name));
        output.push_str(&format!(
            "Target gateway name: {}\n",
            self.target_gateway_name
        ));
        output.push_str(&format!(
            "Target instance ID: {}\n",
            self.target_instance_id
        ));
        output.push_str(&format!(
            "Target manifest digest: {}\n",
            self.target_manifest_digest
        ));
        output.push_str(&format!(
            "Target template digest: {}\n",
            self.target_template_digest
        ));
        output.push_str(&format!(
            "Target creation plan hash: {}\n",
            self.target_creation_plan_hash
                .as_ref()
                .map(Digest::to_string)
                .unwrap_or_else(|| "absent".to_string())
        ));
        output.push_str(&format!("Review report: {}\n", self.review_path.display()));
        output.push_str(&format!("Review records: {}\n", self.review.len()));
        output.push_str(&format!("Managed path collisions: {}\n", self.review.len()));
        output.push_str(&format!(
            "Pinned files identical to profile: {}\n",
            self.pinned_identical
        ));
        output.push_str(&format!("Plan hash: {}\n", self.plan_hash));
        output.push_str("Commands: 0\n");
        output.push_str(
            "Next action: collisions preserve the managed target; accept the plan hash and run 'ods t1 restore --backup <backup-id> --target-name <name> --plan-hash <plan-hash>'.\n",
        );

        output
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreRecordMeta {
    pub path: GuestPath,
    pub mode: u32,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreSymlinkMeta {
    pub path: GuestPath,
    pub mode: u32,
    pub target: String,
}

#[derive(Debug, Default)]
struct SourceArchiveRecords {
    directories: Vec<RestoreRecordMeta>,
    files: Vec<RestoreRecordMeta>,
}

pub(crate) struct RestorePlan {
    pub schema_version: u32,
    pub backup_id: String,
    pub backup_hash: Digest,
    pub archive_sha256: Digest,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_managed_id: String,
    pub target_name: String,
    pub target_gateway_name: String,
    pub target_instance_id: String,
    pub target_manifest_digest: Digest,
    pub target_template_digest: Digest,
    pub target_creation_plan_hash: Option<Digest>,
    pub review: Vec<RestoreReviewEntry>,
    pub review_path: PathBuf,
    pub pinned_identical: usize,
    pub plan_hash: Digest,
    pub manifest: SourceBackupManifest,
    pub backup_directory: PathBuf,
    pub managed_paths: BTreeSet<String>,
    pub directories: Vec<RestoreRecordMeta>,
    pub files: Vec<RestoreRecordMeta>,
    pub symlinks: Vec<RestoreSymlinkMeta>,
    pub skipped_pinned: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreCounts {
    pub directories: u64,
    pub files: u64,
    pub bytes: u64,
    pub symlinks: u64,
    pub pinned_skipped: u64,
}

enum RestoreEntryKind {
    Directory,
    File,
    Symlink,
}

fn restore_prefixes(path: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let mut current = BACKUP_SOURCE_ROOT.to_string();
    for component in path[BACKUP_SOURCE_ROOT.len()..]
        .split('/')
        .filter(|part| !part.is_empty())
    {
        let next = format!("{current}/{component}");
        if next.len() == path.len() {
            break;
        }
        prefixes.push(next.clone());
        current = next;
    }
    prefixes
}

fn restore_symlink_records(
    inventory_path: &Path,
    managed_paths: &BTreeSet<String>,
    skipped_pinned: &mut u64,
) -> Result<Vec<RestoreSymlinkMeta>, MigrationError> {
    let file = File::open(inventory_path)?;
    let mut reader = BufReader::new(file);
    let mut previous_path = Option::<String>::None;
    let mut symlinks = Vec::new();
    while let Some(entry) = read_metadata_record(&mut reader, &mut previous_path)? {
        if entry.file_type != 'l' {
            continue;
        }
        if managed_paths.contains(&entry.path) {
            *skipped_pinned += 1;
            continue;
        }
        symlinks.push(RestoreSymlinkMeta {
            path: GuestPath::try_from(entry.path)?,
            mode: entry.mode,
            target: entry.link_target,
        });
    }

    Ok(symlinks)
}

fn check_restore_topology(
    plan: &RestorePlan,
    target_kind: &BTreeMap<String, char>,
) -> Result<(), MigrationError> {
    let directories: BTreeSet<&str> = plan
        .directories
        .iter()
        .map(|record| record.path.as_ref())
        .collect();
    let files: BTreeSet<&str> = plan
        .files
        .iter()
        .map(|record| record.path.as_ref())
        .collect();
    let symlinks: BTreeSet<&str> = plan
        .symlinks
        .iter()
        .map(|record| record.path.as_ref())
        .collect();
    for overlap in directories
        .intersection(&files)
        .chain(directories.intersection(&symlinks))
        .chain(files.intersection(&symlinks))
    {
        return invalid(format!(
            "restore records contain a duplicate path: {overlap}"
        ));
    }

    let check = |path: &str, kind: RestoreEntryKind| -> Result<(), MigrationError> {
        for prefix in restore_prefixes(path) {
            if directories.contains(prefix.as_str()) {
                continue;
            }
            if let Some(&target) = target_kind.get(&prefix) {
                if target == 'd' {
                    continue;
                }
                if target == 'l' {
                    return invalid(format!(
                        "restore path '{path}' traverses the target symlink '{prefix}'"
                    ));
                }
                return invalid(format!(
                    "restore path '{path}' has a non-directory parent in the target: '{prefix}'"
                ));
            }
            if files.contains(prefix.as_str()) {
                return invalid(format!(
                    "restore path '{path}' traverses a restored file '{prefix}'"
                ));
            }
            if symlinks.contains(prefix.as_str()) {
                return invalid(format!(
                    "restore path '{path}' traverses a restored symlink '{prefix}'"
                ));
            }
            return invalid(format!(
                "restore path '{path}' is missing its parent directory '{prefix}'"
            ));
        }
        match (kind, target_kind.get(path)) {
            (RestoreEntryKind::Directory, Some(&target)) if target != 'd' => invalid(format!(
                "restore would place a directory at '{path}' where the target has a non-directory"
            )),
            (RestoreEntryKind::File, Some(&target))
            | (RestoreEntryKind::Symlink, Some(&target))
                if target == 'd' =>
            {
                invalid(format!(
                    "restore would replace the target directory '{path}' with a non-directory"
                ))
            }
            _ => Ok(()),
        }
    };
    for record in &plan.directories {
        check(record.path.as_ref(), RestoreEntryKind::Directory)?;
    }
    for record in &plan.files {
        check(record.path.as_ref(), RestoreEntryKind::File)?;
    }
    for record in &plan.symlinks {
        check(record.path.as_ref(), RestoreEntryKind::Symlink)?;
    }

    Ok(())
}

pub(crate) fn restore_apply(
    home: &Path,
    plan: &RestorePlan,
    adapter: &dyn OpenShellAdapter,
) -> Result<RestoreCounts, MigrationError> {
    // Revalidate the exact managed target record and the gateway identity
    // before any write; the logical name alone never authorizes a mutation.
    let state = Tier1StateStore::for_home(home)
        .read()
        .map_err(|error| MigrationError::Validation {
            message: error.to_string(),
        })?
        .unwrap_or_else(Tier1State::empty);
    let target = state
        .sandboxes
        .iter()
        .find(|candidate| candidate.managed_id == plan.target_managed_id)
        .ok_or_else(|| MigrationError::Validation {
            message: format!(
                "the managed restore target '{}' is no longer present in tier1 state",
                plan.target_managed_id
            ),
        })?;
    if target.name != plan.target_name
        || target.gateway_name != plan.target_gateway_name
        || target.instance_id != plan.target_instance_id
    {
        return invalid(
            "the managed restore target record changed after the restore plan was computed",
        );
    }
    if target.transaction_phase != TransactionPhase::Complete {
        return invalid(format!(
            "sandbox '{}' is in an incomplete transaction phase",
            target.name
        ));
    }
    let summaries = adapter.list_sandboxes()?;
    crate::status::validate_gateway_summaries(&summaries).map_err(|error| {
        MigrationError::Validation {
            message: format!("{error:?}"),
        }
    })?;
    let target_summary = require_exact_sandbox(&summaries, &plan.target_instance_id)?;
    if target_summary.name != plan.target_gateway_name {
        return invalid(format!(
            "restore target '{}' has physical name '{}' instead of '{}'",
            target_summary.id, target_summary.name, plan.target_gateway_name
        ));
    }

    // Topology precheck against the live target inventory: no restore path
    // may traverse a target or restored symlink or a non-directory parent,
    // no restore directory may land on a target non-directory, and no
    // restore file or symlink may land on a target directory. Runs before
    // any guest write.
    let target_entries = adapter.read_guest_inventory_metadata(&plan.target_instance_id)?;
    let mut target_kind = BTreeMap::<String, char>::new();
    for entry in &target_entries {
        validate_inventory_path(&entry.path)?;
        if target_kind
            .insert(entry.path.clone(), entry.file_type)
            .is_some()
        {
            return invalid(format!(
                "target inventory contains a duplicate path: {}",
                entry.path
            ));
        }
    }
    check_restore_topology(plan, &target_kind)?;

    let archive_path = plan.backup_directory.join(&plan.manifest.archive_name);

    // Phase 1 uploads the already-verified archive and extracts it inside the
    // guest. The gateway exec stdin pipe is capped at a few MiB, so streaming
    // is impossible; the upload lands at a backup-derived path under /sandbox,
    // is re-hashed in the guest before extraction, and is always removed
    // afterwards. Pinned managed files and the source root are excluded from
    // the extraction so the target-managed files stay untouched.
    let short_hash = plan
        .archive_sha256
        .as_ref()
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .chars()
        .take(16)
        .collect::<String>();
    let temp_basename = format!(".ods-restore-{short_hash}.tar");
    let temp_remote = format!("/sandbox/{temp_basename}");
    let temp_path =
        GuestPath::try_from(temp_remote.clone()).map_err(|error| MigrationError::Validation {
            message: error.to_string(),
        })?;
    if plan
        .directories
        .iter()
        .map(|record| &record.path)
        .chain(plan.files.iter().map(|record| &record.path))
        .chain(plan.symlinks.iter().map(|record| &record.path))
        .any(|path| path == &temp_path)
    {
        return invalid(format!(
            "the backup contains a restore staging path at '{temp_remote}'; refusing to restore"
        ));
    }
    let df_output = adapter.exec_guest(
        &plan.target_instance_id,
        &[
            "df".to_string(),
            "--output=avail".to_string(),
            "-k".to_string(),
            "/sandbox".to_string(),
        ],
    )?;
    let available_kib = parse_df_avail_kib(&df_output)?;
    let needed_bytes = plan
        .manifest
        .archive_size
        .saturating_mul(2)
        .saturating_add(512 * 1024 * 1024);
    if available_kib.saturating_mul(1024) < needed_bytes {
        return invalid(format!(
            "the target lacks free space in /sandbox to restore: need about {} MiB for the staged archive and the extracted content, have about {} MiB",
            needed_bytes / (1024 * 1024),
            available_kib.saturating_mul(1024) / (1024 * 1024)
        ));
    }
    let mut excludes = Vec::new();
    for path in &plan.managed_paths {
        let Some(relative) = path.strip_prefix("/sandbox/") else {
            continue;
        };
        excludes.push(format!("./{relative}"));
        excludes.push(relative.to_string());
    }
    excludes.push(format!("./{temp_basename}"));
    excludes.push(temp_basename.clone());
    let manifest_hex = plan
        .archive_sha256
        .as_ref()
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .to_string();
    stage_extract_in_guest(
        adapter,
        StagedExtract {
            target_instance_id: &plan.target_instance_id,
            local_path: &archive_path,
            remote_path: &temp_remote,
            expected_sha256_hex: &manifest_hex,
            excludes,
            label: "the staged archive",
        },
    )?;

    let mut counts = RestoreCounts {
        directories: 0,
        files: 0,
        bytes: 0,
        symlinks: 0,
        pinned_skipped: plan.skipped_pinned,
    };
    counts.directories = plan.directories.len() as u64;
    counts.files = plan.files.len() as u64;
    counts.bytes = plan.files.iter().map(|record| record.size).sum();

    // Phase 2 recreates the recorded symlinks last, so the extraction never
    // writes through a restored symlink. The symlink archive is staged with
    // the same upload path as the restore archive; the gateway exec stdin
    // pipe is capped at a few MiB.
    if !plan.symlinks.is_empty() {
        let mut staged = tempfile::NamedTempFile::new().map_err(MigrationError::Io)?;
        pump_symlink_archive(&plan.symlinks, staged.as_file_mut())?;
        let staged_hex = format!(
            "{:x}",
            Sha256::digest(fs::read(staged.path()).map_err(MigrationError::Io)?)
        );
        let links_basename = format!(".ods-restore-{short_hash}-links.tar");
        let links_remote = format!("/sandbox/{links_basename}");
        let links_path = GuestPath::try_from(links_remote.clone()).map_err(|error| {
            MigrationError::Validation {
                message: error.to_string(),
            }
        })?;
        if plan
            .directories
            .iter()
            .map(|record| &record.path)
            .chain(plan.files.iter().map(|record| &record.path))
            .chain(plan.symlinks.iter().map(|record| &record.path))
            .any(|path| path == &links_path)
        {
            return invalid(format!(
                "the backup contains a restore staging path at '{links_remote}'; refusing to restore"
            ));
        }
        stage_extract_in_guest(
            adapter,
            StagedExtract {
                target_instance_id: &plan.target_instance_id,
                local_path: staged.path(),
                remote_path: &links_remote,
                expected_sha256_hex: &staged_hex,
                excludes: vec![format!("./{links_basename}"), links_basename.clone()],
                label: "the staged symlink archive",
            },
        )?;
        counts.symlinks = plan.symlinks.len() as u64;
    }

    Ok(counts)
}

struct StagedExtract<'a> {
    target_instance_id: &'a str,
    local_path: &'a Path,
    remote_path: &'a str,
    expected_sha256_hex: &'a str,
    excludes: Vec<String>,
    label: &'a str,
}

fn stage_extract_in_guest(
    adapter: &dyn crate::status::OpenShellAdapter,
    staged: StagedExtract,
) -> Result<(), MigrationError> {
    adapter.upload_file(
        staged.target_instance_id,
        staged.local_path,
        staged.remote_path,
    )?;
    let remove_staged = |adapter: &dyn crate::status::OpenShellAdapter| {
        let _ = adapter.exec_guest(
            staged.target_instance_id,
            &[
                "/usr/bin/rm".to_string(),
                "-f".to_string(),
                staged.remote_path.to_string(),
            ],
        );
    };
    let remote_sum = adapter.exec_guest(
        staged.target_instance_id,
        &[
            "/usr/bin/sha256sum".to_string(),
            staged.remote_path.to_string(),
        ],
    );
    let remote_sum = match remote_sum {
        Ok(output) => output,
        Err(error) => {
            remove_staged(adapter);
            return Err(error.into());
        }
    };
    let remote_hex = remote_sum
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    if remote_hex != staged.expected_sha256_hex {
        remove_staged(adapter);
        return invalid(format!(
            "the sha256 of {} {remote_hex} does not match the expected sha256 {}; the restore was not applied",
            staged.label, staged.expected_sha256_hex
        ));
    }
    // Normalize a leading "./" away from every member (member spellings vary
    // between tar implementations); the source root member becomes empty and
    // is skipped, so the target's /sandbox directory keeps its own mode.
    // Exclude patterns match the stored member names.
    let mut extract_args = vec![
        "/usr/bin/tar".to_string(),
        "--extract".to_string(),
        "--preserve-permissions".to_string(),
        "--no-same-owner".to_string(),
        "--delay-directory-restore".to_string(),
        "--anchored".to_string(),
        "--transform".to_string(),
        r"s|^\./||".to_string(),
    ];
    for member in &staged.excludes {
        extract_args.push("--exclude".to_string());
        extract_args.push(member.clone());
    }
    extract_args.push("--file".to_string());
    extract_args.push(staged.remote_path.to_string());
    extract_args.push("-C".to_string());
    extract_args.push("/sandbox".to_string());
    let extract_result = adapter.exec_guest(staged.target_instance_id, &extract_args);
    // The staged archive is removed whatever happened during extraction.
    let remove_result = adapter.exec_guest(
        staged.target_instance_id,
        &[
            "/usr/bin/rm".to_string(),
            "-f".to_string(),
            staged.remote_path.to_string(),
        ],
    );
    match (extract_result, remove_result) {
        (Err(error), Err(remove_error)) => {
            return invalid(format!(
                "{error}; {} could not be removed: {remove_error}",
                staged.label
            ));
        }
        (Err(error), Ok(_)) => return Err(error.into()),
        (Ok(_), Err(remove_error)) => {
            return invalid(format!(
                "the restore completed but removing {} from the target failed: {remove_error}",
                staged.remote_path
            ));
        }
        (Ok(_), Ok(_)) => {}
    }

    Ok(())
}

fn parse_df_avail_kib(output: &str) -> Result<u64, MigrationError> {
    let line = output
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| MigrationError::Validation {
            message: "the guest df output was empty".to_string(),
        })?;
    line.parse::<u64>().map_err(|_| MigrationError::Validation {
        message: format!("the guest df output is not a number: '{line}'"),
    })
}

fn pump_symlink_archive(
    symlinks: &[RestoreSymlinkMeta],
    writer: &mut dyn Write,
) -> Result<(), MigrationError> {
    let mut builder = tar::Builder::new(writer);
    for symlink in symlinks {
        let relative = symlink
            .path
            .as_ref()
            .strip_prefix("/sandbox/")
            .ok_or_else(|| MigrationError::Validation {
                message: format!(
                    "restore symlink path is outside /sandbox: {}",
                    symlink.path.as_ref()
                ),
            })?;
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(symlink.mode);
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        builder
            .append_link(&mut header, relative, Path::new(&symlink.target))
            .map_err(MigrationError::Io)?;
    }
    builder.into_inner()?;

    Ok(())
}

fn as_backup_validation(error: MigrationError) -> MigrationError {
    match error {
        MigrationError::Validation { message } => MigrationError::BackupValidation { message },
        other => other,
    }
}

pub fn verify_backup(
    archive_path: &Path,
    manifest_path: &Path,
) -> Result<QuiescedBackupManifest, MigrationError> {
    let manifest = read_backup_manifest(manifest_path)?;
    verify_backup_file(archive_path, &manifest)?;
    Ok(manifest)
}

impl ClassifiedMigrationCommand {
    pub fn argv(&self) -> Vec<String> {
        match self {
            Self::RestoreBackup {
                source_instance_id,
                backup_sha256,
                target_instance_id,
                plan_sha256,
            } => vec![
                "ods".to_string(),
                "t1".to_string(),
                "migration-restore".to_string(),
                "--instance".to_string(),
                target_instance_id.clone(),
                "--source-instance".to_string(),
                source_instance_id.clone(),
                "--backup-sha256".to_string(),
                backup_sha256.to_string(),
                "--plan-sha256".to_string(),
                plan_sha256.to_string(),
            ],
            Self::VerifyMigration {
                target_instance_id,
                backup_sha256,
                source_instance_id,
                plan_sha256,
            } => vec![
                "ods".to_string(),
                "t1".to_string(),
                "migration-verify".to_string(),
                "--instance".to_string(),
                target_instance_id.clone(),
                "--source-instance".to_string(),
                source_instance_id.clone(),
                "--backup-sha256".to_string(),
                backup_sha256.to_string(),
                "--plan-sha256".to_string(),
                plan_sha256.to_string(),
            ],
        }
    }
}

impl ClassifiedMigrationPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 classified migration plan\n");
        output.push_str("Mode: read-only planning; no commands executed\n");
        output.push_str(&format!(
            "Source instance ID: {}\n",
            self.source_instance_id
        ));
        output.push_str(&format!("Source physical name: {}\n", self.source_name));
        output.push_str(&format!(
            "Target instance ID: {}\n",
            self.target_instance_id
        ));
        output.push_str(&format!("Target physical name: {}\n", self.target_name));
        output.push_str(&format!("Manifest digest: {}\n", self.manifest_digest));
        output.push_str(&format!(
            "Creation plan hash: {}\n",
            self.creation_plan_hash
                .as_ref()
                .map(Digest::to_string)
                .unwrap_or_else(|| "none".to_string())
        ));
        output.push_str(&format!(
            "Backup archive: {} [{}]\n",
            self.backup.archive_path.display(),
            self.backup.archive_sha256
        ));
        output.push_str(&format!(
            "Backup manifest: {} [{}]\n",
            self.backup.manifest_path.display(),
            self.backup.backup_hash
        ));
        output.push_str(&format!("Backup ID: {}\n", self.backup.backup_id));
        output.push_str(&format!(
            "Archive size: {} bytes\n",
            self.backup.archive_size
        ));
        output.push_str("Backup provenance: historical target, manifest, and creation plan\n");
        output.push_str("Counts:\n");
        output.push_str(&format!("  Backup files: {}\n", self.counts.backup_files));
        output.push_str(&format!(
            "  Backup directories: {}\n",
            self.counts.backup_directories
        ));
        output.push_str(&format!(
            "  Backup symlinks: {}\n",
            self.counts.backup_symlinks
        ));
        output.push_str(&format!(
            "  Backup excluded: {}\n",
            self.counts.backup_excluded
        ));
        output.push_str(&format!("  Target files: {}\n", self.counts.target_files));
        output.push_str(&format!(
            "  Target directories: {}\n",
            self.counts.target_directories
        ));
        output.push_str(&format!(
            "  Target symlinks: {}\n",
            self.counts.target_symlinks
        ));
        output.push_str(&format!(
            "  Target excluded: {}\n",
            self.counts.target_excluded
        ));
        output.push_str(&format!(
            "  Selected restore records: {}\n",
            self.counts.selected_restore_records
        ));
        output.push_str(&format!(
            "  Target inventory passes: {}\n",
            self.target.inventory_passes
        ));
        output.push_str(&format!("  Collisions: {}\n", self.counts.collisions));
        output.push_str(&format!("  Hard blockers: {}\n", self.counts.hard_blockers));
        output.push_str(&format!("  Planned commands: {}\n", self.counts.commands));
        output.push_str("Classification counts:\n");
        output.push_str(&format!(
            "  Backup user-created: {}\n",
            self.backup_classifications.user_created
        ));
        output.push_str(&format!(
            "  Backup manifest-managed: {}\n",
            self.backup_classifications.manifest_managed
        ));
        output.push_str(&format!(
            "  Backup generated-tool-state: {}\n",
            self.backup_classifications.generated_tool_state
        ));
        output.push_str(&format!(
            "  Target user-created: {}\n",
            self.target_classifications.user_created
        ));
        output.push_str(&format!(
            "  Target manifest-managed: {}\n",
            self.target_classifications.manifest_managed
        ));
        output.push_str(&format!(
            "  Target generated-tool-state: {}\n",
            self.target_classifications.generated_tool_state
        ));
        output.push_str("Selected restore roots:\n");
        for root in self.selected_restore_roots.iter().take(MAX_HUMAN_ROOTS) {
            output.push_str(&format!("  {}\n", root.as_ref()));
        }
        if self.selected_restore_roots.len() > MAX_HUMAN_ROOTS {
            output.push_str(&format!(
                "  (+{} more; complete roots are covered by the plan hash)\n",
                self.selected_restore_roots.len() - MAX_HUMAN_ROOTS
            ));
        }
        output.push_str("Hard blocker sample:\n");
        for collision in self
            .collisions
            .iter()
            .filter(|collision| collision.blocking)
            .take(MAX_HUMAN_BLOCKERS)
        {
            output.push_str(&format!(
                "  {} [{:?}; {:?}]\n",
                collision.path.as_ref(),
                collision.category,
                collision.remediation
            ));
        }
        let hard_blockers = self
            .collisions
            .iter()
            .filter(|collision| collision.blocking)
            .count();
        if hard_blockers > MAX_HUMAN_BLOCKERS {
            output.push_str(&format!(
                "  (+{} more; complete collisions are covered by the plan hash)\n",
                hard_blockers - MAX_HUMAN_BLOCKERS
            ));
        }
        output.push_str("Commands:\n");
        for (index, command) in self.commands.iter().enumerate() {
            let argv = serde_json::to_string(&command.argv()).expect("argv is serializable");
            output.push_str(&format!("{}. argv: {}\n", index + 1, argv));
        }
        output.push_str(&format!("Commands executed: {}\n", self.commands_executed));
        output.push_str(&format!(
            "Collision status: {}\n",
            if self.blocking {
                "blocking"
            } else {
                "compatible"
            }
        ));
        output.push_str(&format!("Migration plan hash: {}\n", self.plan_hash));
        output.push_str(if self.blocking {
            "Next action: resolve every collision before migration execution; ODS has executed zero commands.\n"
        } else {
            "Next action: migration execution is not implemented; preserve this backup and both sandboxes.\n"
        });

        output
    }
}

impl MigrationPreflightPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 migration preflight plan\n");
        output.push_str("Mode: dry run; no mutation commands\n");
        output.push_str(&format!(
            "Source instance ID: {}\n",
            self.source_instance_id
        ));
        output.push_str(&format!("Source physical name: {}\n", self.source_name));
        output.push_str(&format!(
            "Target instance ID: {}\n",
            self.target_instance_id
        ));
        output.push_str(&format!("Target physical name: {}\n", self.target_name));
        output.push_str(&format!("Manifest digest: {}\n", self.manifest_digest));
        output.push_str(&format!(
            "Creation plan hash: {}\n",
            self.creation_plan_hash
                .as_ref()
                .map(Digest::to_string)
                .unwrap_or_else(|| "null".to_string())
        ));
        output.push_str(&format!("Inventory entries: {}\n", self.inventory.len()));
        output.push_str(&format!("Excluded entries: {}\n", self.excluded.len()));
        output.push_str(&format!("Collisions: {}\n", self.collisions.len()));
        output.push_str("Commands: 0\n");
        output.push_str(&format!("Preflight plan hash: {}\n", self.plan_hash));
        output.push_str("Inventory:\n");
        for entry in &self.inventory {
            let content = match entry.kind {
                InventoryKind::File => format!(
                    "sha256={}",
                    entry
                        .sha256
                        .as_ref()
                        .map(Digest::to_string)
                        .expect("file inventory entries have a digest")
                ),
                InventoryKind::Symlink => format!(
                    "target={}",
                    entry
                        .link_target
                        .as_deref()
                        .expect("symlink inventory entries have a target")
                ),
            };
            output.push_str(&format!(
                "  {}: type={}, size={}, mode={}, class={}, {content}\n",
                entry.path.as_ref(),
                serde_json::to_value(entry.kind).expect("kind is serializable"),
                entry.size,
                entry.mode,
                serde_json::to_value(entry.classification).expect("classification is serializable"),
            ));
        }
        output.push_str("Collisions:\n");
        for collision in &self.collisions {
            output.push_str(&format!("  {}\n", collision.path.as_ref()));
        }
        output.push_str(
            "Next action: Review this plan; migration execution is not implemented and this preflight does not mutate either sandbox.\n",
        );

        output
    }
}

impl QuiescedBackupManifest {
    pub fn human_readable(&self, archive_path: &Path) -> String {
        let mut output = String::from("ods tier1 quiesced backup\n");
        output.push_str("Status: verified\n");
        output.push_str("Mode: read-only source; host backup only\n");
        output.push_str(&format!(
            "Source instance ID: {}\n",
            self.source_instance_id
        ));
        output.push_str(&format!("Source physical name: {}\n", self.source_name));
        output.push_str(&format!(
            "Target instance ID: {}\n",
            self.target_instance_id
        ));
        output.push_str(&format!("Target physical name: {}\n", self.target_name));
        output.push_str(&format!("Source root: {}\n", self.source_root));
        output.push_str(&format!("Backup ID: {}\n", self.backup_id));
        output.push_str(&format!("Archive: {}\n", archive_path.display()));
        output.push_str(&format!("Archive size: {}\n", self.archive_size));
        output.push_str(&format!("Archive SHA-256: {}\n", self.archive_sha256));
        output.push_str(&format!("Backup hash: {}\n", self.backup_hash));
        output.push_str(&format!("Files: {}\n", self.files.len()));
        output.push_str(&format!("Directories: {}\n", self.directories.len()));
        output.push_str(&format!(
            "Recorded non-archived symlinks: {}\n",
            self.symlinks.len()
        ));
        output.push_str(&format!("Excluded entries: {}\n", self.excluded.len()));
        output.push_str(&format!("Quiescence passes: {}\n", self.quiescence_passes));
        output.push_str("Commands: 0\n");
        output.push_str(
            "Next action: Migration execution is not implemented; preserve this backup and both sandboxes.\n",
        );

        output
    }
}

impl SourceBackupManifest {
    pub fn human_readable(&self, archive_path: &Path) -> String {
        let mut output = String::from("ods tier1 backup\n");
        output.push_str("Status: verified\n");
        output.push_str("Mode: read-only source; target-independent host backup\n");
        output.push_str(&format!(
            "Source instance ID: {}\n",
            self.source_instance_id
        ));
        output.push_str(&format!("Source physical name: {}\n", self.source_name));
        output.push_str(&format!("Source root: {}\n", self.source_root));
        output.push_str(&format!("Backup ID: {}\n", self.backup_id));
        output.push_str(&format!("Archive: {}\n", archive_path.display()));
        output.push_str(&format!("Archive size: {}\n", self.archive_size));
        output.push_str(&format!("Archive SHA-256: {}\n", self.archive_sha256));
        output.push_str(&format!("Backup hash: {}\n", self.backup_hash));
        output.push_str(&format!("Inventory records: {}\n", self.entry_count));
        output.push_str(&format!("Files: {}\n", self.file_count));
        output.push_str(&format!("Directories: {}\n", self.directory_count));
        output.push_str(&format!(
            "Recorded non-archived symlinks: {}\n",
            self.symlink_count
        ));
        output.push_str(&format!("Inventory: {}\n", self.inventory_name));
        output.push_str(&format!("Inventory SHA-256: {}\n", self.inventory_sha256));
        output.push_str(&format!("Quiescence passes: {}\n", self.quiescence_passes));
        output.push_str("Commands: 0\n");
        output.push_str(
            "Next action: run restore preflight after creating the managed replacement.\n",
        );

        output
    }
}

fn ensure_fixed_backup_root(home: &Path) -> Result<std::path::PathBuf, MigrationError> {
    let home_metadata = fs::symlink_metadata(home)?;
    if home_metadata.file_type().is_symlink() || !home_metadata.is_dir() {
        return invalid("HOME must be a directory, not a symlink");
    }

    let mut current = home.to_path_buf();
    for component in [".local", "state", "ods", "backups", "tier1"] {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                set_mode(&current, 0o700)?;
            }
            Err(error) => return Err(error.into()),
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return invalid(format!(
                        "fixed backup path '{}' must be a directory, not a symlink",
                        current.display()
                    ));
                }
            }
        }
    }
    if permission_mode(&current)? != 0o700 {
        return invalid("the fixed tier1 backup root must use mode 0700");
    }

    Ok(current)
}

fn accepted_backup_paths(
    home: &Path,
    source_instance_id: &str,
    accepted_backup_sha256: &Digest,
) -> Result<(std::path::PathBuf, std::path::PathBuf), MigrationError> {
    let home_metadata = fs::symlink_metadata(home)?;
    if home_metadata.file_type().is_symlink() || !home_metadata.is_dir() {
        return invalid("HOME must be a directory, not a symlink");
    }

    let checksum = accepted_backup_sha256
        .as_ref()
        .strip_prefix("sha256:")
        .unwrap_or_default();
    let mut current = home.to_path_buf();
    for component in [
        ".local",
        "state",
        "ods",
        "backups",
        "tier1",
        source_instance_id,
        checksum,
    ] {
        current.push(component);
        let metadata = fs::symlink_metadata(&current).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                MigrationError::Validation {
                    message: format!(
                        "accepted backup directory is missing: {}",
                        current.display()
                    ),
                }
            } else {
                MigrationError::Io(error)
            }
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return invalid(format!(
                "accepted backup path '{}' must be a directory, not a symlink",
                current.display()
            ));
        }
    }
    if permission_mode(&current)? != 0o700 {
        return invalid(format!(
            "accepted backup directory '{}' must use mode 0700",
            current.display()
        ));
    }

    let archive_path = current.join(BACKUP_ARCHIVE_NAME);
    let manifest_path = current.join(BACKUP_MANIFEST_NAME);
    for (path, name) in [
        (archive_path.clone(), "archive"),
        (manifest_path.clone(), "manifest"),
    ] {
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                MigrationError::Validation {
                    message: format!("accepted backup {name} is missing: {}", path.display()),
                }
            } else {
                MigrationError::Io(error)
            }
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return invalid(format!(
                "accepted backup {name} must be a regular file, not a symlink: {}",
                path.display()
            ));
        }
        if permission_mode(&path)? != 0o600 {
            return invalid(format!(
                "accepted backup {name} must use mode 0600: {}",
                path.display()
            ));
        }
    }

    Ok((archive_path, manifest_path))
}

fn validate_backup_binding(
    backup_manifest: &QuiescedBackupManifest,
    source_instance_id: &str,
    accepted_backup_sha256: &Digest,
) -> Result<(), MigrationError> {
    if backup_manifest.source_instance_id != source_instance_id
        || backup_manifest.archive_sha256 != *accepted_backup_sha256
    {
        return invalid("accepted backup does not match the exact source and checksum");
    }

    Ok(())
}

fn ensure_backup_directory(
    parent: &Path,
    instance_id: &str,
) -> Result<std::path::PathBuf, MigrationError> {
    let directory = parent.join(instance_id);
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&directory)?;
            set_mode(&directory, 0o700)?;
        }
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return invalid(format!(
                    "backup directory for '{instance_id}' must be a directory, not a symlink"
                ));
            }
            if permission_mode(&directory)? != 0o700 {
                return invalid("the source-instance backup directory must use mode 0700");
            }
        }
    }

    Ok(directory)
}

fn create_restricted_file(path: &Path) -> Result<File, MigrationError> {
    let file = File::create(path)?;
    set_mode(path, 0o600)?;
    Ok(file)
}

fn stream_inventory_pass(
    adapter: &dyn OpenShellAdapter,
    instance_id: &str,
    root: &Path,
    pass: u32,
) -> Result<SourcePassFiles, MigrationError> {
    let metadata_path = root.join(format!(".metadata-pass-{pass}"));
    let checksums_path = root.join(format!(".checksums-pass-{pass}"));
    stream_guest_inventory(adapter, instance_id, &metadata_path, &checksums_path)?;

    Ok(SourcePassFiles {
        metadata_path,
        checksums_path,
    })
}

fn stream_guest_inventory(
    adapter: &dyn OpenShellAdapter,
    instance_id: &str,
    metadata_path: &Path,
    checksums_path: &Path,
) -> Result<(), MigrationError> {
    let mut metadata_file = create_restricted_file(metadata_path)?;
    adapter.stream_guest_inventory_metadata(instance_id, &mut metadata_file)?;
    metadata_file.sync_all()?;
    drop(metadata_file);

    let mut checksums_file = create_restricted_file(checksums_path)?;
    adapter.stream_guest_file_checksums(instance_id, &[], &mut checksums_file)?;
    checksums_file.sync_all()?;

    Ok(())
}

fn source_pass_files_equal(
    left: &SourcePassFiles,
    right: &SourcePassFiles,
) -> Result<bool, MigrationError> {
    Ok(files_equal(&left.metadata_path, &right.metadata_path)?
        && files_equal(&left.checksums_path, &right.checksums_path)?)
}

fn files_equal(left: &Path, right: &Path) -> Result<bool, MigrationError> {
    let mut left = BufReader::new(File::open(left)?);
    let mut right = BufReader::new(File::open(right)?);
    let mut left_buffer = [0_u8; 64 * 1024];
    let mut right_buffer = [0_u8; 64 * 1024];

    loop {
        let left_count = left.read(&mut left_buffer)?;
        let right_count = right.read(&mut right_buffer)?;
        if left_count != right_count || left_buffer[..left_count] != right_buffer[..right_count] {
            return Ok(false);
        }
        if left_count == 0 {
            return Ok(true);
        }
    }
}

fn remove_source_pass_files(pass: &SourcePassFiles) -> Result<(), MigrationError> {
    fs::remove_file(&pass.metadata_path)?;
    fs::remove_file(&pass.checksums_path)?;
    Ok(())
}

fn validate_inventory_pass(
    metadata_path: &Path,
    checksums_path: &Path,
) -> Result<SourcePassSummary, MigrationError> {
    let metadata_file = File::open(metadata_path)?;
    let mut metadata = BufReader::new(metadata_file);
    let checksums_file = File::open(checksums_path)?;
    let mut checksums = BufReader::new(checksums_file);
    let mut previous_metadata_path = Option::<String>::None;
    let mut previous_checksum_path = Option::<String>::None;
    let mut current_checksum = read_checksum_record(&mut checksums, &mut previous_checksum_path)?;
    let mut root_device = Option::<u64>::None;
    let mut entry_count = 0_u64;
    let mut file_count = 0_u64;
    let mut directory_count = 0_u64;
    let mut symlink_count = 0_u64;
    while let Some(entry) = read_metadata_record(&mut metadata, &mut previous_metadata_path)? {
        entry_count += 1;
        if entry.path == BACKUP_SOURCE_ROOT {
            if entry.file_type != 'd' {
                return invalid("guest inventory root is not a directory");
            }
            root_device = Some(entry.device_id);
        } else if root_device.is_none() {
            return invalid("guest inventory is not sorted with /sandbox first");
        }
        if entry.file_type == 'd' && entry.device_id != root_device.unwrap_or_default() {
            return invalid(format!(
                "guest inventory rejects a nested directory mount point: {}",
                entry.path
            ));
        }

        if entry.file_type == 'f' {
            file_count += 1;
        }
        if entry.file_type == 'd' && entry.path != BACKUP_SOURCE_ROOT {
            directory_count += 1;
        }
        if entry.file_type == 'l' {
            symlink_count += 1;
        }
        if let Some(checksum) = current_checksum.as_ref() {
            if checksum.path < entry.path {
                return invalid(format!(
                    "guest checksum stream has an unexpected path: {}",
                    checksum.path
                ));
            }
        }
        if entry.file_type == 'f' {
            let Some(checksum) = current_checksum.take() else {
                return invalid(format!("backup file has no checksum: {}", entry.path));
            };
            if checksum.path != entry.path {
                return invalid(format!("backup file has no checksum: {}", entry.path));
            }
            current_checksum = read_checksum_record(&mut checksums, &mut previous_checksum_path)?;
        }
    }

    if root_device.is_none() {
        return invalid("guest inventory is missing the /sandbox root");
    }
    if current_checksum.is_some() {
        return invalid("guest checksum stream contains an unexpected trailing record");
    }
    let metadata_sha256 = file_sha256(metadata_path)?;
    let checksums_sha256 = file_sha256(checksums_path)?;

    Ok(SourcePassSummary {
        entry_count,
        file_count,
        directory_count,
        symlink_count,
        metadata_sha256,
        metadata_size: fs::metadata(metadata_path)?.len(),
        checksums_sha256,
        checksums_size: fs::metadata(checksums_path)?.len(),
    })
}

fn read_metadata_record(
    reader: &mut BufReader<File>,
    previous_path: &mut Option<String>,
) -> Result<Option<GuestInventoryMetadata>, MigrationError> {
    let mut record = Vec::new();
    if reader.read_until(0, &mut record)? == 0 {
        return Ok(None);
    }
    if record.last() != Some(&0) {
        return invalid("guest inventory metadata stream is not NUL-terminated");
    }
    record.pop();
    let text = String::from_utf8(record).map_err(|error| MigrationError::Validation {
        message: format!("guest inventory metadata is not valid UTF-8: {error}"),
    })?;
    let fields = text.split('\u{1e}').collect::<Vec<_>>();
    let [path, file_type, size, mode, hard_link_count, device_id, link_target] = fields.as_slice()
    else {
        return invalid("guest inventory metadata record is incomplete");
    };
    let file_type = file_type
        .chars()
        .next()
        .ok_or_else(|| MigrationError::Validation {
            message: "guest inventory file type is empty".to_string(),
        })?;
    let entry = GuestInventoryMetadata {
        path: path.to_string(),
        file_type,
        size: size
            .parse::<u64>()
            .map_err(|error| MigrationError::Validation {
                message: format!("guest inventory size is invalid: {error}"),
            })?,
        mode: u32::from_str_radix(mode, 8).map_err(|error| MigrationError::Validation {
            message: format!("guest inventory mode is invalid: {error}"),
        })?,
        hard_link_count: hard_link_count.parse::<u32>().map_err(|error| {
            MigrationError::Validation {
                message: format!("guest inventory hard-link count is invalid: {error}"),
            }
        })?,
        device_id: device_id
            .parse::<u64>()
            .map_err(|error| MigrationError::Validation {
                message: format!("guest inventory device ID is invalid: {error}"),
            })?,
        link_target: link_target.to_string(),
    };
    validate_inventory_path(&entry.path)?;
    if previous_path
        .as_ref()
        .is_some_and(|previous| entry.path <= *previous)
    {
        return invalid(format!(
            "guest inventory metadata stream is not canonically sorted: {}",
            entry.path
        ));
    }
    if entry.mode > 0o7777 {
        return invalid(format!(
            "guest inventory mode is out of range: {}",
            entry.path
        ));
    }
    if entry.hard_link_count == 0 {
        return invalid(format!(
            "guest inventory has an invalid hard-link count: {}",
            entry.path
        ));
    }
    match entry.file_type {
        'f' | 'd' => validate_non_symlink_target(&entry)?,
        'l' => validate_symlink_target(&entry)?,
        'p' | 's' | 'b' | 'c' => {
            validate_non_symlink_target(&entry)?;
            return invalid(format!(
                "guest inventory rejects a special file: {}",
                entry.path
            ));
        }
        _ => {
            return invalid(format!(
                "guest inventory contains an unsupported file type: {}",
                entry.path
            ))
        }
    }
    *previous_path = Some(entry.path.clone());

    Ok(Some(entry))
}

fn read_checksum_record(
    reader: &mut BufReader<File>,
    previous_path: &mut Option<String>,
) -> Result<Option<GuestChecksum>, MigrationError> {
    let mut record = Vec::new();
    if reader.read_until(0, &mut record)? == 0 {
        return Ok(None);
    }
    if record.last() != Some(&0) {
        return invalid("guest checksum stream is not NUL-terminated");
    }
    record.pop();
    let text = String::from_utf8(record).map_err(|error| MigrationError::Validation {
        message: format!("guest checksum stream is not valid UTF-8: {error}"),
    })?;
    let Some((digest, path)) = text.split_once("  ") else {
        return invalid("guest checksum record is malformed");
    };
    let checksum = GuestChecksum {
        path: path.to_string(),
        sha256: Digest::try_from(format!("sha256:{digest}"))?,
    };
    validate_inventory_path(&checksum.path)?;
    if previous_path
        .as_ref()
        .is_some_and(|previous| checksum.path <= *previous)
    {
        return invalid(format!(
            "guest checksum stream is not canonically sorted: {}",
            checksum.path
        ));
    }
    *previous_path = Some(checksum.path.clone());

    Ok(Some(checksum))
}

#[cfg(test)]
mod source_backup_tests {
    use super::*;

    #[test]
    fn streaming_source_inventory_has_no_entry_cap() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let metadata_path = directory.path().join("inventory.bin");
        let checksums_path = directory.path().join("checksums.bin");
        let mut metadata = create_restricted_file(&metadata_path).expect("metadata file");
        write!(
            metadata,
            "/sandbox\u{1e}d\u{1e}0\u{1e}755\u{1e}2\u{1e}64768\u{1e}\0"
        )
        .expect("root record");
        for index in 0..250_000 {
            write!(
                metadata,
                "/sandbox/{index:06}\u{1e}d\u{1e}0\u{1e}755\u{1e}2\u{1e}64768\u{1e}\0"
            )
            .expect("inventory record");
        }
        metadata.sync_all().expect("metadata sync");
        drop(metadata);
        create_restricted_file(&checksums_path).expect("empty checksum file");

        let counts = validate_inventory_pass(&metadata_path, &checksums_path)
            .expect("streaming inventory validation");

        assert_eq!(counts.entry_count, 250_001);
        assert_eq!(counts.file_count, 0);
        assert_eq!(counts.directory_count, 250_000);
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), MigrationError> {
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    Ok(())
}

fn permission_mode(path: &Path) -> Result<u32, MigrationError> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

fn managed_exclusions(
    pass: &InventoryPass,
    managed_paths: &BTreeSet<String>,
) -> Result<Vec<GuestPath>, MigrationError> {
    pass.metadata
        .iter()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| {
            matches!(
                exclusion_reason(&entry.path, managed_paths),
                Some(ExclusionReason::ManifestManaged)
            )
        })
        .map(|entry| GuestPath::try_from(entry.path.clone()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(MigrationError::from)
}

fn backup_file_records(
    pass: &InventoryPass,
    managed_paths: &BTreeSet<String>,
) -> Result<Vec<BackupFileRecord>, MigrationError> {
    let checksums = pass
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let mut files = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'f' || exclusion_reason(&entry.path, managed_paths).is_some() {
            continue;
        }
        let Some(sha256) = checksums.get(entry.path.as_str()) else {
            return invalid(format!("backup file has no checksum: {}", entry.path));
        };
        files.push(BackupFileRecord {
            path: GuestPath::try_from(entry.path.clone())?,
            size: entry.size,
            mode: format!("{:04o}", entry.mode),
            sha256: (*sha256).clone(),
        });
    }
    files.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));
    Ok(files)
}

fn backup_directory_records(
    pass: &InventoryPass,
) -> Result<Vec<BackupDirectoryRecord>, MigrationError> {
    let mut directories = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'd' || entry.path == BACKUP_SOURCE_ROOT {
            continue;
        }
        directories.push(BackupDirectoryRecord {
            path: GuestPath::try_from(entry.path.clone())?,
            mode: format!("{:04o}", entry.mode),
        });
    }
    directories.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));
    Ok(directories)
}

fn backup_symlink_records(
    pass: &InventoryPass,
) -> Result<Vec<BackupSymlinkRecord>, MigrationError> {
    let mut symlinks = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'l' {
            continue;
        }
        validate_symlink_target(entry)?;
        symlinks.push(BackupSymlinkRecord {
            path: GuestPath::try_from(entry.path.clone())?,
            size: entry.size,
            mode: format!("{:04o}", entry.mode),
            target: entry.link_target.clone(),
        });
    }
    symlinks.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));

    Ok(symlinks)
}

fn write_source_backup_manifest(
    path: &Path,
    manifest: &SourceBackupManifest,
) -> Result<(), MigrationError> {
    let contents = serde_json::to_vec_pretty(manifest)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".ods-source-backup-manifest-")
        .suffix(".tmp")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(path.parent().unwrap_or_else(|| Path::new(".")))?;
    std::io::Write::write_all(&mut temporary, &contents)?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| MigrationError::Io(error.error))?;

    Ok(())
}

fn read_source_backup_manifest(path: &Path) -> Result<SourceBackupManifest, MigrationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid("source backup manifest must be a regular file, not a symlink");
    }
    if permission_mode(path)? != 0o600 {
        return invalid("source backup manifest must use mode 0600");
    }
    if metadata.len() > 128 * 1024 * 1024 {
        return invalid("source backup manifest exceeds 128 MiB");
    }
    let contents = fs::read(path)?;
    let manifest: SourceBackupManifest = serde_json::from_slice(&contents)?;
    validate_source_backup_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_source_backup_manifest(manifest: &SourceBackupManifest) -> Result<(), MigrationError> {
    if manifest.schema_version != SOURCE_BACKUP_SCHEMA_VERSION
        || manifest.source_root != BACKUP_SOURCE_ROOT
        || manifest.archive_name != BACKUP_ARCHIVE_NAME
        || manifest.inventory_name != SOURCE_INVENTORY_NAME
        || manifest.checksums_name != SOURCE_CHECKSUMS_NAME
        || manifest.quiescence_passes != BACKUP_QUIESCENCE_PASSES
    {
        return invalid("source backup manifest has unsupported fixed-state values");
    }
    validate_instance_id(&manifest.source_instance_id)?;
    let expected_backup_id = format!(
        "{}-{}",
        manifest.source_instance_id,
        manifest
            .archive_sha256
            .as_ref()
            .strip_prefix("sha256:")
            .unwrap_or_default()
    );
    if manifest.backup_id != expected_backup_id {
        return invalid("backup ID does not match the source and archive checksum");
    }
    if manifest.entry_count == 0
        || manifest.file_count > manifest.entry_count
        || manifest.directory_count > manifest.entry_count
        || manifest.symlink_count > manifest.entry_count
        || manifest.inventory_size == 0
    {
        return invalid("source backup manifest has invalid inventory counts");
    }
    if canonical_source_backup_hash(SourceBackupHashInput::from_manifest(manifest))
        != manifest.backup_hash
    {
        return invalid("source backup hash does not match the manifest contents");
    }
    Ok(())
}

fn write_backup_manifest(
    path: &Path,
    manifest: &QuiescedBackupManifest,
) -> Result<(), MigrationError> {
    let contents = serde_json::to_vec_pretty(manifest)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".ods-backup-manifest-")
        .suffix(".tmp")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(path.parent().unwrap_or_else(|| Path::new(".")))?;
    std::io::Write::write_all(&mut temporary, &contents)?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| MigrationError::Io(error.error))?;

    Ok(())
}

fn read_backup_manifest(path: &Path) -> Result<QuiescedBackupManifest, MigrationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid("backup manifest must be a regular file, not a symlink");
    }
    if metadata.len() > 128 * 1024 * 1024 {
        return invalid("backup manifest exceeds 128 MiB");
    }
    let contents = fs::read(path)?;
    let manifest: QuiescedBackupManifest = serde_json::from_slice(&contents)?;
    validate_backup_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_backup_manifest(manifest: &QuiescedBackupManifest) -> Result<(), MigrationError> {
    if manifest.schema_version != BACKUP_SCHEMA_VERSION
        || manifest.source_root != BACKUP_SOURCE_ROOT
        || manifest.archive_name != BACKUP_ARCHIVE_NAME
        || manifest.quiescence_passes != BACKUP_QUIESCENCE_PASSES
    {
        return invalid("backup manifest has unsupported fixed-state values");
    }
    validate_instance_id(&manifest.source_instance_id)?;
    let expected_backup_id = format!(
        "{}-{}",
        manifest.source_instance_id,
        manifest
            .archive_sha256
            .as_ref()
            .strip_prefix("sha256:")
            .unwrap_or_default()
    );
    if manifest.backup_id != expected_backup_id {
        return invalid("backup ID does not match the source and archive checksum");
    }
    if manifest.source_instance_id == manifest.target_instance_id {
        return invalid("backup source and target instance IDs must differ");
    }
    if has_duplicate_paths(&manifest.files)
        || has_duplicate_paths(&manifest.directories)
        || has_duplicate_paths(&manifest.symlinks)
        || has_duplicate_paths(&manifest.excluded)
    {
        return invalid("backup manifest contains duplicate records");
    }
    if !is_sorted(&manifest.files)
        || !is_sorted(&manifest.directories)
        || !is_sorted(&manifest.symlinks)
        || !is_sorted(&manifest.excluded)
    {
        return invalid("backup manifest records are not canonical");
    }
    if canonical_backup_hash(BackupHashInput::from_manifest(manifest)) != manifest.backup_hash {
        return invalid("backup hash does not match the manifest contents");
    }
    for symlink in &manifest.symlinks {
        validate_recorded_symlink(symlink)?;
    }

    Ok(())
}

fn has_duplicate_paths<T: backup_record_path::BackupRecordPath>(records: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    records
        .iter()
        .any(|record| !seen.insert(record.path().as_ref().to_string()))
}

fn is_sorted<T: backup_record_path::BackupRecordPath>(records: &[T]) -> bool {
    records
        .windows(2)
        .all(|records| records[0].path().as_ref() <= records[1].path().as_ref())
}

fn validate_recorded_symlink(symlink: &BackupSymlinkRecord) -> Result<(), MigrationError> {
    let target = symlink.target.as_str();
    if target.is_empty()
        || target.len() > 4096
        || target.contains('\\')
        || target.chars().any(char::is_control)
        || symlink.size != target.len() as u64
    {
        return invalid(format!(
            "backup manifest has an unsafe symlink record: {}",
            symlink.path.as_ref()
        ));
    }

    Ok(())
}

mod backup_record_path {
    use super::{BackupDirectoryRecord, BackupFileRecord, BackupSymlinkRecord, ExcludedEntry};

    pub trait BackupRecordPath {
        fn path(&self) -> &crate::manifest::GuestPath;
    }

    impl BackupRecordPath for BackupFileRecord {
        fn path(&self) -> &crate::manifest::GuestPath {
            &self.path
        }
    }

    impl BackupRecordPath for BackupDirectoryRecord {
        fn path(&self) -> &crate::manifest::GuestPath {
            &self.path
        }
    }

    impl BackupRecordPath for BackupSymlinkRecord {
        fn path(&self) -> &crate::manifest::GuestPath {
            &self.path
        }
    }

    impl BackupRecordPath for ExcludedEntry {
        fn path(&self) -> &crate::manifest::GuestPath {
            &self.path
        }
    }
}

fn file_sha256(path: &Path) -> Result<Digest, MigrationError> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }

    Ok(finalize_sha256(digest))
}

fn verify_backup_file(
    archive_path: &Path,
    manifest: &QuiescedBackupManifest,
) -> Result<(), MigrationError> {
    let metadata = fs::symlink_metadata(archive_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid("backup archive must be a regular file, not a symlink");
    }
    if metadata.len() != manifest.archive_size {
        return invalid("backup archive size does not match the manifest");
    }
    if file_sha256(archive_path)? != manifest.archive_sha256 {
        return invalid("backup archive checksum does not match the manifest");
    }
    verify_backup_archive(archive_path, manifest, None)
}

fn verify_backup_archive(
    archive_path: &Path,
    manifest: &QuiescedBackupManifest,
    source_pass: Option<&InventoryPass>,
) -> Result<(), MigrationError> {
    validate_backup_manifest(manifest)?;
    if let Some(source_pass) = source_pass {
        let source_files = source_pass
            .eligible_paths
            .iter()
            .map(|path| path.as_ref())
            .collect::<BTreeSet<_>>();
        let metadata = source_pass
            .metadata
            .iter()
            .map(|entry| (entry.path.as_str(), entry))
            .collect::<BTreeMap<_, _>>();
        let checksums = source_pass
            .checksums
            .iter()
            .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
            .collect::<BTreeMap<_, _>>();
        let recorded_files = manifest
            .files
            .iter()
            .map(|record| record.path.as_ref())
            .collect::<BTreeSet<_>>();
        if recorded_files != source_files {
            return invalid("backup manifest does not match the quiesced source file set");
        }
        for record in &manifest.files {
            let entry =
                metadata
                    .get(record.path.as_ref())
                    .ok_or_else(|| MigrationError::Validation {
                        message: format!("quiesced source is missing {}", record.path.as_ref()),
                    })?;
            if entry.file_type != 'f'
                || entry.size != record.size
                || format!("{:04o}", entry.mode) != record.mode
                || checksums.get(record.path.as_ref()) != Some(&&record.sha256)
            {
                return invalid(format!(
                    "backup manifest does not match the quiesced source: {}",
                    record.path.as_ref()
                ));
            }
        }
        let source_directories = source_pass
            .metadata
            .iter()
            .filter(|entry| entry.file_type == 'd')
            .filter(|entry| entry.path != BACKUP_SOURCE_ROOT)
            .map(|entry| (entry.path.as_str(), entry))
            .collect::<BTreeMap<_, _>>();
        let recorded_directories = manifest
            .directories
            .iter()
            .map(|record| record.path.as_ref())
            .collect::<BTreeSet<_>>();
        if recorded_directories.len() != source_directories.len() {
            return invalid("backup manifest does not match the quiesced directory set");
        }
        for record in &manifest.directories {
            let entry = source_directories
                .get(record.path.as_ref())
                .ok_or_else(|| MigrationError::Validation {
                    message: format!("quiesced source is missing {}", record.path.as_ref()),
                })?;
            if format!("{:04o}", entry.mode) != record.mode {
                return invalid(format!(
                    "backup manifest does not match the quiesced source: {}",
                    record.path.as_ref()
                ));
            }
        }
        let source_symlinks = source_pass
            .metadata
            .iter()
            .filter(|entry| entry.file_type == 'l')
            .map(|entry| (entry.path.as_str(), entry))
            .collect::<BTreeMap<_, _>>();
        let recorded_symlinks = manifest
            .symlinks
            .iter()
            .map(|record| record.path.as_ref())
            .collect::<BTreeSet<_>>();
        if recorded_symlinks.len() != source_symlinks.len() {
            return invalid("backup manifest does not match the quiesced symlink set");
        }
        for record in &manifest.symlinks {
            let entry = source_symlinks.get(record.path.as_ref()).ok_or_else(|| {
                MigrationError::Validation {
                    message: format!("quiesced source is missing {}", record.path.as_ref()),
                }
            })?;
            if entry.size != record.size
                || format!("{:04o}", entry.mode) != record.mode
                || entry.link_target != record.target
            {
                return invalid(format!(
                    "backup manifest does not match the quiesced source: {}",
                    record.path.as_ref()
                ));
            }
        }
    }

    let file = File::open(archive_path)?;
    let mut archive = tar::Archive::new(file);
    let entries = archive.entries()?;
    let mut seen = BTreeSet::new();
    let mut files = manifest
        .files
        .iter()
        .map(|record| (record.path.as_ref().to_string(), record))
        .collect::<BTreeMap<_, _>>();
    let mut directories = manifest
        .directories
        .iter()
        .map(|record| (record.path.as_ref().to_string(), record))
        .collect::<BTreeMap<_, _>>();

    for entry in entries {
        let mut entry = entry?;
        let path_string = archive_guest_path(&entry.path()?)?;
        if path_string == BACKUP_SOURCE_ROOT {
            if entry.header().entry_type() != tar::EntryType::Directory {
                return invalid("backup archive has a non-directory source root");
            }
            continue;
        }
        let path = GuestPath::try_from(path_string.clone())?;
        if !seen.insert(path.as_ref().to_string()) {
            return invalid(format!(
                "backup archive contains a duplicate path: {}",
                path.as_ref()
            ));
        }
        let mode = entry.header().mode()? & 0o777;
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                let record = directories.remove(path.as_ref()).ok_or_else(|| {
                    MigrationError::Validation {
                        message: format!(
                            "backup archive has an unexpected directory: {}",
                            path.as_ref()
                        ),
                    }
                })?;
                if format!("{mode:04o}") != record.mode {
                    return invalid(format!(
                        "backup archive directory mode differs: {}",
                        path.as_ref()
                    ));
                }
            }
            tar::EntryType::Regular => {
                let record =
                    files
                        .remove(path.as_ref())
                        .ok_or_else(|| MigrationError::Validation {
                            message: format!(
                                "backup archive has an unexpected file: {}",
                                path.as_ref()
                            ),
                        })?;
                let size = entry.header().size()?;
                if size != record.size {
                    return invalid(format!(
                        "backup archive file size differs: {}",
                        path.as_ref()
                    ));
                }
                if format!("{mode:04o}") != record.mode {
                    return invalid(format!(
                        "backup archive file mode differs: {}",
                        path.as_ref()
                    ));
                }
                let digest = entry_sha256(&mut entry, size)?;
                if digest != record.sha256 {
                    return invalid(format!(
                        "backup archive file checksum differs: {} (expected {}, computed {digest})",
                        path.as_ref(),
                        record.sha256
                    ));
                }
            }
            _ => {
                return invalid(format!(
                    "backup archive contains a non-regular entry: {}",
                    path.as_ref()
                ))
            }
        }
    }
    if !files.is_empty() {
        return invalid("backup archive does not contain every recorded file");
    }
    if !directories.is_empty() {
        return invalid("backup archive does not contain every recorded directory");
    }

    Ok(())
}

fn verify_source_backup_file(
    archive_path: &Path,
    manifest: &SourceBackupManifest,
) -> Result<(), MigrationError> {
    verify_source_backup_file_collecting(archive_path, manifest).map(|_| ())
}

fn verify_source_backup_file_collecting(
    archive_path: &Path,
    manifest: &SourceBackupManifest,
) -> Result<SourceArchiveRecords, MigrationError> {
    let metadata = fs::symlink_metadata(archive_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid("source backup archive must be a regular file, not a symlink");
    }
    if permission_mode(archive_path)? != 0o600 {
        return invalid("source backup archive must use mode 0600");
    }
    if metadata.len() != manifest.archive_size {
        return invalid("source backup archive size does not match the manifest");
    }
    if file_sha256(archive_path)? != manifest.archive_sha256 {
        return invalid("source backup archive checksum does not match the manifest");
    }
    let parent = archive_path
        .parent()
        .ok_or_else(|| MigrationError::Validation {
            message: "source backup archive has no parent directory".to_string(),
        })?;
    let inventory_path = parent.join(&manifest.inventory_name);
    let checksums_path = parent.join(&manifest.checksums_name);
    verify_source_sidecar(
        &inventory_path,
        &manifest.inventory_sha256,
        manifest.inventory_size,
    )?;
    verify_source_sidecar(
        &checksums_path,
        &manifest.checksums_sha256,
        manifest.checksums_size,
    )?;
    let mut records = SourceArchiveRecords::default();
    verify_source_backup_archive(
        archive_path,
        manifest,
        &inventory_path,
        &checksums_path,
        Some(&mut records),
    )?;
    Ok(records)
}

fn verify_source_backup_archive(
    archive_path: &Path,
    manifest: &SourceBackupManifest,
    inventory_path: &Path,
    checksums_path: &Path,
    mut records: Option<&mut SourceArchiveRecords>,
) -> Result<(), MigrationError> {
    validate_source_backup_manifest(manifest)?;
    let counts = validate_inventory_pass(inventory_path, checksums_path)?;
    if counts.entry_count != manifest.entry_count
        || counts.file_count != manifest.file_count
        || counts.directory_count != manifest.directory_count
        || counts.symlink_count != manifest.symlink_count
    {
        return invalid("source backup manifest counts do not match the inventory sidecars");
    }

    let metadata_file = File::open(inventory_path)?;
    let mut metadata = BufReader::new(metadata_file);
    let checksums_file = File::open(checksums_path)?;
    let mut checksums = BufReader::new(checksums_file);
    let mut metadata_previous_path = Option::<String>::None;
    let mut checksum_previous_path = Option::<String>::None;
    let mut expected = next_expected_archive_record(&mut metadata, &mut metadata_previous_path)?;
    let mut previous_archive_path = Option::<String>::None;
    let file = File::open(archive_path)?;
    let mut archive = tar::Archive::new(file);
    let entries = archive.entries()?;

    for entry in entries {
        let mut entry = entry?;
        let path_string = archive_guest_path(&entry.path()?)?;
        if previous_archive_path
            .as_ref()
            .is_some_and(|previous| path_string <= *previous)
        {
            return invalid(format!(
                "source backup archive is not canonically sorted or contains a duplicate: {}",
                path_string
            ));
        }
        previous_archive_path = Some(path_string.clone());
        let Some(source) = expected.take() else {
            return invalid(format!(
                "source backup archive has an unexpected entry: {path_string}"
            ));
        };
        if source.path < path_string {
            return invalid(format!(
                "source backup archive is missing an entry: {}",
                source.path
            ));
        }
        if source.path > path_string {
            return invalid(format!(
                "source backup archive has an unexpected entry: {path_string}"
            ));
        }
        let mode = entry.header().mode()? & 0o777;
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                if format!("{mode:04o}") != format!("{:04o}", source.mode) {
                    return invalid(format!(
                        "source backup archive directory mode differs: {}",
                        source.path
                    ));
                }
                if let Some(records) = records.as_mut() {
                    if source.path != BACKUP_SOURCE_ROOT {
                        records.directories.push(RestoreRecordMeta {
                            path: GuestPath::try_from(source.path.clone())?,
                            mode,
                            size: 0,
                        });
                    }
                }
            }
            tar::EntryType::Regular => {
                if source.file_type != 'f' {
                    return invalid(format!(
                        "source backup archive has an unexpected regular file: {}",
                        source.path
                    ));
                }
                let size = entry.header().size()?;
                if size != source.size {
                    return invalid(format!(
                        "source backup archive file size differs: {} (archive {}, inventory {})",
                        source.path, size, source.size
                    ));
                }
                if format!("{mode:04o}") != format!("{:04o}", source.mode) {
                    return invalid(format!(
                        "source backup archive file mode differs: {}",
                        source.path
                    ));
                }
                if let Some(records) = records.as_mut() {
                    records.files.push(RestoreRecordMeta {
                        path: GuestPath::try_from(source.path.clone())?,
                        mode,
                        size,
                    });
                }
                let digest = entry_sha256(&mut entry, size)?;
                let Some(checksum) =
                    read_checksum_record(&mut checksums, &mut checksum_previous_path)?
                else {
                    return invalid(format!(
                        "source backup inventory is missing a checksum: {}",
                        source.path
                    ));
                };
                if checksum.path != source.path || digest != checksum.sha256 {
                    return invalid(format!(
                        "source backup archive file checksum differs: {}",
                        source.path
                    ));
                }
            }
            _ => {
                return invalid(format!(
                    "source backup archive contains a non-regular entry: {}",
                    source.path
                ))
            }
        }
        expected = next_expected_archive_record(&mut metadata, &mut metadata_previous_path)?;
    }
    if expected.is_some() {
        return invalid("source backup archive does not contain every recorded entry");
    }
    if read_checksum_record(&mut checksums, &mut checksum_previous_path)?.is_some() {
        return invalid("source backup inventory contains an unexpected trailing checksum");
    }

    Ok(())
}

fn verify_source_sidecar(
    path: &Path,
    expected_sha256: &Digest,
    expected_size: u64,
) -> Result<(), MigrationError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid("source backup sidecar must be a regular file, not a symlink");
    }
    if permission_mode(path)? != 0o600 {
        return invalid("source backup sidecar must use mode 0600");
    }
    if metadata.len() != expected_size {
        return invalid("source backup sidecar size does not match the manifest");
    }
    if file_sha256(path)? != *expected_sha256 {
        return invalid("source backup sidecar checksum does not match the manifest");
    }

    Ok(())
}

fn next_expected_archive_record(
    reader: &mut BufReader<File>,
    previous_path: &mut Option<String>,
) -> Result<Option<GuestInventoryMetadata>, MigrationError> {
    while let Some(entry) = read_metadata_record(reader, previous_path)? {
        if entry.file_type == 'd' || entry.file_type == 'f' {
            return Ok(Some(entry));
        }
    }

    Ok(None)
}

fn managed_guest_digests(manifest: &Tier1TemplateManifest) -> BTreeMap<String, Digest> {
    let mut digests = BTreeMap::new();
    digests.insert(
        manifest.guest_adapter.destination.as_ref().to_string(),
        manifest.guest_adapter.hash.clone(),
    );
    for guest_file in &manifest.guest_files {
        digests.insert(
            guest_file.destination.as_ref().to_string(),
            guest_file.hash.clone(),
        );
    }
    digests
}

fn backup_regular_file_digests(
    checksums_path: &Path,
    managed_digests: &BTreeMap<String, Digest>,
) -> Result<BTreeMap<String, Digest>, MigrationError> {
    let checksums_file = File::open(checksums_path)?;
    let mut checksums = BufReader::new(checksums_file);
    let mut previous_path = Option::<String>::None;
    let mut digests = BTreeMap::new();
    while let Some(checksum) = read_checksum_record(&mut checksums, &mut previous_path)? {
        if managed_digests.contains_key(&checksum.path) {
            digests.insert(checksum.path, checksum.sha256);
        }
    }

    Ok(digests)
}

fn entry_sha256<R: Read>(
    entry: &mut tar::Entry<'_, R>,
    size: u64,
) -> Result<Digest, MigrationError> {
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut limited = entry.by_ref().take(size);
    loop {
        let count = limited.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        Sha256Digest::update(&mut digest, &buffer[..count]);
    }

    Ok(finalize_sha256(digest))
}

fn finalize_sha256(digest: Sha256) -> Digest {
    Digest::try_from(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 output is always a valid digest")
}

fn archive_guest_path(value: &Path) -> Result<String, MigrationError> {
    let text = value.to_str().ok_or_else(|| MigrationError::Validation {
        message: "backup archive contains a non-UTF-8 path".to_string(),
    })?;
    let relative = if text == "." {
        ""
    } else if let Some(relative) = text.strip_prefix("./") {
        relative.trim_end_matches('/')
    } else if let Some(relative) = text.strip_prefix("sandbox/") {
        relative.trim_end_matches('/')
    } else if text == "sandbox" {
        ""
    } else if text.starts_with('/') {
        return invalid(format!("backup archive contains an unsafe path: {text}"));
    } else {
        text.trim_end_matches('/')
    };
    let guest_path = if relative.is_empty() {
        "/sandbox".to_string()
    } else {
        format!("/sandbox/{relative}")
    };
    validate_inventory_path(&guest_path)?;

    Ok(guest_path)
}

#[derive(Serialize)]
struct BackupHashInput<'a> {
    schema_version: u32,
    source_instance_id: &'a str,
    source_name: &'a str,
    target_instance_id: &'a str,
    target_name: &'a str,
    manifest_digest: &'a Digest,
    creation_plan_hash: Option<&'a Digest>,
    source_root: &'a str,
    backup_id: &'a str,
    archive_name: &'a str,
    archive_sha256: &'a Digest,
    archive_size: u64,
    files: &'a [BackupFileRecord],
    directories: &'a [BackupDirectoryRecord],
    symlinks: &'a [BackupSymlinkRecord],
    excluded: &'a [ExcludedEntry],
    quiescence_passes: u32,
}

impl<'a> BackupHashInput<'a> {
    fn from_manifest(manifest: &'a QuiescedBackupManifest) -> Self {
        Self {
            schema_version: manifest.schema_version,
            source_instance_id: &manifest.source_instance_id,
            source_name: &manifest.source_name,
            target_instance_id: &manifest.target_instance_id,
            target_name: &manifest.target_name,
            manifest_digest: &manifest.manifest_digest,
            creation_plan_hash: manifest.creation_plan_hash.as_ref(),
            source_root: &manifest.source_root,
            backup_id: &manifest.backup_id,
            archive_name: &manifest.archive_name,
            archive_sha256: &manifest.archive_sha256,
            archive_size: manifest.archive_size,
            files: &manifest.files,
            directories: &manifest.directories,
            symlinks: &manifest.symlinks,
            excluded: &manifest.excluded,
            quiescence_passes: manifest.quiescence_passes,
        }
    }
}

fn canonical_backup_hash(input: BackupHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("backup hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}

#[derive(Serialize)]
struct SourceBackupHashInput<'a> {
    schema_version: u32,
    source_instance_id: &'a str,
    source_name: &'a str,
    source_root: &'a str,
    backup_id: &'a str,
    archive_name: &'a str,
    archive_sha256: &'a Digest,
    archive_size: u64,
    inventory_name: &'a str,
    inventory_sha256: &'a Digest,
    inventory_size: u64,
    checksums_name: &'a str,
    checksums_sha256: &'a Digest,
    checksums_size: u64,
    entry_count: u64,
    file_count: u64,
    directory_count: u64,
    symlink_count: u64,
    quiescence_passes: u32,
}

impl<'a> SourceBackupHashInput<'a> {
    fn from_manifest(manifest: &'a SourceBackupManifest) -> Self {
        Self {
            schema_version: manifest.schema_version,
            source_instance_id: &manifest.source_instance_id,
            source_name: &manifest.source_name,
            source_root: &manifest.source_root,
            backup_id: &manifest.backup_id,
            archive_name: &manifest.archive_name,
            archive_sha256: &manifest.archive_sha256,
            archive_size: manifest.archive_size,
            inventory_name: &manifest.inventory_name,
            inventory_sha256: &manifest.inventory_sha256,
            inventory_size: manifest.inventory_size,
            checksums_name: &manifest.checksums_name,
            checksums_sha256: &manifest.checksums_sha256,
            checksums_size: manifest.checksums_size,
            entry_count: manifest.entry_count,
            file_count: manifest.file_count,
            directory_count: manifest.directory_count,
            symlink_count: manifest.symlink_count,
            quiescence_passes: manifest.quiescence_passes,
        }
    }
}

fn canonical_source_backup_hash(input: SourceBackupHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("source backup hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}

fn canonical_restore_plan_hash(input: RestorePlanHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("restore plan hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}

fn validate_backup_id(value: &str) -> Result<(), MigrationError> {
    let Some((instance_id, checksum)) = value.rsplit_once('-') else {
        return invalid("backup ID must bind an exact source instance and archive checksum");
    };
    validate_instance_id(instance_id)?;
    if checksum.len() != 64
        || !checksum
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return invalid(
            "backup ID archive checksum must contain 64 lowercase hexadecimal characters",
        );
    }

    Ok(())
}

fn write_restore_review(path: &Path, review: &[RestoreReviewEntry]) -> Result<(), MigrationError> {
    let parent = path.parent().ok_or_else(|| MigrationError::Validation {
        message: "restore review path has no parent directory".to_string(),
    })?;
    let review_root =
        path.parent()
            .and_then(Path::parent)
            .ok_or_else(|| MigrationError::Validation {
                message: "restore review path has no review root".to_string(),
            });
    ensure_review_directory(review_root?)?;
    ensure_review_directory(parent)?;
    let mut expected = Vec::new();
    for entry in review {
        serde_json::to_writer(&mut expected, entry)?;
        expected.push(b'\n');
    }

    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut file = create_restricted_file(path)?;
            file.write_all(&expected)?;
            file.sync_all()?;
        }
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return invalid("restore review manifest must be a regular file, not a symlink");
            }
            if permission_mode(path)? != 0o600 {
                return invalid("restore review manifest must use mode 0600");
            }
            let existing = fs::read(path)?;
            if existing != expected {
                return invalid("restore review manifest does not match the plan hash");
            }
        }
    }

    Ok(())
}

fn ensure_review_directory(path: &Path) -> Result<(), MigrationError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path)?;
            set_mode(path, 0o700)?;
        }
        Err(error) => return Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return invalid("restore review path must use ordinary directories");
            }
            if permission_mode(path)? != 0o700 {
                return invalid("restore review directories must use mode 0700");
            }
        }
    }

    Ok(())
}

fn validate_instance_id(value: &str) -> Result<(), MigrationError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return invalid("source instance ID must be an exact safe gateway identifier");
    }

    Ok(())
}

fn physical_name(rendered_plan: &plan::Plan) -> Result<&str, MigrationError> {
    rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            plan::PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .ok_or_else(|| MigrationError::Validation {
            message: "default creation plan has no sandbox-create command".to_string(),
        })
}

fn managed_paths_from_plan(rendered_plan: &plan::Plan) -> BTreeSet<String> {
    rendered_plan
        .commands
        .iter()
        .filter_map(|command| match command {
            plan::PlanCommand::UploadGuestFile { destination, .. }
            | plan::PlanCommand::UploadRenderedFile { destination, .. } => {
                Some(destination.as_ref().to_string())
            }
            _ => None,
        })
        .collect()
}

fn validate_target_state<'a>(
    host_state: &'a HostState,
    manifest: &Manifest,
    rendered_plan: &plan::Plan,
) -> Result<&'a RoleState, MigrationError> {
    host_state.validate()?;
    let target_state = host_state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Default)
        .ok_or_else(|| MigrationError::Validation {
            message: "ODS state is missing the managed default target".to_string(),
        })?;

    if target_state.manifest_digest != rendered_plan.manifest_digest {
        return invalid("managed default target does not match the selected manifest");
    }
    if target_state.resolved_image_digest != manifest.image.index_digest {
        return invalid("managed default target does not match the manifest image digest");
    }
    if target_state.transaction_phase != TransactionPhase::Complete {
        return invalid("managed default target is not complete");
    }
    match target_state.provenance {
        Provenance::OdsCreated => {
            if target_state.plan_hash.as_ref() != Some(&rendered_plan.plan_hash) {
                return invalid("managed default target does not match the creation plan hash");
            }
        }
        Provenance::AdoptedAsIs => {
            if target_state.plan_hash.is_some() {
                return invalid("adopted managed default target must not claim a creation plan");
            }
        }
    }

    Ok(target_state)
}

fn require_exact_sandbox(
    sandboxes: &[GatewaySandbox],
    instance_id: &str,
) -> Result<GatewaySandbox, MigrationError> {
    let matches = sandboxes
        .iter()
        .filter(|sandbox| sandbox.id == instance_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return invalid(format!(
            "gateway does not report exactly one sandbox with ID '{instance_id}'"
        ));
    }

    let sandbox = matches[0].clone();
    if sandbox.phase != "Ready" {
        return invalid(format!(
            "sandbox '{instance_id}' has unsupported phase '{}'",
            sandbox.phase
        ));
    }

    Ok(sandbox)
}

fn ensure_target_occupancy(
    host_state: &HostState,
    sandboxes: &[GatewaySandbox],
    target: &GatewaySandbox,
    target_name: &str,
    target_instance_id: &str,
) -> Result<(), MigrationError> {
    let preflight = occupancy::check(Role::Default, target_name, Some(host_state), sandboxes)?;
    if preflight.classification != occupancy::Occupancy::ManagedDefault
        || preflight.selected_instance_id.as_deref() != Some(target_instance_id)
    {
        return invalid(format!(
            "target '{target_instance_id}' is not the exact managed default; found {}",
            preflight.classification
        ));
    }
    if target.name != target_name {
        return invalid(format!(
            "target '{target_instance_id}' has unexpected physical name '{}'",
            target.name
        ));
    }

    Ok(())
}

fn ensure_foreign_source(
    host_state: &HostState,
    source: &GatewaySandbox,
    target_instance_id: &str,
) -> Result<(), MigrationError> {
    if source.id == target_instance_id {
        return invalid("source and target instance IDs must differ");
    }
    if host_state
        .roles
        .iter()
        .any(|role_state| role_state.instance_id == source.id)
    {
        return invalid(format!(
            "source '{}' is managed by ODS; foreign-to-managed preflight requires a foreign source",
            source.id
        ));
    }

    Ok(())
}

fn read_inventory_pass(
    adapter: &dyn OpenShellAdapter,
    instance_id: &str,
    managed_paths: &BTreeSet<String>,
) -> Result<InventoryPass, MigrationError> {
    let metadata = adapter.read_guest_inventory_metadata(instance_id)?;
    let metadata = validate_metadata(metadata)?;
    let managed_exclusions = metadata
        .values()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| {
            matches!(
                exclusion_reason(&entry.path, managed_paths),
                Some(ExclusionReason::ManifestManaged)
            )
        })
        .map(|entry| GuestPath::try_from(entry.path.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let eligible_paths = metadata
        .values()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| exclusion_reason(&entry.path, managed_paths).is_none())
        .map(|entry| GuestPath::try_from(entry.path.clone()))
        .collect::<Result<Vec<_>, _>>()?;

    let mut checksums =
        adapter.read_guest_file_checksums(instance_id, &eligible_paths, &managed_exclusions)?;
    validate_checksums(&checksums, &eligible_paths)?;
    checksums.sort_by(|left, right| left.path.cmp(&right.path));

    Ok(InventoryPass {
        metadata: metadata.into_values().collect(),
        checksums,
        eligible_paths,
    })
}

fn migration_classification(path: &str, rendered_plan: &plan::Plan) -> MigrationClassification {
    if is_manifest_managed_path(path, rendered_plan) {
        return MigrationClassification::ManifestManaged;
    }
    if is_generated_tool_state_path(path) {
        return MigrationClassification::GeneratedToolState;
    }

    MigrationClassification::UserCreated
}

fn is_manifest_managed_path(path: &str, rendered_plan: &plan::Plan) -> bool {
    rendered_plan
        .commands
        .iter()
        .filter_map(|command| match command {
            plan::PlanCommand::UploadGuestFile { destination, .. }
            | plan::PlanCommand::UploadRenderedFile { destination, .. } => {
                Some(destination.as_ref())
            }
            _ => None,
        })
        .any(|destination| destination == path)
}

fn is_generated_tool_state_path(path: &str) -> bool {
    let prefixes = [
        "/sandbox/.cache/",
        "/sandbox/.cargo/",
        "/sandbox/.local/share/mise/",
        "/sandbox/.local/share/claude/",
        "/sandbox/.codex/packages/",
        "/sandbox/.opencode/",
        "/sandbox/.local/state/",
        "/sandbox/.npm/_logs/",
    ];
    let names = [
        ".bash_history",
        ".lesshst",
        ".node_repl_history",
        ".python_history",
        ".viminfo",
        ".wget-hsts",
        ".zsh_history",
    ];
    let file_name = path.rsplit('/').next().unwrap_or_default();

    prefixes.iter().any(|prefix| {
        let root = prefix.trim_end_matches('/');
        path == root || path.starts_with(prefix)
    }) || names.contains(&file_name)
}

fn backup_classified_records(
    backup_manifest: &QuiescedBackupManifest,
    rendered_plan: &plan::Plan,
) -> Result<Vec<ClassifiedBackupRecord>, MigrationError> {
    let mut records = Vec::new();
    for record in &backup_manifest.files {
        let path = record.path.as_ref();
        records.push(ClassifiedBackupRecord::File(BackupFilePlanRecord {
            path: record.path.clone(),
            size: record.size,
            mode: record.mode.clone(),
            sha256: record.sha256.clone(),
            classification: migration_classification(path, rendered_plan),
        }));
    }
    for record in &backup_manifest.directories {
        let path = record.path.as_ref();
        records.push(ClassifiedBackupRecord::Directory(
            BackupDirectoryPlanRecord {
                path: record.path.clone(),
                mode: record.mode.clone(),
                classification: migration_classification(path, rendered_plan),
            },
        ));
    }
    for record in &backup_manifest.symlinks {
        let path = record.path.as_ref();
        records.push(ClassifiedBackupRecord::Symlink(BackupSymlinkPlanRecord {
            path: record.path.clone(),
            size: record.size,
            mode: record.mode.clone(),
            target: record.target.clone(),
            classification: migration_classification(path, rendered_plan),
        }));
    }
    records.sort_by(|left, right| backup_record_path(left).cmp(backup_record_path(right)));

    Ok(records)
}

fn target_classified_records(
    pass: &InventoryPass,
    rendered_plan: &plan::Plan,
) -> Result<Vec<ClassifiedTargetRecord>, MigrationError> {
    let checksums = pass
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let mut records = Vec::new();
    for entry in &pass.metadata {
        if entry.path == BACKUP_SOURCE_ROOT {
            continue;
        }
        let path = GuestPath::try_from(entry.path.clone())?;
        let classification = migration_classification(entry.path.as_str(), rendered_plan);
        match entry.file_type {
            'f' => {
                let sha256 = if classification == MigrationClassification::UserCreated
                    || classification == MigrationClassification::GeneratedToolState
                {
                    Some(
                        checksums
                            .get(entry.path.as_str())
                            .map(|digest| (*digest).clone())
                            .ok_or_else(|| MigrationError::Validation {
                                message: format!(
                                    "eligible managed target file has no checksum: {}",
                                    entry.path
                                ),
                            })?,
                    )
                } else {
                    None
                };
                records.push(ClassifiedTargetRecord::File(TargetFilePlanRecord {
                    path,
                    size: entry.size,
                    mode: format!("{:04o}", entry.mode),
                    sha256,
                    classification,
                }));
            }
            'd' => records.push(ClassifiedTargetRecord::Directory(
                TargetDirectoryPlanRecord {
                    path,
                    mode: format!("{:04o}", entry.mode),
                    classification,
                },
            )),
            'l' => records.push(ClassifiedTargetRecord::Symlink(TargetSymlinkPlanRecord {
                path,
                size: entry.size,
                mode: format!("{:04o}", entry.mode),
                target: entry.link_target.clone(),
                classification,
            })),
            _ => {}
        }
    }
    records.sort_by(|left, right| target_record_path(left).cmp(target_record_path(right)));

    Ok(records)
}

fn selected_restore_records(records: &[ClassifiedBackupRecord]) -> Vec<RestorePlanRecord> {
    records
        .iter()
        .filter(|record| {
            backup_record_classification(record) == MigrationClassification::UserCreated
        })
        .map(|record| match record {
            ClassifiedBackupRecord::File(record) => RestorePlanRecord::File(record.clone()),
            ClassifiedBackupRecord::Directory(record) => {
                RestorePlanRecord::Directory(record.clone())
            }
            ClassifiedBackupRecord::Symlink(record) => RestorePlanRecord::Symlink(record.clone()),
        })
        .collect()
}

fn selected_restore_root_summaries(records: &[RestorePlanRecord]) -> Vec<GuestPath> {
    let mut roots = BTreeSet::new();
    for record in records {
        let path = restore_record_path(record).as_ref();
        let root = path
            .strip_prefix("/sandbox/")
            .and_then(|relative| relative.split('/').next())
            .map(|component| format!("/sandbox/{component}"))
            .unwrap_or_else(|| path.to_string());
        roots.insert(root);
    }

    roots
        .into_iter()
        .map(|root| GuestPath::try_from(root).expect("restore root is a validated guest path"))
        .collect()
}

fn classification_counts(records: &[ClassifiedBackupRecord]) -> ClassificationCounts {
    let mut counts = ClassificationCounts {
        user_created: 0,
        manifest_managed: 0,
        generated_tool_state: 0,
    };
    for record in records {
        match backup_record_classification(record) {
            MigrationClassification::UserCreated => counts.user_created += 1,
            MigrationClassification::ManifestManaged => counts.manifest_managed += 1,
            MigrationClassification::GeneratedToolState => counts.generated_tool_state += 1,
        }
    }

    counts
}

fn backup_record_classification(record: &ClassifiedBackupRecord) -> MigrationClassification {
    match record {
        ClassifiedBackupRecord::File(record) => record.classification,
        ClassifiedBackupRecord::Directory(record) => record.classification,
        ClassifiedBackupRecord::Symlink(record) => record.classification,
    }
}

fn target_record_classification(record: &ClassifiedTargetRecord) -> MigrationClassification {
    match record {
        ClassifiedTargetRecord::File(record) => record.classification,
        ClassifiedTargetRecord::Directory(record) => record.classification,
        ClassifiedTargetRecord::Symlink(record) => record.classification,
    }
}

fn backup_record_path(record: &ClassifiedBackupRecord) -> &str {
    match record {
        ClassifiedBackupRecord::File(record) => record.path.as_ref(),
        ClassifiedBackupRecord::Directory(record) => record.path.as_ref(),
        ClassifiedBackupRecord::Symlink(record) => record.path.as_ref(),
    }
}

fn target_record_path(record: &ClassifiedTargetRecord) -> &str {
    match record {
        ClassifiedTargetRecord::File(record) => record.path.as_ref(),
        ClassifiedTargetRecord::Directory(record) => record.path.as_ref(),
        ClassifiedTargetRecord::Symlink(record) => record.path.as_ref(),
    }
}

fn restore_record_path(record: &RestorePlanRecord) -> &GuestPath {
    match record {
        RestorePlanRecord::File(record) => &record.path,
        RestorePlanRecord::Directory(record) => &record.path,
        RestorePlanRecord::Symlink(record) => &record.path,
    }
}

fn target_classification_counts(records: &[ClassifiedTargetRecord]) -> ClassificationCounts {
    let mut counts = ClassificationCounts {
        user_created: 0,
        manifest_managed: 0,
        generated_tool_state: 0,
    };
    for record in records {
        match target_record_classification(record) {
            MigrationClassification::UserCreated => counts.user_created += 1,
            MigrationClassification::ManifestManaged => counts.manifest_managed += 1,
            MigrationClassification::GeneratedToolState => counts.generated_tool_state += 1,
        }
    }

    counts
}

fn migration_exclusions(
    excluded: &[ExcludedEntry],
    origin: ExclusionOrigin,
    rendered_plan: &plan::Plan,
) -> Vec<MigrationExclusion> {
    excluded
        .iter()
        .map(|entry| MigrationExclusion {
            origin,
            path: entry.path.clone(),
            reason: entry.reason,
            classification: migration_classification(entry.path.as_ref(), rendered_plan),
        })
        .collect()
}

fn classified_migration_collisions(
    backup_records: &[ClassifiedBackupRecord],
    target_records: &[ClassifiedTargetRecord],
) -> Vec<ClassifiedMigrationCollision> {
    let target_by_path = target_records
        .iter()
        .map(|record| (target_record_path(record), record))
        .collect::<BTreeMap<_, _>>();
    let mut collisions = Vec::new();
    for source in backup_records {
        let source_path = backup_record_path(source);
        let Some(target) = target_by_path.get(source_path) else {
            continue;
        };

        let source_classification = backup_record_classification(source);
        let target_classification = target_record_classification(target);
        let (category, remediation, blocking) = if source_classification
            == MigrationClassification::GeneratedToolState
            || target_classification == MigrationClassification::GeneratedToolState
        {
            (
                MigrationCollisionCategory::GeneratedRootOverlap,
                CollisionRemediation::PreserveTarget,
                false,
            )
        } else if source_classification != MigrationClassification::UserCreated
            || target_classification != MigrationClassification::UserCreated
        {
            (
                MigrationCollisionCategory::TargetAuthoritativeOverlap,
                CollisionRemediation::PreserveTarget,
                false,
            )
        } else if !record_kinds_match(source, target) {
            (
                MigrationCollisionCategory::TypeMismatch,
                CollisionRemediation::RequiresReviewedRootReplacement,
                true,
            )
        } else if records_are_identical(source, target) {
            (
                MigrationCollisionCategory::Identical,
                CollisionRemediation::None,
                false,
            )
        } else {
            (
                MigrationCollisionCategory::UserCreatedMismatch,
                CollisionRemediation::ReviewBeforeTargetReplacement,
                true,
            )
        };

        collisions.push(ClassifiedMigrationCollision {
            path: GuestPath::try_from(source_path.to_string()).expect("backup paths are validated"),
            source: source.clone(),
            target: (*target).clone(),
            category,
            remediation,
            blocking,
        });
    }
    collisions.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));

    collisions
}

fn record_kinds_match(source: &ClassifiedBackupRecord, target: &ClassifiedTargetRecord) -> bool {
    matches!(
        (source, target),
        (
            ClassifiedBackupRecord::File(_),
            ClassifiedTargetRecord::File(_)
        ) | (
            ClassifiedBackupRecord::Directory(_),
            ClassifiedTargetRecord::Directory(_)
        ) | (
            ClassifiedBackupRecord::Symlink(_),
            ClassifiedTargetRecord::Symlink(_)
        )
    )
}

fn records_are_identical(source: &ClassifiedBackupRecord, target: &ClassifiedTargetRecord) -> bool {
    match (source, target) {
        (ClassifiedBackupRecord::File(source), ClassifiedTargetRecord::File(target)) => {
            source.path == target.path
                && source.size == target.size
                && source.mode == target.mode
                && target.sha256.as_ref() == Some(&source.sha256)
        }
        (ClassifiedBackupRecord::Directory(source), ClassifiedTargetRecord::Directory(target)) => {
            source.path == target.path && source.mode == target.mode
        }
        (ClassifiedBackupRecord::Symlink(source), ClassifiedTargetRecord::Symlink(target)) => {
            source.path == target.path
                && source.size == target.size
                && source.mode == target.mode
                && source.target == target.target
        }
        _ => false,
    }
}
fn inventory_drift_summary(before: &InventoryPass, after: &InventoryPass) -> String {
    let before_metadata = before
        .metadata
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect::<BTreeMap<_, _>>();
    let after_metadata = after
        .metadata
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect::<BTreeMap<_, _>>();
    let before_checksums = before
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let after_checksums = after
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();

    let mut changed_paths = BTreeSet::new();
    for (path, before_entry) in &before_metadata {
        if after_metadata
            .get(path)
            .is_none_or(|after_entry| before_entry != after_entry)
        {
            changed_paths.insert((*path).to_string());
        }
    }
    for path in after_metadata.keys() {
        if !before_metadata.contains_key(path) {
            changed_paths.insert((*path).to_string());
        }
    }
    for (path, before_checksum) in &before_checksums {
        if after_checksums
            .get(path)
            .is_none_or(|after_checksum| before_checksum != after_checksum)
        {
            changed_paths.insert((*path).to_string());
        }
    }
    for path in after_checksums.keys() {
        if !before_checksums.contains_key(path) {
            changed_paths.insert((*path).to_string());
        }
    }

    if changed_paths.is_empty() {
        return "no path-level difference was identified".to_string();
    }

    let total = changed_paths.len();
    let shown = changed_paths
        .iter()
        .take(MAX_INVENTORY_DRIFT_PATHS)
        .map(|path| format!("{path:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let ellipsis = if total > MAX_INVENTORY_DRIFT_PATHS {
        ", ..."
    } else {
        ""
    };
    format!("{total} changed path(s): [{shown}{ellipsis}]")
}

fn validate_metadata(
    metadata: Vec<GuestInventoryMetadata>,
) -> Result<BTreeMap<String, GuestInventoryMetadata>, MigrationError> {
    let mut by_path = BTreeMap::new();
    for entry in metadata {
        validate_inventory_path(&entry.path)?;
        if entry.mode > 0o7777 {
            return invalid(format!(
                "guest inventory mode is out of range: {}",
                entry.path
            ));
        }
        if entry.hard_link_count == 0 {
            return invalid(format!(
                "guest inventory has an invalid hard-link count: {}",
                entry.path
            ));
        }
        match entry.file_type {
            'f' => validate_non_symlink_target(&entry)?,
            'd' => validate_non_symlink_target(&entry)?,
            'l' => validate_symlink_target(&entry)?,
            'p' | 's' | 'b' | 'c' => {
                validate_non_symlink_target(&entry)?;
                return invalid(format!(
                    "guest inventory rejects a special file: {}",
                    entry.path
                ));
            }
            _ => {
                return invalid(format!(
                    "guest inventory contains an unsupported file type: {}",
                    entry.path
                ));
            }
        }
        if by_path.contains_key(&entry.path) {
            return invalid(format!(
                "guest inventory contains a duplicate path: {}",
                entry.path
            ));
        }
        by_path.insert(entry.path.clone(), entry);
    }

    let root = by_path
        .get("/sandbox")
        .ok_or_else(|| MigrationError::Validation {
            message: "guest inventory is missing the /sandbox root".to_string(),
        })?;
    if root.file_type != 'd' {
        return invalid("guest inventory root is not a directory");
    }
    for entry in by_path.values() {
        if entry.file_type == 'd' && entry.device_id != root.device_id {
            return invalid(format!(
                "guest inventory rejects a nested directory mount point: {}",
                entry.path
            ));
        }
    }

    Ok(by_path)
}

fn validate_non_symlink_target(entry: &GuestInventoryMetadata) -> Result<(), MigrationError> {
    if entry.link_target.is_empty() {
        Ok(())
    } else {
        invalid(format!(
            "guest inventory has a target for a non-symlink: {}",
            entry.path
        ))
    }
}

fn validate_symlink_target(entry: &GuestInventoryMetadata) -> Result<(), MigrationError> {
    let target = entry.link_target.as_str();
    if target.is_empty() {
        return invalid(format!(
            "guest inventory symlink has an empty target: {}",
            entry.path
        ));
    }
    if target.len() > 4096 || target.contains('\\') || target.chars().any(char::is_control) {
        return invalid(format!(
            "guest inventory symlink target is unsafe: {}",
            entry.path
        ));
    }
    if entry.size != target.len() as u64 {
        return invalid(format!(
            "guest inventory symlink size does not match its target: {}",
            entry.path
        ));
    }
    Ok(())
}

fn validate_inventory_path(value: &str) -> Result<(), MigrationError> {
    if value.len() > 4096
        || value.contains('\\')
        || value.contains('\0')
        || value.chars().any(char::is_control)
        || (value != "/sandbox" && !value.starts_with("/sandbox/"))
        || (value != "/sandbox" && (value.ends_with('/') || value.contains("//")))
    {
        return invalid(format!("guest inventory path is unsafe: {value}"));
    }

    let path = Path::new(value);
    let mut components = path.components();
    if components.next() != Some(Component::RootDir)
        || components.next() != Some(Component::Normal("sandbox".as_ref()))
    {
        return invalid(format!("guest inventory path is outside /sandbox: {value}"));
    }
    if components.any(|component| !matches!(component, Component::Normal(_))) {
        return invalid(format!("guest inventory path is not normalized: {value}"));
    }

    Ok(())
}

fn validate_checksums(
    checksums: &[GuestChecksum],
    expected: &[GuestPath],
) -> Result<(), MigrationError> {
    let expected_paths = expected
        .iter()
        .map(|path| path.as_ref())
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for checksum in checksums {
        let path = GuestPath::try_from(checksum.path.clone())?;
        if !expected_paths.contains(path.as_ref()) {
            return invalid(format!(
                "guest checksum path was not requested: {}",
                checksum.path
            ));
        }
        if !seen.insert(checksum.path.clone()) {
            return invalid(format!(
                "guest checksum path is duplicated: {}",
                checksum.path
            ));
        }
    }
    if seen.len() != expected_paths.len() {
        return invalid("guest checksum output does not cover every requested file");
    }

    Ok(())
}

fn inventory_entries(
    pass: &InventoryPass,
    managed_paths: &BTreeSet<String>,
) -> Result<Vec<InventoryEntry>, MigrationError> {
    let checksums = pass
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let mut entries = Vec::new();
    for entry in &pass.metadata {
        if exclusion_reason(&entry.path, managed_paths).is_some() {
            continue;
        }
        match entry.file_type {
            'f' => {
                let path = GuestPath::try_from(entry.path.clone())?;
                let Some(sha256) = checksums.get(entry.path.as_str()) else {
                    return invalid(format!("eligible file has no checksum: {}", entry.path));
                };
                entries.push(InventoryEntry {
                    path,
                    kind: InventoryKind::File,
                    size: entry.size,
                    mode: format!("{:04o}", entry.mode),
                    link_target: None,
                    sha256: Some((*sha256).clone()),
                    classification: classify_path(entry.path.as_str()),
                });
            }
            'l' => {
                let path = GuestPath::try_from(entry.path.clone())?;
                entries.push(InventoryEntry {
                    path,
                    kind: InventoryKind::Symlink,
                    size: entry.size,
                    mode: format!("{:04o}", entry.mode),
                    link_target: Some(entry.link_target.clone()),
                    sha256: None,
                    classification: classify_path(entry.path.as_str()),
                });
            }
            _ => {}
        }
    }

    entries.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));
    Ok(entries)
}

fn excluded_entries(
    pass: &InventoryPass,
    managed_paths: &BTreeSet<String>,
) -> Result<Vec<ExcludedEntry>, MigrationError> {
    let mut excluded = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'f' && entry.file_type != 'l' {
            continue;
        }
        if let Some(reason) = exclusion_reason(&entry.path, managed_paths) {
            excluded.push(ExcludedEntry {
                path: GuestPath::try_from(entry.path.clone())?,
                reason,
            });
        }
    }
    excluded.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));

    Ok(excluded)
}

fn exclusion_reason(path: &str, managed_paths: &BTreeSet<String>) -> Option<ExclusionReason> {
    if managed_paths.contains(path) {
        return Some(ExclusionReason::ManifestManaged);
    }

    None
}

fn classify_path(path: &str) -> ContentClassification {
    let tool_cache_prefixes = [
        "/sandbox/.cache/",
        "/sandbox/.cargo/",
        "/sandbox/.local/share/mise/",
        "/sandbox/.local/share/claude/",
        "/sandbox/.codex/packages/",
        "/sandbox/.opencode/",
    ];
    let generated_state_prefixes = ["/sandbox/.local/state/", "/sandbox/.npm/_logs/"];
    let generated_state_names = [
        ".bash_history",
        ".lesshst",
        ".node_repl_history",
        ".python_history",
        ".viminfo",
        ".wget-hsts",
        ".zsh_history",
    ];
    let file_name = path.rsplit('/').next().unwrap_or_default();

    if tool_cache_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        ContentClassification::ToolCache
    } else if generated_state_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || generated_state_names.contains(&file_name)
    {
        ContentClassification::GeneratedState
    } else if path.strip_prefix("/sandbox/").is_some_and(|relative| {
        relative
            .split('/')
            .any(|component| component.starts_with('.'))
    }) {
        ContentClassification::Dotfile
    } else {
        ContentClassification::UserContent
    }
}

#[derive(Serialize)]
struct PlanHashInput<'a> {
    schema_version: u32,
    dry_run: bool,
    source_instance_id: &'a str,
    source_name: &'a str,
    target_instance_id: &'a str,
    target_name: &'a str,
    manifest_digest: &'a Digest,
    creation_plan_hash: Option<&'a Digest>,
    inventory: &'a [InventoryEntry],
    excluded: &'a [ExcludedEntry],
    collisions: &'a [MigrationCollision],
    commands: &'a [plan::PlanCommand],
}

fn canonical_plan_hash(input: PlanHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("plan hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}

#[derive(Serialize)]
struct MigrationPlanHashInput<'a> {
    schema_version: u32,
    read_only: bool,
    source_instance_id: &'a str,
    source_name: &'a str,
    target_instance_id: &'a str,
    target_name: &'a str,
    manifest_digest: &'a Digest,
    creation_plan_hash: Option<&'a Digest>,
    backup: &'a MigrationBackupPlan,
    target: &'a MigrationTargetPlan,
    collisions: &'a [ClassifiedMigrationCollision],
    commands: &'a [MigrationCommandTemplate],
    counts: &'a MigrationPlanCounts,
    backup_classifications: &'a ClassificationCounts,
    target_classifications: &'a ClassificationCounts,
    selected_restore_roots: &'a [GuestPath],
    commands_executed: u32,
    blocking: bool,
}

fn canonical_migration_plan_hash(input: MigrationPlanHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("migration plan hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}
