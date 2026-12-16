use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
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
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha256Digest, Sha256};
use toml::Value as TomlValue;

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
    CredentialShaped,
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

pub const BACKUP_SOURCE_ROOT: &str = "/sandbox";
const BACKUP_SCHEMA_VERSION: u32 = 1;
const BACKUP_ARCHIVE_NAME: &str = "backup.tar";
const BACKUP_MANIFEST_NAME: &str = "backup.json";
const BACKUP_QUIESCENCE_PASSES: u32 = 3;
const MAX_INVENTORY_DRIFT_PATHS: usize = 10;
const RUSTUP_PROXY_NAMES: &[&str] = &[
    "cargo",
    "cargo-clippy",
    "cargo-fmt",
    "cargo-miri",
    "clippy-driver",
    "rls",
    "rust-analyzer",
    "rust-gdb",
    "rust-gdbgui",
    "rust-lldb",
    "rustc",
    "rustdoc",
    "rustfmt",
];
const MISE_INSTALLS_ROOT: &str = "/sandbox/.local/share/mise/installs/";
const MISE_SHIMS_ROOT: &str = "/sandbox/.local/share/mise/shims/";
const MISE_TRACKED_CONFIGS_ROOT: &str = "/sandbox/.local/state/mise/tracked-configs/";
const CODEX_STANDALONE_ROOT: &str = "/sandbox/.codex/packages/standalone/";
const CLAUDE_VERSIONS_ROOT: &str = "/sandbox/.local/share/claude/versions/";
const REVIEWED_MISE_LAUNCHERS: &[&str] = &["/usr/local/bin/mise", "/usr/local/sbin/mise"];
const MAX_SYMLINK_CHAIN_DEPTH: usize = 64;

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
pub struct QuiescedBackup {
    pub manifest: QuiescedBackupManifest,
    pub archive_path: std::path::PathBuf,
    pub manifest_path: std::path::PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChecksummedMigrationPlan {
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
    pub collisions: Vec<ChecksummedMigrationCollision>,
    pub commands: Vec<ChecksummedMigrationCommand>,
    pub counts: MigrationPlanCounts,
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
    pub files: Vec<BackupFileRecord>,
    pub directories: Vec<BackupDirectoryRecord>,
    pub symlinks: Vec<BackupSymlinkRecord>,
    pub excluded: Vec<MigrationExclusion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationTargetPlan {
    pub inventory_passes: u32,
    pub records: Vec<TargetPlanRecord>,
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
    pub collisions: usize,
    pub commands: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum BackupPlanRecord {
    File(BackupFileRecord),
    Directory(BackupDirectoryRecord),
    Symlink(BackupSymlinkRecord),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum TargetPlanRecord {
    File(TargetFileRecord),
    Directory(TargetDirectoryRecord),
    Symlink(TargetSymlinkRecord),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetFileRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub sha256: Option<Digest>,
    pub classification: ContentClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetDirectoryRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TargetSymlinkRecord {
    pub path: GuestPath,
    pub size: u64,
    pub mode: String,
    pub target: String,
    pub classification: ContentClassification,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChecksummedMigrationCollision {
    pub path: GuestPath,
    pub source: BackupPlanRecord,
    pub target: TargetPlanRecord,
    pub blocking: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ChecksummedMigrationCommand {
    RestoreBackup {
        source_instance_id: String,
        target_instance_id: String,
        backup_sha256: Digest,
        archive_path: std::path::PathBuf,
        manifest_path: std::path::PathBuf,
    },
    VerifyMigration {
        source_instance_id: String,
        target_instance_id: String,
        backup_sha256: Digest,
        archive_path: std::path::PathBuf,
        manifest_path: std::path::PathBuf,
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

    let first_source_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
    let second_source_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
    if first_source_pass != second_source_pass {
        return invalid(format!(
            "foreign source inventory changed between the two required passes: {}",
            inventory_drift_summary(&first_source_pass, &second_source_pass)
        ));
    }

    let first_target_pass = read_inventory_pass(adapter, &target_instance_id, &rendered_plan)?;
    let second_target_pass = read_inventory_pass(adapter, &target_instance_id, &rendered_plan)?;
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

    let inventory = inventory_entries(&second_source_pass, &rendered_plan)?;
    let excluded = excluded_entries(&second_source_pass, &rendered_plan)?;
    let destination_inventory = inventory_entries(&second_target_pass, &rendered_plan)?;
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

pub fn checksummed_migration_plan(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &plan::HostConfig,
    home: &Path,
    source_instance_id: &str,
    accepted_backup_sha256: &Digest,
    adapter: &dyn OpenShellAdapter,
) -> Result<ChecksummedMigrationPlan, MigrationError> {
    validate_instance_id(source_instance_id)?;
    let rendered_plan = plan::render(repository_root, manifest, Role::Default, host_config)?;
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
    validate_backup_binding(
        &backup_manifest,
        source_instance_id,
        &target_instance_id,
        target_name,
        &rendered_plan.manifest_digest,
        target_state.plan_hash.as_ref(),
        accepted_backup_sha256,
    )?;

    let reviewed_mise_tools = reviewed_mise_tools(repository_root)?;
    let reviewed_mise_config_destination = reviewed_mise_config_destination(manifest)?;
    let first_target_pass = read_target_inventory_pass(
        adapter,
        &target_instance_id,
        &rendered_plan,
        &reviewed_mise_tools,
        &reviewed_mise_config_destination,
    )?;
    let second_target_pass = read_target_inventory_pass(
        adapter,
        &target_instance_id,
        &rendered_plan,
        &reviewed_mise_tools,
        &reviewed_mise_config_destination,
    )?;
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

    let target_records = target_plan_records(&second_target_pass, &rendered_plan)?;
    let target_excluded = migration_exclusions(
        &excluded_entries(&second_target_pass, &rendered_plan)?,
        ExclusionOrigin::Target,
    );
    let backup_excluded = migration_exclusions(&backup_manifest.excluded, ExclusionOrigin::Backup);
    let collisions = migration_collisions(&backup_manifest, &target_records);
    let commands = vec![
        ChecksummedMigrationCommand::RestoreBackup {
            source_instance_id: source_instance_id.to_string(),
            target_instance_id: target_instance_id.clone(),
            backup_sha256: backup_manifest.archive_sha256.clone(),
            archive_path: archive_path.clone(),
            manifest_path: manifest_path.clone(),
        },
        ChecksummedMigrationCommand::VerifyMigration {
            source_instance_id: source_instance_id.to_string(),
            target_instance_id: target_instance_id.clone(),
            backup_sha256: backup_manifest.archive_sha256.clone(),
            archive_path: archive_path.clone(),
            manifest_path: manifest_path.clone(),
        },
    ];
    let counts = MigrationPlanCounts {
        backup_files: backup_manifest.files.len(),
        backup_directories: backup_manifest.directories.len(),
        backup_symlinks: backup_manifest.symlinks.len(),
        backup_excluded: backup_manifest.excluded.len(),
        target_files: target_records
            .iter()
            .filter(|record| matches!(record, TargetPlanRecord::File(_)))
            .count(),
        target_directories: target_records
            .iter()
            .filter(|record| matches!(record, TargetPlanRecord::Directory(_)))
            .count(),
        target_symlinks: target_records
            .iter()
            .filter(|record| matches!(record, TargetPlanRecord::Symlink(_)))
            .count(),
        target_excluded: target_excluded.len(),
        collisions: collisions.len(),
        commands: commands.len(),
    };
    let backup_plan = MigrationBackupPlan {
        archive_path,
        manifest_path,
        backup_id: backup_manifest.backup_id.clone(),
        archive_sha256: backup_manifest.archive_sha256.clone(),
        archive_size: backup_manifest.archive_size,
        backup_hash: backup_manifest.backup_hash.clone(),
        files: backup_manifest.files.clone(),
        directories: backup_manifest.directories.clone(),
        symlinks: backup_manifest.symlinks.clone(),
        excluded: backup_excluded,
    };
    let target_plan = MigrationTargetPlan {
        inventory_passes: 2,
        records: target_records,
        excluded: target_excluded,
    };
    let blocking = !collisions.is_empty();
    let plan_hash = canonical_migration_plan_hash(MigrationPlanHashInput {
        schema_version: 2,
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
        commands: &commands,
        counts: &counts,
        commands_executed: 0,
        blocking,
    });

    Ok(ChecksummedMigrationPlan {
        schema_version: 2,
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

    let first_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
    let second_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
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
    let managed_exclusions = managed_exclusions(&second_pass, &rendered_plan)?;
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

    let third_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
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
    let files = backup_file_records(&third_pass, &rendered_plan)?;
    let directories = backup_directory_records(&third_pass)?;
    let excluded = excluded_entries(&third_pass, &rendered_plan)?;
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

pub fn verify_backup(
    archive_path: &Path,
    manifest_path: &Path,
) -> Result<QuiescedBackupManifest, MigrationError> {
    let manifest = read_backup_manifest(manifest_path)?;
    verify_backup_file(archive_path, &manifest)?;
    Ok(manifest)
}

impl ChecksummedMigrationCommand {
    pub fn argv(&self) -> Vec<String> {
        match self {
            Self::RestoreBackup {
                source_instance_id,
                backup_sha256,
                ..
            } => vec![
                "ods".to_string(),
                "t1".to_string(),
                "migration-restore".to_string(),
                "--instance".to_string(),
                source_instance_id.clone(),
                "--backup-sha256".to_string(),
                backup_sha256.to_string(),
            ],
            Self::VerifyMigration {
                target_instance_id,
                backup_sha256,
                ..
            } => vec![
                "ods".to_string(),
                "t1".to_string(),
                "migration-verify".to_string(),
                "--instance".to_string(),
                target_instance_id.clone(),
                "--backup-sha256".to_string(),
                backup_sha256.to_string(),
            ],
        }
    }
}

impl ChecksummedMigrationPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 checksummed migration plan\n");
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
            "  Target inventory passes: {}\n",
            self.target.inventory_passes
        ));
        output.push_str(&format!("  Collisions: {}\n", self.counts.collisions));
        output.push_str(&format!("  Planned commands: {}\n", self.counts.commands));
        output.push_str("Exclusions:\n");
        for exclusion in self
            .backup
            .excluded
            .iter()
            .chain(self.target.excluded.iter())
        {
            output.push_str(&format!(
                "  {:?} {:?} {:?}\n",
                exclusion.origin, exclusion.path, exclusion.reason
            ));
        }
        output.push_str("Target symlinks:\n");
        for record in self
            .target
            .records
            .iter()
            .filter_map(|record| match record {
                TargetPlanRecord::Symlink(record) => Some(record),
                _ => None,
            })
        {
            output.push_str(&format!(
                "  {} -> {} [size={}, mode={}]\n",
                record.path.as_ref(),
                record.target,
                record.size,
                record.mode
            ));
        }
        output.push_str("Collisions:\n");
        for collision in &self.collisions {
            output.push_str(&format!("  {} (blocking)\n", collision.path.as_ref()));
        }
        output.push_str("Commands:\n");
        for (index, command) in self.commands.iter().enumerate() {
            let argv = serde_json::to_string(&command.argv()).expect("argv is serializable");
            output.push_str(&format!("{}. argv: {}\n", index + 1, argv));
        }
        output.push_str(&format!("Commands executed: {}\n", self.commands_executed));
        output.push_str(&format!(
            "Collision status: {}\n",
            if self.blocking { "blocking" } else { "none" }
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
    target_instance_id: &str,
    target_name: &str,
    manifest_digest: &Digest,
    creation_plan_hash: Option<&Digest>,
    accepted_backup_sha256: &Digest,
) -> Result<(), MigrationError> {
    if backup_manifest.source_instance_id != source_instance_id
        || backup_manifest.target_instance_id != target_instance_id
        || backup_manifest.target_name != target_name
        || backup_manifest.manifest_digest != *manifest_digest
        || backup_manifest.creation_plan_hash.as_ref() != creation_plan_hash
        || backup_manifest.archive_sha256 != *accepted_backup_sha256
    {
        return invalid(
            "accepted backup does not match the exact source, managed target, and profile",
        );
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

fn set_mode(path: &Path, mode: u32) -> Result<(), MigrationError> {
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    Ok(())
}

fn permission_mode(path: &Path) -> Result<u32, MigrationError> {
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

fn managed_exclusions(
    pass: &InventoryPass,
    rendered_plan: &plan::Plan,
) -> Result<Vec<GuestPath>, MigrationError> {
    pass.metadata
        .iter()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| {
            matches!(
                exclusion_reason(&entry.path, rendered_plan),
                Some(ExclusionReason::ManifestManaged)
            )
        })
        .map(|entry| GuestPath::try_from(entry.path.clone()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(MigrationError::from)
}

fn backup_file_records(
    pass: &InventoryPass,
    rendered_plan: &plan::Plan,
) -> Result<Vec<BackupFileRecord>, MigrationError> {
    let checksums = pass
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let mut files = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'f' || exclusion_reason(&entry.path, rendered_plan).is_some() {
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
    rendered_plan: &plan::Plan,
) -> Result<InventoryPass, MigrationError> {
    let metadata = adapter.read_guest_inventory_metadata(instance_id)?;
    let metadata = validate_metadata(metadata)?;
    let managed_exclusions = metadata
        .values()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| {
            matches!(
                exclusion_reason(&entry.path, rendered_plan),
                Some(ExclusionReason::ManifestManaged)
            )
        })
        .map(|entry| GuestPath::try_from(entry.path.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let eligible_paths = metadata
        .values()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| exclusion_reason(&entry.path, rendered_plan).is_none())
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

fn read_target_inventory_pass(
    adapter: &dyn OpenShellAdapter,
    target_instance_id: &str,
    rendered_plan: &plan::Plan,
    reviewed_mise_tools: &BTreeSet<String>,
    reviewed_mise_config_destination: &GuestPath,
) -> Result<InventoryPass, MigrationError> {
    let pass = read_inventory_pass(adapter, target_instance_id, rendered_plan)?;
    validate_target_symlinks(&pass, reviewed_mise_tools, reviewed_mise_config_destination)?;

    Ok(pass)
}

fn validate_target_symlinks(
    pass: &InventoryPass,
    reviewed_mise_tools: &BTreeSet<String>,
    reviewed_mise_config_destination: &GuestPath,
) -> Result<(), MigrationError> {
    let metadata_by_path = pass
        .metadata
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect::<BTreeMap<_, _>>();
    for entry in pass.metadata.iter().filter(|entry| entry.file_type == 'l') {
        validate_symlink_target(entry)?;
        if is_reviewed_mise_shim(entry) {
            continue;
        }
        let allowed_target_roots =
            reviewed_target_roots(entry, reviewed_mise_tools, reviewed_mise_config_destination)?;
        let resolved_target_file_type =
            resolve_inventory_target(entry, &metadata_by_path, &allowed_target_roots)?;
        if is_rustup_proxy(entry) && entry.link_target != "rustup" {
            return invalid(format!(
                "managed target Rustup proxy has an unexpected target: {} -> {}",
                entry.path, entry.link_target
            ));
        }
        if resolved_target_file_type != 'f' && resolved_target_file_type != 'd' {
            return invalid(format!(
                "managed target symlink resolves to a special file: {} -> {}",
                entry.path, entry.link_target
            ));
        }
    }

    Ok(())
}

fn reviewed_mise_tools(repository_root: &Path) -> Result<BTreeSet<String>, MigrationError> {
    let config_path = repository_root.join("guest/mise/config.toml");
    let metadata = fs::symlink_metadata(&config_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid("reviewed Mise configuration must be a regular file, not a symlink");
    }
    let contents = fs::read_to_string(&config_path)?;
    let configuration: BTreeMap<String, TomlValue> = toml::from_str(&contents)?;
    let tools = configuration
        .get("tools")
        .and_then(TomlValue::as_table)
        .ok_or_else(|| MigrationError::Validation {
            message: "reviewed Mise configuration has no tools table".to_string(),
        })?;
    let mut reviewed_tools = BTreeSet::new();
    for tool in tools.keys() {
        if !is_safe_mise_tool_name(tool) {
            return invalid(format!("reviewed Mise tool name is unsafe: {tool}"));
        }
        reviewed_tools.insert(tool.clone());
    }
    if reviewed_tools.is_empty() {
        return invalid("reviewed Mise configuration has no tools");
    }

    Ok(reviewed_tools)
}

fn reviewed_mise_config_destination(manifest: &Manifest) -> Result<GuestPath, MigrationError> {
    manifest
        .guest_files
        .iter()
        .find(|guest_file| guest_file.source.as_str() == "repo://guest/mise/config.toml")
        .map(|guest_file| guest_file.destination.clone())
        .ok_or_else(|| MigrationError::Validation {
            message: "reviewed manifest is missing the Mise configuration".to_string(),
        })
}

fn is_safe_mise_tool_name(tool: &str) -> bool {
    !tool.is_empty()
        && tool.len() <= 128
        && tool.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | '+')
        })
}

fn is_reviewed_mise_shim(entry: &GuestInventoryMetadata) -> bool {
    let Some(relative) = entry.path.strip_prefix(MISE_SHIMS_ROOT) else {
        return false;
    };
    !relative.is_empty()
        && !relative.contains('/')
        && REVIEWED_MISE_LAUNCHERS.contains(&entry.link_target.as_str())
}

fn is_rustup_proxy(entry: &GuestInventoryMetadata) -> bool {
    entry
        .path
        .strip_prefix("/sandbox/.cargo/bin/")
        .is_some_and(|name| RUSTUP_PROXY_NAMES.contains(&name))
}

fn reviewed_target_roots(
    entry: &GuestInventoryMetadata,
    reviewed_mise_tools: &BTreeSet<String>,
    reviewed_mise_config_destination: &GuestPath,
) -> Result<Vec<String>, MigrationError> {
    if is_rustup_proxy(entry) {
        return Ok(vec!["/sandbox/.cargo/bin/".to_string()]);
    }

    if let Some(relative) = entry.path.strip_prefix(MISE_INSTALLS_ROOT) {
        let mut components = relative.split('/');
        let Some(tool) = components.next() else {
            return invalid(format!(
                "managed target Mise symlink has no tool: {}",
                entry.path
            ));
        };
        if components.next().is_none() || !reviewed_mise_tools.contains(tool) {
            return invalid(format!(
                "managed target Mise symlink is outside the reviewed tool set: {}",
                entry.path
            ));
        }
        let component_count = relative.split('/').count();
        if tool == "rust" && entry.link_target == "/sandbox/.cargo/bin" && component_count == 2 {
            return Ok(vec!["/sandbox/.cargo/bin/".to_string()]);
        }
        let tool_root = format!("{MISE_INSTALLS_ROOT}{tool}/");
        if tool == "rust" {
            return Ok(vec![tool_root, "/sandbox/.cargo/bin/".to_string()]);
        }
        return Ok(vec![tool_root]);
    }

    if let Some(relative) = entry.path.strip_prefix(MISE_TRACKED_CONFIGS_ROOT) {
        if relative.is_empty()
            || relative.contains('/')
            || entry.link_target != reviewed_mise_config_destination.as_ref()
        {
            return invalid(format!(
                "managed target Mise tracked-config link has an unexpected path or target: {} -> {}",
                entry.path, entry.link_target
            ));
        }
        return Ok(vec![reviewed_mise_config_destination.as_ref().to_string()]);
    }

    if entry.path.starts_with(CODEX_STANDALONE_ROOT)
        || (entry.path == "/sandbox/.local/bin/codex"
            && entry
                .link_target
                .starts_with("/sandbox/.codex/packages/standalone/"))
    {
        return Ok(vec![CODEX_STANDALONE_ROOT.to_string()]);
    }
    if entry.path == "/sandbox/.local/bin/claude"
        && entry
            .link_target
            .starts_with("/sandbox/.local/share/claude/versions/")
    {
        return Ok(vec![CLAUDE_VERSIONS_ROOT.to_string()]);
    }

    invalid(format!(
        "managed target symlink is not on the reviewed toolchain allowlist: {} -> {}",
        entry.path, entry.link_target
    ))
}

fn resolve_inventory_target<'a>(
    entry: &GuestInventoryMetadata,
    metadata_by_path: &BTreeMap<&'a str, &'a GuestInventoryMetadata>,
    allowed_target_roots: &[String],
) -> Result<char, MigrationError> {
    let mut current = resolve_symlink_target(entry)?;
    let mut seen = BTreeSet::<String>::new();
    for _ in 0..MAX_SYMLINK_CHAIN_DEPTH {
        let Some(current_path) = current.to_str() else {
            return invalid(format!(
                "managed target symlink target is unsafe: {} -> {}",
                entry.path, entry.link_target
            ));
        };
        if !seen.insert(current_path.to_string()) {
            return invalid(format!(
                "managed target symlink chain contains a cycle: {} -> {}",
                entry.path, entry.link_target
            ));
        }
        if current != Path::new("/sandbox") && !current.starts_with("/sandbox/") {
            return invalid(format!(
                "managed target symlink target is external: {} -> {}",
                entry.path, entry.link_target
            ));
        }
        let Some((inventory_path, target_entry)) =
            deepest_inventory_entry(current_path, metadata_by_path)
        else {
            return invalid(format!(
                "managed target symlink target is missing from the complete inventory: {} -> {}",
                entry.path, entry.link_target
            ));
        };
        let remainder = current_path
            .strip_prefix(inventory_path)
            .unwrap_or_default();
        match target_entry.file_type {
            'f' => {
                if !remainder.is_empty() {
                    return invalid(format!(
                        "managed target symlink path traverses a regular file: {} -> {}",
                        entry.path, entry.link_target
                    ));
                }
                if !allowed_target_roots
                    .iter()
                    .any(|root| current.starts_with(root.as_str()))
                {
                    return invalid(format!(
                        "managed target symlink resolves outside its reviewed toolchain root: {} -> {}",
                        entry.path, entry.link_target
                    ));
                }
                return Ok(target_entry.file_type);
            }
            'd' => {
                if !remainder.is_empty() {
                    return invalid(format!(
                        "managed target symlink target is missing from the complete inventory: {} -> {}",
                        entry.path, entry.link_target
                    ));
                }
                if !allowed_target_roots
                    .iter()
                    .any(|root| current.starts_with(root.as_str()))
                {
                    return invalid(format!(
                        "managed target symlink resolves outside its reviewed toolchain root: {} -> {}",
                        entry.path, entry.link_target
                    ));
                }
                return Ok(target_entry.file_type);
            }
            'l' => {
                let resolved_prefix =
                    resolve_symlink_target_for_path(inventory_path, &target_entry.link_target)?;
                current = if remainder.is_empty() {
                    resolved_prefix
                } else {
                    resolved_prefix.join(remainder.trim_start_matches('/'))
                };
            }
            _ => {
                return invalid(format!(
                    "managed target symlink resolves to a special file: {} -> {}",
                    entry.path, entry.link_target
                ));
            }
        }
    }

    invalid(format!(
        "managed target symlink chain exceeds the reviewed depth: {} -> {}",
        entry.path, entry.link_target
    ))
}

fn deepest_inventory_entry<'a>(
    path: &str,
    metadata_by_path: &BTreeMap<&'a str, &'a GuestInventoryMetadata>,
) -> Option<(&'a str, &'a GuestInventoryMetadata)> {
    let mut current = Path::new(path);
    loop {
        if let Some((inventory_path, entry)) =
            metadata_by_path.get_key_value(current.to_str().unwrap_or_default())
        {
            return Some((inventory_path, entry));
        }
        if current == Path::new("/") {
            return None;
        }
        current = current.parent()?;
    }
}

fn resolve_symlink_target(entry: &GuestInventoryMetadata) -> Result<PathBuf, MigrationError> {
    resolve_symlink_target_for_path(&entry.path, &entry.link_target)
}

fn resolve_symlink_target_for_path(
    path: &str,
    link_target: &str,
) -> Result<PathBuf, MigrationError> {
    let target = Path::new(link_target);
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        Path::new(path)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    };
    let mut normalized = PathBuf::from("/");
    for component in joined.components() {
        match component {
            Component::RootDir => normalized = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Prefix(_) | Component::Normal(_) => normalized.push(component),
        }
    }
    if normalized.as_os_str().is_empty() {
        return invalid(format!(
            "managed target symlink target is unsafe: {path} -> {link_target}"
        ));
    }

    Ok(normalized)
}

fn target_plan_records(
    pass: &InventoryPass,
    rendered_plan: &plan::Plan,
) -> Result<Vec<TargetPlanRecord>, MigrationError> {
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
        match entry.file_type {
            'f' => {
                let sha256 = if exclusion_reason(&entry.path, rendered_plan).is_some() {
                    None
                } else {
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
                };
                records.push(TargetPlanRecord::File(TargetFileRecord {
                    path,
                    size: entry.size,
                    mode: format!("{:04o}", entry.mode),
                    sha256,
                    classification: classify_path(entry.path.as_str()),
                }));
            }
            'd' => records.push(TargetPlanRecord::Directory(TargetDirectoryRecord {
                path,
                size: entry.size,
                mode: format!("{:04o}", entry.mode),
            })),
            'l' => records.push(TargetPlanRecord::Symlink(TargetSymlinkRecord {
                path,
                size: entry.size,
                mode: format!("{:04o}", entry.mode),
                target: entry.link_target.clone(),
                classification: classify_path(entry.path.as_str()),
            })),
            _ => {}
        }
    }
    records.sort_by(|left, right| target_record_path(left).cmp(target_record_path(right)));

    Ok(records)
}

fn target_record_path(record: &TargetPlanRecord) -> &str {
    match record {
        TargetPlanRecord::File(record) => record.path.as_ref(),
        TargetPlanRecord::Directory(record) => record.path.as_ref(),
        TargetPlanRecord::Symlink(record) => record.path.as_ref(),
    }
}

fn migration_exclusions(
    excluded: &[ExcludedEntry],
    origin: ExclusionOrigin,
) -> Vec<MigrationExclusion> {
    excluded
        .iter()
        .map(|entry| MigrationExclusion {
            origin,
            path: entry.path.clone(),
            reason: entry.reason,
        })
        .collect()
}

fn migration_collisions(
    backup_manifest: &QuiescedBackupManifest,
    target_records: &[TargetPlanRecord],
) -> Vec<ChecksummedMigrationCollision> {
    let target_by_path = target_records
        .iter()
        .map(|record| (target_record_path(record), record))
        .collect::<BTreeMap<_, _>>();
    let mut collisions = Vec::new();
    for source in backup_plan_records(backup_manifest) {
        let source_path = backup_record_path(&source);
        let Some(target) = target_by_path.get(source_path) else {
            continue;
        };
        if matches!(source, BackupPlanRecord::Directory(_))
            && matches!(target, TargetPlanRecord::Directory(_))
        {
            continue;
        }
        if let (BackupPlanRecord::Symlink(source_link), TargetPlanRecord::Symlink(target_link)) =
            (&source, target)
        {
            if source_link.path == target_link.path
                && source_link.size == target_link.size
                && source_link.mode == target_link.mode
                && source_link.target == target_link.target
            {
                continue;
            }
        }
        collisions.push(ChecksummedMigrationCollision {
            path: GuestPath::try_from(source_path.to_string()).expect("backup paths are validated"),
            source,
            target: (*target).clone(),
            blocking: true,
        });
    }
    collisions.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));

    collisions
}

fn backup_plan_records(
    backup_manifest: &QuiescedBackupManifest,
) -> impl Iterator<Item = BackupPlanRecord> + '_ {
    backup_manifest
        .files
        .iter()
        .cloned()
        .map(BackupPlanRecord::File)
        .chain(
            backup_manifest
                .directories
                .iter()
                .cloned()
                .map(BackupPlanRecord::Directory),
        )
        .chain(
            backup_manifest
                .symlinks
                .iter()
                .cloned()
                .map(BackupPlanRecord::Symlink),
        )
}

fn backup_record_path(record: &BackupPlanRecord) -> &str {
    match record {
        BackupPlanRecord::File(record) => record.path.as_ref(),
        BackupPlanRecord::Directory(record) => record.path.as_ref(),
        BackupPlanRecord::Symlink(record) => record.path.as_ref(),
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
    rendered_plan: &plan::Plan,
) -> Result<Vec<InventoryEntry>, MigrationError> {
    let checksums = pass
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let mut entries = Vec::new();
    for entry in &pass.metadata {
        if exclusion_reason(&entry.path, rendered_plan).is_some() {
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
    rendered_plan: &plan::Plan,
) -> Result<Vec<ExcludedEntry>, MigrationError> {
    let mut excluded = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'f' && entry.file_type != 'l' {
            continue;
        }
        if let Some(reason) = exclusion_reason(&entry.path, rendered_plan) {
            excluded.push(ExcludedEntry {
                path: GuestPath::try_from(entry.path.clone())?,
                reason,
            });
        }
    }
    excluded.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));

    Ok(excluded)
}

fn exclusion_reason(path: &str, rendered_plan: &plan::Plan) -> Option<ExclusionReason> {
    if is_credential_shaped(path) {
        return Some(ExclusionReason::CredentialShaped);
    }

    let managed = rendered_plan
        .commands
        .iter()
        .filter_map(|command| match command {
            plan::PlanCommand::UploadGuestFile { destination, .. }
            | plan::PlanCommand::UploadRenderedFile { destination, .. } => {
                Some(destination.as_ref().to_string())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if managed.contains(path) {
        return Some(ExclusionReason::ManifestManaged);
    }

    None
}

fn is_credential_shaped(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or_default();
    let components = lower.split('/').collect::<Vec<_>>();
    let credential_directories = [
        ".ssh", ".gnupg", ".aws", ".azure", ".gcloud", ".docker", ".kube",
    ];
    if components
        .iter()
        .any(|component| credential_directories.contains(component))
    {
        return true;
    }

    let credential_file_names = [
        ".env",
        ".git-credentials",
        ".llm.env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "auth.json",
        "credentials",
        "credentials.json",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
        "token.json",
        "token.txt",
    ];
    let credential_extensions = [".pem", ".key", ".p12", ".pfx", ".der", ".crt", ".cer"];
    if credential_file_names.contains(&file_name)
        || credential_extensions
            .iter()
            .any(|extension| file_name.ends_with(extension))
        || file_name.starts_with(".env.")
    {
        return true;
    }

    lower.split(&['/', '-', '_', '.', ' ']).any(|component| {
        matches!(
            component,
            "token"
                | "tokens"
                | "secret"
                | "secrets"
                | "credential"
                | "credentials"
                | "password"
                | "apikey"
                | "api_key"
        )
    })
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
    collisions: &'a [ChecksummedMigrationCollision],
    commands: &'a [ChecksummedMigrationCommand],
    counts: &'a MigrationPlanCounts,
    commands_executed: u32,
    blocking: bool,
}

fn canonical_migration_plan_hash(input: MigrationPlanHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("migration plan hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}
