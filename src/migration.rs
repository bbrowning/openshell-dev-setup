use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
};

use crate::{
    host_state::TransactionPhase,
    manifest::{Digest, GuestPath},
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
    Status(#[from] crate::status::StatusError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("tier1 migration is invalid: {message}")]
    Validation { message: String },
    #[error("tier1 source backup is invalid: {message}")]
    BackupValidation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, MigrationError> {
    Err(MigrationError::Validation {
        message: message.into(),
    })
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
const SOURCE_BACKUP_SCHEMA_VERSION: u32 = 4;
const BACKUP_ARCHIVE_NAME: &str = "backup.tar";
const BACKUP_MANIFEST_NAME: &str = "backup.json";
const SOURCE_INVENTORY_NAME: &str = "inventory.bin";
const SOURCE_CHECKSUMS_NAME: &str = "checksums.bin";
const SOURCE_REVIEW_SCHEMA_VERSION: u32 = 2;
const SOURCE_REVIEW_NAME: &str = "review.jsonl";
const BACKUP_QUIESCENCE_PASSES: u32 = 3;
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
    pub target_manifest_digest: Option<Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_catalog_digest: Option<Digest>,
    pub target_template_digest: Digest,
    pub target_creation_plan_hash: Option<Digest>,
    pub review: Vec<RestoreReviewEntry>,
    pub review_path: PathBuf,
    pub pinned_identical: usize,
    pub plan_hash: Digest,
    #[serde(skip)]
    pub preflight_heading: &'static str,
    #[serde(skip)]
    pub restore_command: &'static str,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    target_manifest_digest: Option<&'a Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_catalog_digest: Option<&'a Digest>,
    target_template_digest: &'a Digest,
    target_creation_plan_hash: Option<&'a Digest>,
    collisions: &'a [String],
}

pub fn source_backup(
    home: &Path,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<SourceBackup, MigrationError> {
    source_backup_for_root(home, BackupRoot::LegacyTier1, source_instance_id, adapter)
        .map_err(as_backup_validation)
}

pub(crate) fn source_backup_for_root(
    home: &Path,
    root: BackupRoot,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<SourceBackup, MigrationError> {
    source_backup_inner(home, root, source_instance_id, adapter).map_err(as_backup_validation)
}

fn source_backup_inner(
    home: &Path,
    root: BackupRoot,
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

    let backup_root = ensure_backup_root(home, root)?;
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
    Ok(preflight_view(&plan))
}

pub(crate) fn preflight_view(plan: &RestorePlan) -> RestorePreflightPlan {
    RestorePreflightPlan {
        schema_version: plan.schema_version,
        backup_id: plan.backup_id.clone(),
        backup_hash: plan.backup_hash.clone(),
        archive_sha256: plan.archive_sha256.clone(),
        source_instance_id: plan.source_instance_id.clone(),
        source_name: plan.source_name.clone(),
        target_managed_id: plan.target_managed_id.clone(),
        target_name: plan.target_name.clone(),
        target_gateway_name: plan.target_gateway_name.clone(),
        target_instance_id: plan.target_instance_id.clone(),
        target_manifest_digest: plan.target_manifest_digest.clone(),
        target_catalog_digest: plan.target_catalog_digest.clone(),
        target_template_digest: plan.target_template_digest.clone(),
        target_creation_plan_hash: plan.target_creation_plan_hash.clone(),
        review: plan.review.clone(),
        review_path: plan.review_path.clone(),
        pinned_identical: plan.pinned_identical,
        plan_hash: plan.plan_hash.clone(),
        preflight_heading: plan.preflight_heading,
        restore_command: plan.restore_command,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackupRoot {
    /// Legacy fixed tier1 backup root; `ods t1` keeps it until the
    /// legacy-removal milestone.
    LegacyTier1,
    /// The generic backup root used by the catalog/sandbox surface.
    Current,
}

impl BackupRoot {
    fn components(self) -> &'static [&'static str] {
        match self {
            Self::LegacyTier1 => &[".local", "state", "ods", "backups", "tier1"],
            Self::Current => &[".local", "state", "ods", "backups"],
        }
    }

    fn root_error(self) -> &'static str {
        match self {
            Self::LegacyTier1 => "the fixed tier1 backup root must use mode 0700",
            Self::Current => "the ods backup root must use mode 0700",
        }
    }

    fn dir_error(self, display: &std::path::Path) -> String {
        let display = display.display();
        match self {
            Self::LegacyTier1 => {
                format!("fixed backup path '{display}' must be a directory, not a symlink")
            }
            Self::Current => {
                format!("backup path '{display}' must be a directory, not a symlink")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestoreTargetKind {
    Tier1,
    Sandbox,
}

impl RestoreTargetKind {
    fn backup_root(self) -> BackupRoot {
        match self {
            Self::Tier1 => BackupRoot::LegacyTier1,
            Self::Sandbox => BackupRoot::Current,
        }
    }
}

/// A digest-pinned restore target, resolved from host state by the caller.
/// Names never authorize the restore; the exact managed record and the
/// digests it pins do.
pub(crate) struct RestorePlanTarget {
    pub managed_id: String,
    pub name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub transaction_phase: TransactionPhase,
    pub creation_plan_hash: Option<Digest>,
    pub template_digest: Digest,
    pub manifest_digest: Option<Digest>,
    pub catalog_digest: Option<Digest>,
    pub managed_digests: BTreeMap<String, Digest>,
    pub kind: RestoreTargetKind,
    pub preflight_heading: &'static str,
    pub restore_command: &'static str,
}

pub(crate) fn restore_plan(
    repository_root: &Path,
    home: &Path,
    backup_id: &str,
    target_name: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<RestorePlan, MigrationError> {
    validate_backup_id(backup_id)?;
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
    let managed_digests = managed_guest_digests(&templates.guest_adapter, &templates.guest_files);
    restore_plan_for(
        home,
        backup_id,
        adapter,
        RestorePlanTarget {
            managed_id: target.managed_id,
            name: target.name,
            gateway_name: target.gateway_name,
            instance_id: target.instance_id,
            transaction_phase: target.transaction_phase,
            creation_plan_hash: target.plan_hash,
            template_digest: target.template_digest,
            manifest_digest: Some(manifest_digest),
            catalog_digest: None,
            managed_digests,
            kind: RestoreTargetKind::Tier1,
            preflight_heading: "ods tier1 preflight",
            restore_command: "ods t1 restore",
        },
    )
}

pub(crate) fn restore_plan_for(
    home: &Path,
    backup_id: &str,
    adapter: &dyn OpenShellAdapter,
    target: RestorePlanTarget,
) -> Result<RestorePlan, MigrationError> {
    validate_backup_id(backup_id)?;
    let backup_root = ensure_backup_root(home, target.kind.backup_root())?;
    let backup_directory = backup_root.join(backup_id);
    let archive_path = backup_directory.join(BACKUP_ARCHIVE_NAME);
    let manifest_path = backup_directory.join(BACKUP_MANIFEST_NAME);
    // Read and validate only the small manifest up front; defer archive
    // verification until after the inexpensive target and identity checks so
    // an unusable invocation fails fast instead of re-hashing the archive.
    let manifest = read_source_backup_manifest(&manifest_path).map_err(as_backup_validation)?;
    let backup_manifest = manifest.clone();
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

    let managed_digests = target.managed_digests;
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
        target_manifest_digest: target.manifest_digest.as_ref(),
        target_catalog_digest: target.catalog_digest.as_ref(),
        target_template_digest: &target.template_digest,
        target_creation_plan_hash: target.creation_plan_hash.as_ref(),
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
        target_catalog_digest: target.catalog_digest,
        target_template_digest: target.template_digest,
        target_creation_plan_hash: target.creation_plan_hash,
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
        target_kind: target.kind,
        preflight_heading: target.preflight_heading,
        restore_command: target.restore_command,
    })
}

impl RestorePreflightPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from(self.preflight_heading);
        output.push('\n');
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
        if let Some(manifest_digest) = &self.target_manifest_digest {
            output.push_str(&format!("Target manifest digest: {manifest_digest}\n"));
        }
        if let Some(catalog_digest) = &self.target_catalog_digest {
            output.push_str(&format!("Target catalog digest: {catalog_digest}\n"));
        }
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
            &format!(
                "Next action: collisions preserve the managed target; accept the plan hash and run '{} --backup <backup-id> --target-name <name> --plan-hash <plan-hash>'.\n",
                self.restore_command
            ),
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
    pub target_manifest_digest: Option<Digest>,
    pub target_catalog_digest: Option<Digest>,
    pub target_template_digest: Digest,
    pub target_creation_plan_hash: Option<Digest>,
    pub target_kind: RestoreTargetKind,
    pub preflight_heading: &'static str,
    pub restore_command: &'static str,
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

struct RestoreTargetIdentity {
    name: String,
    gateway_name: String,
    instance_id: String,
    transaction_phase: TransactionPhase,
}

fn read_restore_target(
    home: &Path,
    plan: &RestorePlan,
) -> Result<RestoreTargetIdentity, MigrationError> {
    match plan.target_kind {
        RestoreTargetKind::Tier1 => {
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
            Ok(RestoreTargetIdentity {
                name: target.name.clone(),
                gateway_name: target.gateway_name.clone(),
                instance_id: target.instance_id.clone(),
                transaction_phase: target.transaction_phase,
            })
        }
        RestoreTargetKind::Sandbox => {
            let state = crate::sandbox::SandboxStateStore::for_home(home)
                .read()
                .map_err(|error| MigrationError::Validation {
                    message: error.to_string(),
                })?
                .unwrap_or_else(crate::sandbox::SandboxState::empty);
            let target = state
                .sandboxes
                .iter()
                .find(|candidate| candidate.managed_id == plan.target_managed_id)
                .ok_or_else(|| MigrationError::Validation {
                    message: format!(
                        "the managed restore target '{}' is no longer present in the sandbox state",
                        plan.target_managed_id
                    ),
                })?;
            Ok(RestoreTargetIdentity {
                name: target.name.clone(),
                gateway_name: target.gateway_name.clone(),
                instance_id: target.instance_id.clone(),
                transaction_phase: target.transaction_phase,
            })
        }
    }
}

pub(crate) fn restore_apply(
    home: &Path,
    plan: &RestorePlan,
    adapter: &dyn OpenShellAdapter,
) -> Result<RestoreCounts, MigrationError> {
    // Revalidate the exact managed target record and the gateway identity
    // before any write; the logical name alone never authorizes a mutation.
    let target = read_restore_target(home, plan)?;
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

fn ensure_backup_root(home: &Path, root: BackupRoot) -> Result<std::path::PathBuf, MigrationError> {
    let home_metadata = fs::symlink_metadata(home)?;
    if home_metadata.file_type().is_symlink() || !home_metadata.is_dir() {
        return invalid("HOME must be a directory, not a symlink");
    }

    let mut current = home.to_path_buf();
    for component in root.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                set_mode(&current, 0o700)?;
            }
            Err(error) => return Err(error.into()),
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return invalid(root.dir_error(&current));
                }
            }
        }
    }
    if permission_mode(&current)? != 0o700 {
        return invalid(root.root_error());
    }

    Ok(current)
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

pub(crate) fn managed_guest_digests(
    guest_adapter: &crate::manifest::GuestFile,
    guest_files: &[crate::manifest::GuestFile],
) -> BTreeMap<String, Digest> {
    let mut digests = BTreeMap::new();
    digests.insert(
        guest_adapter.destination.as_ref().to_string(),
        guest_adapter.hash.clone(),
    );
    for guest_file in guest_files {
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

pub(crate) fn validate_backup_id(value: &str) -> Result<(), MigrationError> {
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
