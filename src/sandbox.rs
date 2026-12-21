use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha256Digest, Sha256};

use crate::catalog::{CatalogError, CatalogManifest};
use crate::execution::{ExecutionContext, ExecutionError, ExecutionOutcome, PlanExecutor};
use crate::host_state::{
    ApprovedRequest, BackupMetadata, HostStateError, HostStateStore, Provenance, ProviderIdentity,
    RestoreMetadata, Timestamp, TransactionPhase,
};
use crate::manifest::{Digest, ManifestError, PolicyArtifact, Provider};
use crate::migration::{self, MigrationError};
use crate::plan::{self, GuestFileReconciliation, HostConfig, PlanCommand};
use crate::status::{
    expected_vm_image_identity, GatewayLookupError, GatewaySandbox, OpenShellAdapter,
    ProviderIdentityStatus, StatusError, VmImageIdentity, OPENSHELL_NAME_MAX_BYTES,
};
use crate::verify::{self, parse_mode_output, parse_sha256_output, VerificationError};

pub const SANDBOX_STATE_SCHEMA_VERSION: u32 = 3;
pub const SANDBOX_PLAN_SCHEMA_VERSION: u32 = 3;
const STATE_FILE_NAME: &str = "state.yaml";
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;
const GATEWAY_NAME_MIN_SUFFIX_BYTES: usize = 6;

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error(transparent)]
    Status(#[from] StatusError),
    #[error(transparent)]
    Execution(#[from] ExecutionError),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error("invalid sandbox state: {message}")]
    State { message: String },
    #[error("invalid catalog content: {message}")]
    CatalogContent { message: String },
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    #[error("sandbox name '{name}' is not managed")]
    NameNotFound { name: String },
    #[error("sandbox name '{name}' is ambiguous")]
    NameAmbiguous { name: String },
    #[error("managed ID '{managed_id}' is not managed")]
    ManagedIdNotFound { managed_id: String },
    #[error("instance ID '{instance_id}' is not managed")]
    InstanceNotFound { instance_id: String },
    #[error("invalid sandbox lifecycle input: {message}")]
    Validation { message: String },
    #[error("invalid backup: {message}")]
    Backup { message: String },
}

impl From<MigrationError> for SandboxError {
    fn from(error: MigrationError) -> Self {
        match error {
            MigrationError::Validation { message } => SandboxError::Validation { message },
            MigrationError::BackupValidation { message } => SandboxError::Backup { message },
            MigrationError::Manifest(error) => SandboxError::Manifest(error),
            MigrationError::Status(error) => SandboxError::Status(error),
            MigrationError::Io(error) => SandboxError::Io(error),
            MigrationError::Json(error) => SandboxError::Json(error),
        }
    }
}

fn invalid_lifecycle<T>(message: impl Into<String>) -> Result<T, SandboxError> {
    Err(SandboxError::Validation {
        message: message.into(),
    })
}

fn invalid_state<T>(message: impl Into<String>) -> Result<T, SandboxError> {
    Err(SandboxError::State {
        message: message.into(),
    })
}

fn verification_error(error: VerificationError) -> SandboxError {
    match error {
        VerificationError::Validation { message } => SandboxError::Validation { message },
        VerificationError::Json(error) => SandboxError::Json(error),
        VerificationError::Io(error) => SandboxError::Io(error),
        VerificationError::Toml(error) => SandboxError::Toml(error),
        VerificationError::Status(error) => SandboxError::Status(error),
        VerificationError::Manifest(error) => SandboxError::Manifest(error),
        VerificationError::Plan(error) => SandboxError::Plan(error),
    }
}

fn gateway_lookup_error(error: GatewayLookupError) -> SandboxError {
    match error {
        GatewayLookupError::DuplicateId { id } => SandboxError::Validation {
            message: format!("gateway returned a duplicate sandbox instance ID '{id}'"),
        },
        GatewayLookupError::DuplicateName { name } => SandboxError::Validation {
            message: format!("gateway returned a duplicate sandbox physical name '{name}'"),
        },
        GatewayLookupError::NotFound { instance_id } => SandboxError::InstanceNotFound {
            instance_id,
        },
        GatewayLookupError::UnexpectedName {
            instance_id,
            expected_name,
            actual_name,
        } => SandboxError::Validation {
            message: format!(
                "exact sandbox '{instance_id}' has physical name '{actual_name}' instead of '{expected_name}'"
            ),
        },
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxState {
    pub schema_version: u32,
    pub sandboxes: Vec<SandboxRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxRecord {
    pub managed_id: String,
    pub name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub provenance: Provenance,
    pub transaction_phase: TransactionPhase,
    pub catalog_digest: Digest,
    pub catalog_source: String,
    pub catalog_ref: String,
    pub catalog_commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_path: Option<String>,
    pub template_name: String,
    pub template_digest: Digest,
    pub plan_hash: Option<Digest>,
    pub resolved_image_digest: Digest,
    pub provider_identities: Vec<ProviderIdentity>,
    pub approved_requests: Vec<ApprovedRequest>,
    pub backup: Option<BackupMetadata>,
    pub restore: Option<RestoreMetadata>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl SandboxState {
    pub fn empty() -> Self {
        Self {
            schema_version: SANDBOX_STATE_SCHEMA_VERSION,
            sandboxes: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.schema_version != SANDBOX_STATE_SCHEMA_VERSION {
            return invalid_state(format!(
                "unsupported sandbox state schema version {}",
                self.schema_version
            ));
        }

        let mut managed_ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut instance_ids = BTreeSet::new();
        for sandbox in &self.sandboxes {
            if !managed_ids.insert(sandbox.managed_id.as_str()) {
                return invalid_state(format!("duplicate managed ID '{}'", sandbox.managed_id));
            }
            if !names.insert(sandbox.name.as_str()) {
                return invalid_state(format!("duplicate logical name '{}'", sandbox.name));
            }
            if !instance_ids.insert(sandbox.instance_id.as_str()) {
                return invalid_state(format!("duplicate instance ID '{}'", sandbox.instance_id));
            }
            sandbox.validate()?;
        }

        Ok(())
    }

    pub fn find_by_name(&self, name: &str) -> Result<&SandboxRecord, SandboxError> {
        let mut matches = self.sandboxes.iter().filter(|sandbox| sandbox.name == name);
        let Some(sandbox) = matches.next() else {
            return Err(SandboxError::NameNotFound {
                name: name.to_string(),
            });
        };
        if matches.next().is_some() {
            return Err(SandboxError::NameAmbiguous {
                name: name.to_string(),
            });
        }
        Ok(sandbox)
    }

    pub fn find_by_instance(&self, instance_id: &str) -> Result<&SandboxRecord, SandboxError> {
        self.sandboxes
            .iter()
            .find(|sandbox| sandbox.instance_id == instance_id)
            .ok_or_else(|| SandboxError::InstanceNotFound {
                instance_id: instance_id.to_string(),
            })
    }

    pub fn rename(&mut self, managed_id: &str, new_name: &str) -> Result<(), SandboxError> {
        if self
            .sandboxes
            .iter()
            .any(|sandbox| sandbox.managed_id != managed_id && sandbox.name == new_name)
        {
            return invalid_state(format!("logical name '{new_name}' is already in use"));
        }
        let sandbox = self.find_by_managed_id_mut(managed_id)?;
        sandbox.name = new_name.to_string();
        sandbox.updated_at = Timestamp::now()?;
        self.validate()
    }

    pub fn insert(&mut self, sandbox: SandboxRecord) -> Result<(), SandboxError> {
        self.sandboxes.push(sandbox);
        if let Err(error) = self.validate() {
            self.sandboxes.pop();
            return Err(error);
        }
        Ok(())
    }

    fn find_by_managed_id_mut(
        &mut self,
        managed_id: &str,
    ) -> Result<&mut SandboxRecord, SandboxError> {
        self.sandboxes
            .iter_mut()
            .find(|sandbox| sandbox.managed_id == managed_id)
            .ok_or_else(|| SandboxError::ManagedIdNotFound {
                managed_id: managed_id.to_string(),
            })
    }

    pub fn remove(&mut self, managed_id: &str) -> Result<SandboxRecord, SandboxError> {
        let index = self
            .sandboxes
            .iter()
            .position(|sandbox| sandbox.managed_id == managed_id)
            .ok_or_else(|| SandboxError::ManagedIdNotFound {
                managed_id: managed_id.to_string(),
            })?;
        let removed = self.sandboxes.remove(index);
        self.validate()?;
        Ok(removed)
    }
}

impl SandboxRecord {
    fn validate(&self) -> Result<(), SandboxError> {
        self.created_at.validate()?;
        self.updated_at.validate()?;
        if self.updated_at < self.created_at {
            return invalid_state(format!(
                "sandbox '{}' has an update timestamp before its creation timestamp",
                self.name
            ));
        }

        validate_identifier(&self.managed_id, "managed ID")?;
        if !self.managed_id.starts_with("sbx_") {
            return invalid_state(format!(
                "managed ID '{}' must use the sbx_ prefix",
                self.managed_id
            ));
        }
        let encoded = &self.managed_id["sbx_".len()..];
        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return invalid_state(format!(
                "managed ID '{}' must contain 64 lowercase hexadecimal characters after sbx_",
                self.managed_id
            ));
        }

        validate_catalog_source(&self.catalog_source)?;
        validate_git_ref(&self.catalog_ref)?;
        validate_commit(&self.catalog_commit)?;
        if let Some(path) = &self.catalog_path {
            crate::checkout::validate_relative_path(path, "catalog path").map_err(|error| {
                SandboxError::State {
                    message: format!("sandbox has an invalid catalog path: {error}"),
                }
            })?;
        }
        validate_identifier(&self.name, "logical name")?;
        validate_identifier(&self.gateway_name, "gateway name")?;
        validate_identifier(&self.instance_id, "instance ID")?;
        validate_identifier(&self.template_name, "template name")?;

        match (self.provenance, self.plan_hash.as_ref()) {
            (Provenance::OdsCreated, Some(_)) | (Provenance::AdoptedAsIs, None) => {}
            (Provenance::OdsCreated, None) => {
                return invalid_state(format!(
                    "sandbox '{}' with ods-created provenance must record a plan hash",
                    self.name
                ));
            }
            (Provenance::AdoptedAsIs, Some(_)) => {
                return invalid_state(format!(
                    "sandbox '{}' with adopted-as-is provenance must use an explicit null plan hash",
                    self.name
                ));
            }
        }

        if self.provenance == Provenance::AdoptedAsIs
            && self.transaction_phase != TransactionPhase::Complete
        {
            return invalid_state(format!(
                "sandbox '{}' with adopted-as-is provenance must be complete",
                self.name
            ));
        }

        let mut provider_ids = BTreeSet::new();
        for provider in &self.provider_identities {
            if !provider_ids.insert(provider.id.as_str()) {
                return invalid_state(format!(
                    "duplicate provider '{}' in sandbox '{}'",
                    provider.id, self.name
                ));
            }
        }

        let mut request_ids = BTreeSet::new();
        for request in &self.approved_requests {
            if !request_ids.insert(request.request_id.as_str()) {
                return invalid_state(format!(
                    "duplicate approved request '{}' in sandbox '{}'",
                    request.request_id, self.name
                ));
            }
        }
        if let Some(backup) = &self.backup {
            backup.created_at.validate()?;
        }
        if let Some(restore) = &self.restore {
            restore.created_at.validate()?;
        }

        Ok(())
    }
}

#[derive(Debug)]
pub struct SandboxStateStore {
    inner: HostStateStore,
}

impl SandboxStateStore {
    pub fn new(state_directory: impl Into<PathBuf>) -> Self {
        Self {
            inner: HostStateStore::new(state_directory),
        }
    }

    pub fn for_home(home: &Path) -> Self {
        Self::new(home.join(".local/state/ods"))
    }

    pub fn read(&self) -> Result<Option<SandboxState>, SandboxError> {
        let Some(schema) = self
            .inner
            .read_yaml_file::<StateSchemaVersion>(STATE_FILE_NAME, MAX_STATE_BYTES)?
        else {
            return Ok(None);
        };
        match schema.schema_version {
            SANDBOX_STATE_SCHEMA_VERSION => self
                .inner
                .read_yaml_file::<SandboxState>(STATE_FILE_NAME, MAX_STATE_BYTES)?
                .map(|state| {
                    state.validate()?;
                    Ok(state)
                })
                .transpose(),
            1 => invalid_state(
                "sandbox state uses schema v1; this ods requires schema v3 state. The pre-catalog implementation and the one-time 'ods migrate' command were removed; recreate the sandbox from an installed catalog, or restore from a backup",
            ),
            2 => invalid_state(
                "sandbox state uses schema v2; this ods requires schema v3 state. The pre-catalog state format and the one-time 'ods migrate' command were removed; recreate the sandbox from an installed catalog, or restore from a backup",
            ),
            version => invalid_state(format!(
                "unsupported sandbox state schema version {version}"
            )),
        }
    }

    pub fn try_mutate(
        &self,
        operation: impl FnOnce(Option<SandboxState>) -> Result<SandboxState, SandboxError>,
    ) -> Result<SandboxState, SandboxError> {
        let _guard = self.inner.try_acquire_mutation_lock()?;
        let current = self.read()?;
        let next = operation(current)?;
        next.validate()?;
        self.inner
            .write_yaml_file(STATE_FILE_NAME, &next, MAX_STATE_BYTES, |_| Ok(()))?;
        Ok(next)
    }

    fn write(&self, state: &SandboxState) -> Result<(), SandboxError> {
        state.validate()?;
        self.inner
            .write_yaml_file(STATE_FILE_NAME, state, MAX_STATE_BYTES, |_| Ok(()))?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct StateSchemaVersion {
    schema_version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxListFilter {
    All,
    Managed,
    Foreign,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxListEntry {
    pub kind: SandboxEntryKind,
    pub name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub phase: String,
    pub attached_providers: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SandboxEntryKind {
    Managed,
    Foreign,
}

impl SandboxEntryKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Foreign => "foreign",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxShowRecord {
    pub sandbox: SandboxRecord,
    pub phase: String,
    pub attached_providers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxCreateSummary {
    pub name: String,
    pub managed_id: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub plan_hash: Digest,
    pub transaction_phase: TransactionPhase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxCheckStatus {
    Ok,
    Drift,
    Unauditable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxVerificationCheck {
    pub name: String,
    pub status: SandboxCheckStatus,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxVerificationStatus {
    Healthy,
    Unhealthy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxVerificationReport {
    pub name: String,
    pub instance_id: String,
    pub status: SandboxVerificationStatus,
    pub checks: Vec<SandboxVerificationCheck>,
}

impl SandboxVerificationReport {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods sandbox verify\n");
        output.push_str(&format!("Status: {}\n", self.status.label()));
        output.push_str(&format!("Logical name: {}\n", self.name));
        output.push_str(&format!("Instance ID: {}\n", self.instance_id));
        output.push_str("Checks:\n");
        for check in &self.checks {
            output.push_str(&format!(
                "- {}: {} ({})\n",
                check.name,
                check.status.label(),
                check.detail
            ));
        }
        output
    }
}

impl SandboxVerificationStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
        }
    }
}

impl SandboxCheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Drift => "drift",
            Self::Unauditable => "unauditable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxCreationPlan {
    pub logical_name: String,
    pub gateway_name: String,
    pub template_name: String,
    pub template_digest: Digest,
    pub catalog_digest: Digest,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: Digest,
}

impl SandboxCreationPlan {
    pub fn new(
        repository_root: &Path,
        manifest: &CatalogManifest,
        template_name: &str,
        host_config: &HostConfig,
        logical_name: &str,
        gateway_name: &str,
    ) -> Result<Self, SandboxError> {
        let template = manifest.template(template_name)?;
        let legacy_plan =
            plan::render_prevalidated(repository_root, template, gateway_name, host_config)?;
        let template_digest = manifest.template_digest(template_name)?;
        let catalog_digest = manifest.catalog_digest()?;
        let input = SandboxCreationPlanHashInput {
            schema_version: SANDBOX_PLAN_SCHEMA_VERSION,
            gateway_name,
            template_name,
            template_digest: &template_digest,
            catalog_digest: &catalog_digest,
            image_reference: &legacy_plan.image_reference,
            policy: &legacy_plan.policy,
            resources: &legacy_plan.resources,
            commands: &legacy_plan.commands,
        };
        let canonical = serde_json::to_vec(&input)?;
        Ok(Self {
            logical_name: logical_name.to_string(),
            gateway_name: gateway_name.to_string(),
            template_name: template_name.to_string(),
            template_digest,
            catalog_digest,
            commands: legacy_plan.commands,
            plan_hash: Digest::from_sha256_bytes(&canonical),
        })
    }
}

/// Fail-closed instruction for missing or mismatching installed catalog content
/// (locked Q6): reinstalls the exact pinned commit, including the repo-relative
/// catalog path when one was recorded, so following it always reproduces the
/// pinned content.
fn catalog_install_instruction(record: &SandboxRecord) -> String {
    let path = record
        .catalog_path
        .as_deref()
        .map(|path| format!(" --path {path}"))
        .unwrap_or_default();
    format!(
        "install the exact catalog revision with 'ods catalog install {} --git-ref {}{} --alias <alias>' and rerun the command",
        record.catalog_source, record.catalog_commit, path
    )
}

/// Resolve the installed catalog content pinned by a recorded sandbox: the
/// digest-addressed root must exist, re-hash to the recorded catalog digest, and
/// the recorded template name must re-hash to the recorded template digest.
/// No name, prefix, alias, or source inference is performed.
fn resolve_recorded_catalog(
    home: &Path,
    record: &SandboxRecord,
) -> Result<(PathBuf, CatalogManifest), SandboxError> {
    let instruction = catalog_install_instruction(record);
    let (root, manifest) = crate::catalog::load_installed(home, &record.catalog_digest)
        .map_err(|error| SandboxError::CatalogContent {
            message: format!("the installed catalog for recorded digest {} is unavailable or fails verification ({error}); {instruction}", record.catalog_digest),
        })?;
    let template_digest = manifest.template_digest(&record.template_name).map_err(|error| {
        SandboxError::CatalogContent {
            message: format!(
                "the installed catalog at {} no longer provides recorded template '{}' ({error}); {instruction}",
                root.display(),
                record.template_name
            ),
        }
    })?;
    if template_digest != record.template_digest {
        return Err(SandboxError::CatalogContent {
            message: format!(
                "installed template '{}' re-hashes to {} but the managed record pins {}; {instruction}",
                record.template_name, template_digest, record.template_digest
            ),
        });
    }
    Ok((root, manifest))
}

#[derive(Serialize)]
struct SandboxCreationPlanHashInput<'a> {
    schema_version: u32,
    gateway_name: &'a str,
    template_name: &'a str,
    template_digest: &'a Digest,
    catalog_digest: &'a Digest,
    image_reference: &'a str,
    policy: &'a PolicyArtifact,
    resources: &'a crate::manifest::Resources,
    commands: &'a [PlanCommand],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReconciliationPlan {
    pub logical_name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub creation_plan_hash: Digest,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxReconciliationSummary {
    pub name: String,
    pub instance_id: String,
    pub gateway_name: String,
    pub reconciliation_plan_hash: Digest,
    pub command_count: usize,
    pub report: SandboxVerificationReport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxBackupSelector<'a> {
    Name(&'a str),
    Instance(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxBackupSourceKind {
    Managed,
    Foreign,
}

impl SandboxBackupSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Foreign => "foreign",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxBackupSummary {
    pub source_kind: SandboxBackupSourceKind,
    pub logical_name: Option<String>,
    pub gateway_name: String,
    pub instance_id: String,
    pub backup: migration::SourceBackup,
}

impl SandboxBackupSummary {
    pub fn human_readable(&self) -> String {
        let mut output = format!(
            "Source classification: {}\nLogical name: {}\n",
            self.source_kind.label(),
            self.logical_name.as_deref().unwrap_or("none")
        );
        output.push_str(
            &self
                .backup
                .manifest
                .human_readable(&self.backup.archive_path),
        );
        output
    }
}

pub fn list(
    store: &SandboxStateStore,
    adapter: &dyn OpenShellAdapter,
    filter: SandboxListFilter,
) -> Result<Vec<SandboxListEntry>, SandboxError> {
    let state = store.read()?.unwrap_or_else(SandboxState::empty);
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;

    let mut entries = Vec::new();
    if filter != SandboxListFilter::Foreign {
        for sandbox in &state.sandboxes {
            let summary = exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;
            entries.push(SandboxListEntry {
                kind: SandboxEntryKind::Managed,
                name: sandbox.name.clone(),
                gateway_name: sandbox.gateway_name.clone(),
                instance_id: sandbox.instance_id.clone(),
                phase: summary.phase.clone(),
                attached_providers: sorted_providers(summary),
            });
        }
    }
    if filter != SandboxListFilter::Managed {
        let managed_instance_ids = state
            .sandboxes
            .iter()
            .map(|sandbox| sandbox.instance_id.as_str())
            .collect::<BTreeSet<_>>();
        for summary in &summaries {
            if managed_instance_ids.contains(summary.id.as_str()) {
                continue;
            }
            entries.push(SandboxListEntry {
                kind: SandboxEntryKind::Foreign,
                name: summary.name.clone(),
                gateway_name: summary.name.clone(),
                instance_id: summary.id.clone(),
                phase: summary.phase.clone(),
                attached_providers: sorted_providers(summary),
            });
        }
    }

    entries.sort_by(|left, right| {
        (left.kind, &left.name, &left.instance_id).cmp(&(
            right.kind,
            &right.name,
            &right.instance_id,
        ))
    });
    Ok(entries)
}

pub fn show(
    store: &SandboxStateStore,
    adapter: &dyn OpenShellAdapter,
    name: &str,
) -> Result<SandboxShowRecord, SandboxError> {
    let state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: name.to_string(),
    })?;
    let sandbox = state.find_by_name(name)?.clone();
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let summary = exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;

    Ok(SandboxShowRecord {
        sandbox,
        phase: summary.phase.clone(),
        attached_providers: sorted_providers(summary),
    })
}

pub fn rename(
    store: &SandboxStateStore,
    name: &str,
    new_name: &str,
) -> Result<SandboxRecord, SandboxError> {
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: name.to_string(),
    })?;
    let managed_id = state.find_by_name(name)?.managed_id.clone();
    state.rename(&managed_id, new_name)?;
    store.write(&state)?;
    Ok(state.find_by_name(new_name)?.clone())
}

#[allow(clippy::too_many_arguments)]
/// Create one ODS-managed sandbox from an installed catalog template.
///
/// Resolution is alias -> digest-verified installed catalog (the registry re-hashes the
/// installed copy) -> the explicitly named template. Catalog content is pinned by the
/// recorded catalog digest; the created record carries the source, ref, commit, and
/// digests so later commands can re-resolve the exact content without a name, prefix,
/// or alias.
pub fn create(
    home: &Path,
    catalog_alias: &str,
    template_name: &str,
    name: &str,
    gateway_name: Option<&str>,
    host_config: &HostConfig,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<SandboxCreateSummary, SandboxError> {
    validate_identifier(name, "logical name")?;
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.unwrap_or_else(SandboxState::empty);
    if state.sandboxes.iter().any(|sandbox| sandbox.name == name) {
        return invalid_lifecycle(format!("logical name '{name}' is already in use"));
    }

    let installed = crate::catalog::CatalogStore::load(home)
        .and_then(|store| store.resolve(home, catalog_alias))
        .map_err(|error| SandboxError::CatalogContent {
            message: format!("catalog '{catalog_alias}' cannot be resolved: {error}"),
        })?;
    let repository_root = installed.root().to_path_buf();
    let manifest = CatalogManifest::load(&repository_root)?;
    let template = manifest.template(template_name)?;
    let catalog_record = installed
        .record()
        .ok_or_else(|| SandboxError::CatalogContent {
            message: format!("catalog '{catalog_alias}' resolved without recorded provenance"),
        })?;
    let catalog_digest = installed.catalog_digest().clone();
    let catalog_source = catalog_record.source().to_string();
    let catalog_ref = catalog_record.git_ref().to_string();
    let catalog_commit = catalog_record.commit().to_string();
    let catalog_path = catalog_record.path().map(str::to_string);

    if adapter.cli_version()? != template.openshell_cli.version {
        return invalid_lifecycle("OpenShell CLI version does not match the reviewed template");
    }
    if !adapter.gateway_reachable()? {
        return invalid_lifecycle("OpenShell gateway is unreachable");
    }
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let gateway_name = choose_gateway_name(
        &state,
        &summaries,
        template.gateway_name_prefix.as_str(),
        name,
        gateway_name,
    )?;
    let plan = SandboxCreationPlan::new(
        &repository_root,
        &manifest,
        template_name,
        host_config,
        name,
        &gateway_name,
    )?;
    let verified_provider_ids = verified_provider_ids(
        &repository_root,
        &manifest,
        template_name,
        host_config,
        adapter,
    )?;

    let mut instance_id = None;
    let context = ExecutionContext {
        repository_root: &repository_root,
        template,
        host_config,
    };
    for command in &plan.commands {
        if matches!(command, PlanCommand::SandboxCreate { .. }) {
            if instance_id.is_some() {
                return invalid_lifecycle(
                    "creation plan contains more than one sandbox-create command",
                );
            }
            let outcome = executor.execute(command, context)?;
            let ExecutionOutcome::SandboxCreated {
                instance_id: created_instance_id,
            } = outcome
            else {
                return invalid_lifecycle("sandbox-create did not return an exact instance ID");
            };
            validate_instance_id(&created_instance_id)?;
            if state
                .sandboxes
                .iter()
                .any(|sandbox| sandbox.instance_id == created_instance_id)
            {
                return invalid_lifecycle("sandbox-create returned an already-managed instance ID");
            }
            if summaries
                .iter()
                .any(|summary| summary.id == created_instance_id)
            {
                return invalid_lifecycle("sandbox-create returned an existing instance ID");
            }
            instance_id = Some(created_instance_id.clone());
            let summaries = adapter.list_sandboxes()?;
            validate_gateway_summaries(&summaries)?;
            let summary = exact_gateway(&summaries, &created_instance_id, &gateway_name)?;
            if summary.attached_providers != Vec::<String>::new() {
                return invalid_lifecycle("newly created sandbox already has attached providers");
            }

            let timestamp = Timestamp::now()?;
            let sandbox = SandboxRecord {
                managed_id: managed_id_from_instance_id(&created_instance_id),
                name: name.to_string(),
                gateway_name: gateway_name.clone(),
                instance_id: created_instance_id,
                provenance: Provenance::OdsCreated,
                transaction_phase: TransactionPhase::Creating,
                catalog_digest: catalog_digest.clone(),
                catalog_source: catalog_source.clone(),
                catalog_ref: catalog_ref.clone(),
                catalog_commit: catalog_commit.clone(),
                catalog_path: catalog_path.clone(),
                template_name: plan.template_name.clone(),
                template_digest: plan.template_digest.clone(),
                plan_hash: Some(plan.plan_hash.clone()),
                resolved_image_digest: template.image.index_digest.clone(),
                provider_identities: expected_provider_identities(
                    template,
                    &repository_root,
                    host_config,
                )?,
                approved_requests: Vec::new(),
                backup: None,
                restore: None,
                created_at: timestamp,
                updated_at: timestamp,
            };
            state.insert(sandbox)?;
            store.write(&state)?;
            continue;
        }

        if let Some(current_instance_id) = &instance_id {
            let summaries = adapter.list_sandboxes()?;
            validate_gateway_summaries(&summaries)?;
            exact_gateway(&summaries, current_instance_id, &gateway_name)?;
        }
        if provider_setup_already_present(command, &template.providers, &verified_provider_ids) {
            continue;
        }
        executor.execute(command, context)?;
    }

    let instance_id = instance_id.ok_or_else(|| SandboxError::Validation {
        message: "creation plan completed without creating a sandbox".to_string(),
    })?;
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let summary = exact_gateway(&summaries, &instance_id, &gateway_name)?;
    let expected_providers = expected_provider_names(template);
    if summary.attached_providers.iter().collect::<BTreeSet<_>>()
        != expected_providers.iter().collect::<BTreeSet<_>>()
    {
        return invalid_lifecycle("created sandbox is missing expected provider attachments");
    }

    let sandbox = state
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.instance_id == instance_id)
        .ok_or_else(|| SandboxError::InstanceNotFound {
            instance_id: instance_id.clone(),
        })?;
    sandbox.transaction_phase = TransactionPhase::Verifying;
    sandbox.updated_at = Timestamp::now()?;
    let managed_id = sandbox.managed_id.clone();
    let transaction_phase = sandbox.transaction_phase;
    store.write(&state)?;

    Ok(SandboxCreateSummary {
        name: name.to_string(),
        managed_id,
        gateway_name,
        instance_id,
        plan_hash: plan.plan_hash,
        transaction_phase,
    })
}

/// Verify one managed sandbox against the installed catalog content its record pins.
///
/// The installed catalog is resolved by the recorded catalog digest and the
/// recorded template name/digest; no alias, name, prefix, or source inference
/// is performed. Missing or mismatching content fails closed with the exact
/// install instruction.
pub fn verify(
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    name: &str,
) -> Result<SandboxVerificationReport, SandboxError> {
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: name.to_string(),
    })?;
    let sandbox = state.find_by_name(name)?.clone();
    let (repository_root, manifest) = resolve_recorded_catalog(home, &sandbox)?;
    let report = verify_sandbox(&repository_root, &manifest, host_config, adapter, &sandbox)?;
    if report.status == SandboxVerificationStatus::Healthy
        && sandbox.transaction_phase == TransactionPhase::Verifying
    {
        let target = state
            .sandboxes
            .iter_mut()
            .find(|candidate| candidate.managed_id == sandbox.managed_id)
            .ok_or_else(|| SandboxError::ManagedIdNotFound {
                managed_id: sandbox.managed_id.clone(),
            })?;
        target.transaction_phase = TransactionPhase::Complete;
        target.updated_at = Timestamp::now()?;
        store.write(&state)?;
    }
    Ok(report)
}

/// Reconcile one managed sandbox's policy and pinned guest files against the
/// installed catalog content its record pins (same digest resolution as
/// `verify`). Names never authorize mutations; the exact record and its
/// pinned digests do.
pub fn reconcile(
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
    name: &str,
) -> Result<SandboxReconciliationSummary, SandboxError> {
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: name.to_string(),
    })?;
    let sandbox = state.find_by_name(name)?.clone();
    let (repository_root, manifest) = resolve_recorded_catalog(home, &sandbox)?;
    if sandbox.transaction_phase != TransactionPhase::Verifying
        && sandbox.transaction_phase != TransactionPhase::Complete
    {
        return invalid_lifecycle(format!(
            "sandbox '{}' is in an incomplete transaction phase",
            sandbox.name
        ));
    }
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;

    let creation_plan = SandboxCreationPlan::new(
        &repository_root,
        &manifest,
        &sandbox.template_name,
        host_config,
        &sandbox.name,
        &sandbox.gateway_name,
    )?;
    if sandbox.plan_hash.as_ref() != Some(&creation_plan.plan_hash) {
        return invalid_lifecycle(
            "sandbox creation plan does not match the pinned catalog template",
        );
    }
    let template = manifest.template(&sandbox.template_name)?;
    let policy = &template.policy;
    let policy_needs_reconciliation =
        policy_needs_reconciliation(&repository_root, adapter, &sandbox.gateway_name, policy)?;
    let guest_files = guest_file_reconciliations(adapter, template, &sandbox.gateway_name)?;
    let expected_providers = expected_provider_names(template);
    let attached_providers = summaries
        .iter()
        .find(|summary| summary.id == sandbox.instance_id)
        .ok_or_else(|| SandboxError::InstanceNotFound {
            instance_id: sandbox.instance_id.clone(),
        })?
        .attached_providers
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut commands = Vec::new();
    if policy_needs_reconciliation {
        commands.push(PlanCommand::SetSandboxPolicy {
            sandbox: sandbox.gateway_name.clone(),
            policy: policy
                .source
                .as_ref()
                .trim_start_matches("repo://")
                .to_string(),
            policy_hash: policy.semantic_hash.clone(),
        });
    }
    for guest_file in guest_files {
        if guest_file.needs_upload {
            commands.push(PlanCommand::UploadGuestFile {
                sandbox: sandbox.gateway_name.clone(),
                source: guest_file.source,
                destination: guest_file.destination.clone(),
            });
        }
        if guest_file.needs_upload || guest_file.needs_mode {
            commands.push(PlanCommand::SetGuestFileMode {
                sandbox: sandbox.gateway_name.clone(),
                path: guest_file.destination,
                mode: guest_file.mode,
            });
        }
    }
    commands.push(PlanCommand::InstallPinnedTools {
        sandbox: sandbox.gateway_name.clone(),
    });
    for provider in &expected_providers {
        if !attached_providers.contains(provider) {
            commands.push(PlanCommand::AttachProvider {
                sandbox: sandbox.gateway_name.clone(),
                name: provider.clone(),
            });
        }
    }
    commands.push(PlanCommand::SandboxSync {
        instance_id: sandbox.instance_id.clone(),
        name: sandbox.gateway_name.clone(),
        providers: expected_providers.into_iter().collect(),
    });

    let input = SandboxReconciliationPlanHashInput {
        schema_version: SANDBOX_PLAN_SCHEMA_VERSION,
        logical_name: sandbox.name.as_str(),
        gateway_name: sandbox.gateway_name.as_str(),
        instance_id: sandbox.instance_id.as_str(),
        creation_plan_hash: &creation_plan.plan_hash,
        commands: &commands,
    };
    let canonical = serde_json::to_vec(&input)?;
    let reconciliation_plan = SandboxReconciliationPlan {
        logical_name: sandbox.name.clone(),
        gateway_name: sandbox.gateway_name.clone(),
        instance_id: sandbox.instance_id.clone(),
        creation_plan_hash: creation_plan.plan_hash.clone(),
        plan_hash: Digest::from_sha256_bytes(&canonical),
        commands,
    };

    let context = ExecutionContext {
        repository_root: &repository_root,
        template,
        host_config,
    };
    for command in &reconciliation_plan.commands {
        let summaries = adapter.list_sandboxes()?;
        validate_gateway_summaries(&summaries)?;
        exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;
        executor.execute(command, context)?;
    }

    let report = verify_sandbox(&repository_root, &manifest, host_config, adapter, &sandbox)?;
    if report.status != SandboxVerificationStatus::Healthy {
        return invalid_lifecycle(format!(
            "reconciliation did not restore a healthy sandbox:\n{}",
            report.human_readable()
        ));
    }
    let target = state
        .sandboxes
        .iter_mut()
        .find(|candidate| candidate.managed_id == sandbox.managed_id)
        .ok_or_else(|| SandboxError::ManagedIdNotFound {
            managed_id: sandbox.managed_id.clone(),
        })?;
    if target.transaction_phase == TransactionPhase::Verifying {
        target.transaction_phase = TransactionPhase::Complete;
        target.updated_at = Timestamp::now()?;
        store.write(&state)?;
    }

    Ok(SandboxReconciliationSummary {
        name: sandbox.name,
        instance_id: sandbox.instance_id,
        gateway_name: sandbox.gateway_name,
        reconciliation_plan_hash: reconciliation_plan.plan_hash,
        command_count: reconciliation_plan.commands.len(),
        report,
    })
}

pub fn backup(
    home: &Path,
    selector: SandboxBackupSelector<'_>,
    adapter: &dyn OpenShellAdapter,
) -> Result<SandboxBackupSummary, SandboxError> {
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.unwrap_or_else(SandboxState::empty);

    let (source_kind, logical_name, managed_sandbox, source_instance_id, source_gateway_name) =
        match selector {
            SandboxBackupSelector::Name(name) => {
                let sandbox = state.find_by_name(name)?.clone();
                if sandbox.transaction_phase != TransactionPhase::Complete {
                    return invalid_lifecycle(format!(
                        "sandbox '{}' is in an incomplete transaction phase",
                        sandbox.name
                    ));
                }
                (
                    SandboxBackupSourceKind::Managed,
                    Some(sandbox.name.clone()),
                    Some(sandbox.clone()),
                    sandbox.instance_id.clone(),
                    sandbox.gateway_name.clone(),
                )
            }
            SandboxBackupSelector::Instance(instance_id) => {
                validate_instance_id(instance_id)?;
                let summaries = adapter.list_sandboxes()?;
                validate_gateway_summaries(&summaries)?;
                let matches = summaries
                    .iter()
                    .filter(|summary| summary.id == instance_id)
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    return Err(SandboxError::InstanceNotFound {
                        instance_id: instance_id.to_string(),
                    });
                }
                let summary = matches[0];
                if let Some(sandbox) = state.find_by_instance(instance_id).ok().cloned() {
                    if sandbox.transaction_phase != TransactionPhase::Complete {
                        return invalid_lifecycle(format!(
                            "sandbox '{}' is in an incomplete transaction phase",
                            sandbox.name
                        ));
                    }
                    (
                        SandboxBackupSourceKind::Managed,
                        Some(sandbox.name.clone()),
                        Some(sandbox.clone()),
                        instance_id.to_string(),
                        sandbox.gateway_name.clone(),
                    )
                } else {
                    if summary.phase != "Ready" {
                        return invalid_lifecycle(format!(
                            "sandbox '{instance_id}' has unsupported phase '{}'",
                            summary.phase
                        ));
                    }
                    (
                        SandboxBackupSourceKind::Foreign,
                        None,
                        None,
                        instance_id.to_string(),
                        summary.name.clone(),
                    )
                }
            }
        };

    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    exact_gateway(&summaries, &source_instance_id, &source_gateway_name)?;
    let backup = migration::source_backup(home, &source_instance_id, adapter)?;

    if let Some(managed_id) = managed_sandbox
        .as_ref()
        .map(|sandbox| sandbox.managed_id.clone())
    {
        let target = state
            .sandboxes
            .iter_mut()
            .find(|sandbox| sandbox.managed_id == managed_id)
            .ok_or(SandboxError::ManagedIdNotFound { managed_id })?;
        let timestamp = Timestamp::now()?;
        target.backup = Some(BackupMetadata {
            backup_id: backup.manifest.backup_id.clone(),
            checksum: backup.manifest.archive_sha256.clone(),
            created_at: timestamp,
        });
        target.updated_at = timestamp;
        store.write(&state)?;
    }

    Ok(SandboxBackupSummary {
        source_kind,
        logical_name,
        gateway_name: source_gateway_name.clone(),
        instance_id: source_instance_id.clone(),
        backup,
    })
}

fn restore_plan_for_target(
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    backup_id: &str,
    target_name: &str,
) -> Result<migration::RestorePlan, SandboxError> {
    migration::validate_backup_id(backup_id)?;
    let store = SandboxStateStore::for_home(home);
    let state = store.read()?.unwrap_or_else(SandboxState::empty);
    let record = state.find_by_name(target_name)?.clone();
    if record.transaction_phase != TransactionPhase::Complete {
        return invalid_lifecycle(format!(
            "sandbox '{}' is in an incomplete transaction phase",
            record.name
        ));
    }
    let instruction = catalog_install_instruction(&record);
    let (root, manifest) = resolve_recorded_catalog(home, &record)?;
    let template = manifest.template(&record.template_name).map_err(|error| {
        SandboxError::CatalogContent {
            message: format!(
                "the installed catalog at {} no longer provides recorded template '{}' ({error}); {instruction}",
                root.display(),
                record.template_name
            ),
        }
    })?;
    let managed_digests =
        migration::managed_guest_digests(&template.guest_adapter, &template.guest_files);
    migration::restore_plan_for(
        home,
        backup_id,
        adapter,
        migration::RestorePlanTarget {
            managed_id: record.managed_id,
            name: record.name,
            gateway_name: record.gateway_name,
            instance_id: record.instance_id,
            transaction_phase: record.transaction_phase,
            creation_plan_hash: record.plan_hash,
            template_digest: record.template_digest,
            manifest_digest: None,
            catalog_digest: Some(record.catalog_digest),
            managed_digests,
            preflight_heading: "ods sandbox preflight",
            restore_command: "ods sandbox restore",
        },
    )
    .map_err(SandboxError::from)
}

/// Review a source backup against the exact managed restore target pinned in
/// schema-v3 host state. Read-only with respect to both sandboxes; the
/// collision plan is bound to the target record's exact template digest and
/// re-hashed installed catalog content, never to a name, alias, or prefix.
pub fn preflight(
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    backup_id: &str,
    target_name: &str,
) -> Result<migration::RestorePreflightPlan, SandboxError> {
    let plan = restore_plan_for_target(home, adapter, backup_id, target_name)?;
    Ok(migration::preflight_view(&plan))
}

/// Restore a source backup into the exact managed target after the operator
/// accepts the plan hash from `ods sandbox preflight`. The plan is recomputed
/// and the archive re-hashed before any write; a plan-hash mismatch or a
/// drifted target fails closed. Pinned managed files are preserved, the
/// recorded symlinks are recreated last, and the accepted plan and backup
/// metadata are recorded in schema-v3 state before the normal verification.
pub fn restore(
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    backup_id: &str,
    target_name: &str,
    plan_hash: &Digest,
) -> Result<SandboxRestoreSummary, SandboxError> {
    // Recompute and fully re-verify the restore plan before any write; the
    // operator-accepted plan hash must match or restore fails closed.
    let plan = restore_plan_for_target(home, adapter, backup_id, target_name)?;
    if &plan.plan_hash != plan_hash {
        return invalid_lifecycle(format!(
            "the supplied plan hash {plan_hash} does not match the restore plan {}; restore was not started",
            plan.plan_hash
        ));
    }
    let counts = migration::restore_apply(home, &plan, adapter)?;
    adapter.sync_guest(&plan.target_instance_id)?;

    // Record the backup and the accepted restore plan before verification so
    // the host state is truthful even if verification reports drift.
    let timestamp = Timestamp::now()?;
    record_restore(home, &plan, timestamp, target_name).map_err(|error| {
        SandboxError::Validation {
            message: format!(
            "restore was applied to '{target_name}' but recording the restore in sandbox state failed: {error}; inspect 'ods sandbox show --name {target_name}' and rerun 'ods sandbox restore' once state is healthy"
            ),
        }
    })?;

    let verification = verify(host_config, home, adapter, target_name)?;

    Ok(SandboxRestoreSummary {
        backup_id: plan.backup_id,
        backup_hash: plan.backup_hash,
        archive_sha256: plan.archive_sha256,
        source_instance_id: plan.source_instance_id,
        source_name: plan.source_name,
        target_managed_id: plan.target_managed_id,
        target_name: plan.target_name,
        target_gateway_name: plan.target_gateway_name,
        target_instance_id: plan.target_instance_id,
        directories: counts.directories,
        files: counts.files,
        bytes: counts.bytes,
        symlinks: counts.symlinks,
        pinned_skipped: counts.pinned_skipped,
        plan_hash: plan.plan_hash,
        verification,
    })
}

fn record_restore(
    home: &Path,
    plan: &migration::RestorePlan,
    timestamp: Timestamp,
    target_name: &str,
) -> Result<(), SandboxError> {
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: target_name.to_string(),
    })?;
    let target = state
        .sandboxes
        .iter_mut()
        .find(|candidate| candidate.managed_id == plan.target_managed_id)
        .ok_or_else(|| SandboxError::ManagedIdNotFound {
            managed_id: plan.target_managed_id.clone(),
        })?;
    if target.name != plan.target_name
        || target.gateway_name != plan.target_gateway_name
        || target.instance_id != plan.target_instance_id
    {
        return invalid_lifecycle(
            "the managed restore target record changed before the restore was recorded",
        );
    }
    target.backup = Some(BackupMetadata {
        backup_id: plan.backup_id.clone(),
        checksum: plan.archive_sha256.clone(),
        created_at: timestamp,
    });
    target.restore = Some(RestoreMetadata {
        backup_id: plan.backup_id.clone(),
        plan_hash: plan.plan_hash.clone(),
        created_at: timestamp,
    });
    target.updated_at = timestamp;
    store.write(&state)?;

    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxRestoreSummary {
    pub backup_id: String,
    pub backup_hash: Digest,
    pub archive_sha256: Digest,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_managed_id: String,
    pub target_name: String,
    pub target_gateway_name: String,
    pub target_instance_id: String,
    pub directories: u64,
    pub files: u64,
    pub bytes: u64,
    pub symlinks: u64,
    pub pinned_skipped: u64,
    pub plan_hash: Digest,
    pub verification: SandboxVerificationReport,
}

impl SandboxRestoreSummary {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods sandbox restore\n");
        output.push_str(&format!(
            "Status: restore applied; verification {}\n",
            self.verification.status.label()
        ));
        output.push_str("Mode: plan-hash-gated; exact-instance target\n");
        output.push_str("Schema version: 3\n");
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
        output.push_str(&format!("Directories restored: {}\n", self.directories));
        output.push_str(&format!("Files restored: {}\n", self.files));
        output.push_str(&format!("Bytes restored: {}\n", self.bytes));
        output.push_str(&format!("Symlinks restored: {}\n", self.symlinks));
        output.push_str(&format!(
            "Pinned files skipped: {} (target-managed, untouched)\n",
            self.pinned_skipped
        ));
        output.push_str(&format!("Plan hash: {}\n", self.plan_hash));
        output.push_str(&self.verification.human_readable());

        output
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxDeletionSummary {
    pub name: String,
    pub managed_id: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub deletion_plan_hash: Digest,
    pub record_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SandboxDeletionStep {
    Sync,
    Stop,
    Delete,
}

impl SandboxDeletionStep {
    fn label(&self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Stop => "stop",
            Self::Delete => "delete",
        }
    }
}

#[derive(Serialize)]
struct SandboxDeletionPlanHashInput<'a> {
    schema_version: u32,
    managed_id: &'a str,
    logical_name: &'a str,
    gateway_name: &'a str,
    instance_id: &'a str,
    template_digest: &'a Digest,
    creation_plan_hash: Option<&'a Digest>,
    attached_providers: &'a [String],
    steps: Vec<&'static str>,
}

/// Delete one ODS-managed sandbox record together with its exact gateway sandbox.
///
/// The logical name resolves to exactly one managed record; the exact instance
/// ID argument is the safety token and is checked against the record and
/// revalidated at the gateway immediately before the deletion. The record is
/// tombstoned into the `Deleting` phase before the gateway is mutated, so
/// re-running after a partial failure completes the retirement. Foreign
/// sandboxes are never touched.
///
/// When the record is `Complete`, the gateway no longer reports the exact
/// instance, and `retire_stale_record` is set, the gateway sandbox is assumed
/// to have been deleted out of band and only the managed record is removed.
/// Without the flag the operation fails closed. An interrupted retirement in
/// the `Deleting` phase completes without the flag.
pub fn delete(
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    name: &str,
    instance_id: &str,
    retire_stale_record: bool,
) -> Result<SandboxDeletionSummary, SandboxError> {
    validate_instance_id(instance_id)?;
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: name.to_string(),
    })?;
    let record = state.find_by_name(name)?.clone();

    if record.instance_id != instance_id {
        return invalid_lifecycle(format!(
            "the exact instance ID '{instance_id}' does not match the managed record '{name}'"
        ));
    }
    if record.provenance != Provenance::OdsCreated {
        return invalid_lifecycle(format!(
            "sandbox '{name}' was not created by ods; foreign sandboxes cannot be deleted"
        ));
    }
    let resuming = match record.transaction_phase {
        TransactionPhase::Complete => false,
        TransactionPhase::Deleting => true,
        _ => {
            return invalid_lifecycle(format!(
                "sandbox '{name}' is in an incomplete transaction phase"
            ));
        }
    };

    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let matching = summaries
        .iter()
        .filter(|summary| summary.id == instance_id)
        .collect::<Vec<_>>();
    if matching.len() > 1 {
        return invalid_lifecycle("gateway sandbox identity is ambiguous");
    }

    let steps: Vec<SandboxDeletionStep> = match matching.first() {
        Some(summary) => {
            if summary.name != record.gateway_name {
                return invalid_lifecycle(format!(
                    "gateway instance '{instance_id}' has physical name '{}' instead of '{}'",
                    summary.name, record.gateway_name
                ));
            }
            match summary.phase.as_str() {
                "Ready" => vec![
                    SandboxDeletionStep::Sync,
                    SandboxDeletionStep::Stop,
                    SandboxDeletionStep::Delete,
                ],
                "Stopped" if resuming => vec![SandboxDeletionStep::Delete],
                phase => {
                    return invalid_lifecycle(format!(
                        "gateway instance '{instance_id}' has unsupported phase '{phase}'"
                    ));
                }
            }
        }
        None => {
            if !resuming && !retire_stale_record {
                return invalid_lifecycle(format!(
                    "gateway does not report the exact instance '{instance_id}'; if the sandbox was deleted out of band, rerun with --retire-stale-record to remove only the managed record (backup and restore pointers will be discarded)"
                ));
            }
            // The gateway sandbox is gone (already deleted by this transaction or out of band);
            // complete the retirement without a gateway mutation.
            Vec::new()
        }
    };

    let attached_providers = matching
        .first()
        .map(|summary| summary.attached_providers.clone())
        .unwrap_or_default();
    let deletion_plan_hash =
        Digest::from_sha256_bytes(&serde_json::to_vec(&SandboxDeletionPlanHashInput {
            schema_version: SANDBOX_PLAN_SCHEMA_VERSION,
            managed_id: &record.managed_id,
            logical_name: &record.name,
            gateway_name: &record.gateway_name,
            instance_id: &record.instance_id,
            template_digest: &record.template_digest,
            creation_plan_hash: record.plan_hash.as_ref(),
            attached_providers: &attached_providers,
            steps: steps.iter().map(SandboxDeletionStep::label).collect(),
        })?);

    let record_only = steps.is_empty() && !resuming;
    if !resuming && !record_only {
        let target = state
            .sandboxes
            .iter_mut()
            .find(|candidate| candidate.managed_id == record.managed_id)
            .ok_or_else(|| SandboxError::ManagedIdNotFound {
                managed_id: record.managed_id.clone(),
            })?;
        target.transaction_phase = TransactionPhase::Deleting;
        target.updated_at = Timestamp::now()?;
        store.write(&state)?;
    }

    for step in &steps {
        match step {
            SandboxDeletionStep::Sync => adapter.sync_guest(instance_id)?,
            SandboxDeletionStep::Stop => adapter.stop_sandbox(instance_id)?,
            SandboxDeletionStep::Delete => adapter.delete_sandbox(instance_id)?,
        }
    }

    let after = adapter.list_sandboxes()?;
    validate_gateway_summaries(&after)?;
    if after.iter().any(|sandbox| sandbox.id == instance_id) {
        return invalid_lifecycle("gateway still reports the exact sandbox after deletion");
    }

    let removed = state.remove(&record.managed_id)?;
    if removed.name != record.name
        || removed.gateway_name != record.gateway_name
        || removed.instance_id != record.instance_id
    {
        return invalid_lifecycle(
            "the managed record changed during the deletion; the gateway sandbox was deleted but the record could not be retired safely",
        );
    }
    store.write(&state)?;

    Ok(SandboxDeletionSummary {
        name: record.name,
        managed_id: record.managed_id,
        gateway_name: record.gateway_name,
        instance_id: record.instance_id,
        deletion_plan_hash,
        record_only,
    })
}

/// Stop or start one ODS-managed sandbox without touching its state record.
///
/// The logical name resolves to exactly one managed record; the recorded exact
/// instance ID is revalidated at the gateway before and after any gateway
/// mutation. Host state is never modified. Foreign sandboxes are never
/// selected, and a managed record whose transaction is incomplete fails
/// closed. Stopping a `Ready` sandbox syncs the guest first; stopping an
/// `Error` sandbox skips the sync because the guest may be unreachable. Both
/// commands are idempotent: repeating them reports the already-stable phase
/// without mutating anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPowerSummary {
    pub name: String,
    pub managed_id: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub previous_phase: String,
    pub phase: String,
    pub synced: bool,
}

fn resolve_managed_power_target(
    store: &SandboxStateStore,
    adapter: &dyn OpenShellAdapter,
    name: &str,
    action: &str,
) -> Result<(SandboxRecord, GatewaySandbox), SandboxError> {
    let state = store.read()?.ok_or_else(|| SandboxError::NameNotFound {
        name: name.to_string(),
    })?;
    let record = state.find_by_name(name)?.clone();
    if record.provenance != Provenance::OdsCreated {
        return invalid_lifecycle(format!(
            "sandbox '{name}' was not created by ods; foreign sandboxes cannot be {action}"
        ));
    }
    if record.transaction_phase != TransactionPhase::Complete {
        return invalid_lifecycle(format!(
            "sandbox '{name}' is in an incomplete transaction phase"
        ));
    }
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let summary = exact_gateway(&summaries, &record.instance_id, &record.gateway_name)?;
    Ok((record, summary.clone()))
}

/// Stop one ODS-managed sandbox.
///
/// A `Ready` sandbox is synced and then stopped; an `Error` sandbox is
/// stopped without a sync. An already-`Stopped` sandbox is a no-op that only
/// revalidates the exact gateway identity. The managed record is unchanged.
pub fn stop(
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    name: &str,
) -> Result<SandboxPowerSummary, SandboxError> {
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let (record, summary) = resolve_managed_power_target(&store, adapter, name, "stopped")?;
    let previous_phase = summary.phase.clone();
    let synced = match previous_phase.as_str() {
        "Ready" => {
            adapter.sync_guest(&record.instance_id)?;
            adapter.stop_sandbox(&record.instance_id)?;
            true
        }
        "Error" => {
            adapter.stop_sandbox(&record.instance_id)?;
            false
        }
        "Stopped" => false,
        other => {
            return invalid_lifecycle(format!(
                "gateway instance '{}' has unsupported phase '{other}'",
                record.instance_id
            ));
        }
    };
    Ok(SandboxPowerSummary {
        name: record.name,
        managed_id: record.managed_id,
        gateway_name: record.gateway_name,
        instance_id: record.instance_id,
        previous_phase,
        phase: "Stopped".to_string(),
        synced,
    })
}

/// Start one ODS-managed sandbox.
///
/// A `Stopped` or `Error` sandbox is started and must report `Ready`
/// afterwards. An already-`Ready` sandbox is a no-op that only revalidates
/// the exact gateway identity. The managed record is unchanged.
pub fn start(
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    name: &str,
) -> Result<SandboxPowerSummary, SandboxError> {
    let store = SandboxStateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let (record, summary) = resolve_managed_power_target(&store, adapter, name, "started")?;
    let previous_phase = summary.phase.clone();
    match previous_phase.as_str() {
        "Ready" => {}
        "Stopped" | "Error" => {
            adapter.start_sandbox(&record.instance_id)?;
        }
        other => {
            return invalid_lifecycle(format!(
                "gateway instance '{}' has unsupported phase '{other}'",
                record.instance_id
            ));
        }
    }
    Ok(SandboxPowerSummary {
        name: record.name,
        managed_id: record.managed_id,
        gateway_name: record.gateway_name,
        instance_id: record.instance_id,
        previous_phase,
        phase: "Ready".to_string(),
        synced: false,
    })
}

#[derive(Serialize)]
struct SandboxReconciliationPlanHashInput<'a> {
    schema_version: u32,
    logical_name: &'a str,
    gateway_name: &'a str,
    instance_id: &'a str,
    creation_plan_hash: &'a Digest,
    commands: &'a [PlanCommand],
}

fn validate_gateway_summaries(summaries: &[GatewaySandbox]) -> Result<(), SandboxError> {
    crate::status::validate_gateway_summaries(summaries).map_err(gateway_lookup_error)
}

fn exact_gateway<'a>(
    summaries: &'a [GatewaySandbox],
    instance_id: &str,
    gateway_name: &str,
) -> Result<&'a GatewaySandbox, SandboxError> {
    crate::status::exact_gateway(summaries, instance_id, gateway_name).map_err(gateway_lookup_error)
}

fn sorted_providers(summary: &GatewaySandbox) -> Vec<String> {
    summary
        .attached_providers
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn choose_gateway_name(
    state: &SandboxState,
    summaries: &[GatewaySandbox],
    prefix: &str,
    logical_name: &str,
    explicit_name: Option<&str>,
) -> Result<String, SandboxError> {
    let used_by_state = state
        .sandboxes
        .iter()
        .map(|sandbox| sandbox.gateway_name.as_str())
        .collect::<BTreeSet<_>>();
    let used_by_gateway = summaries
        .iter()
        .map(|summary| summary.name.as_str())
        .collect::<BTreeSet<_>>();

    if let Some(name) = explicit_name {
        validate_identifier(name, "gateway name")?;
        if name.len() > OPENSHELL_NAME_MAX_BYTES {
            return invalid_lifecycle(format!(
                "gateway name '{name}' exceeds OpenShell's {OPENSHELL_NAME_MAX_BYTES}-character limit"
            ));
        }
        if used_by_state.contains(name) || used_by_gateway.contains(name) {
            return invalid_lifecycle(format!("gateway physical name '{name}' is already in use"));
        }
        return Ok(name.to_string());
    }

    let suffix_capacity = OPENSHELL_NAME_MAX_BYTES
        .checked_sub(prefix.len() + 1)
        .filter(|capacity| *capacity >= GATEWAY_NAME_MIN_SUFFIX_BYTES)
        .ok_or_else(|| SandboxError::State {
            message: format!(
                "template gateway name prefix '{prefix}' leaves no room for a unique suffix within OpenShell's {OPENSHELL_NAME_MAX_BYTES}-character limit"
            ),
        })?;

    let nanoseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| SandboxError::State {
            message: format!("system clock is before the Unix epoch: {error}"),
        })?
        .as_nanos();
    for attempt in 0_u32..8 {
        let seed = format!("{logical_name}:{nanoseconds}:{attempt}");
        let digest = Sha256::digest(seed.as_bytes());
        let suffix = format!("{digest:x}");
        let candidate = format!("{prefix}-{}", &suffix[..suffix_capacity]);
        if !used_by_state.contains(candidate.as_str())
            && !used_by_gateway.contains(candidate.as_str())
        {
            return Ok(candidate);
        }
    }
    invalid_lifecycle("could not choose a unique gateway physical name")
}

fn validate_instance_id(value: &str) -> Result<(), SandboxError> {
    if !crate::status::is_safe_sandbox_id(value) {
        return invalid_lifecycle("gateway returned an unsafe sandbox instance ID");
    }
    Ok(())
}

pub(crate) fn provider_setup_already_present(
    command: &PlanCommand,
    providers: &[Provider],
    verified_provider_ids: &BTreeSet<String>,
) -> bool {
    match command {
        PlanCommand::RenderProviderProfile { source, .. } => providers.iter().any(|provider| {
            verified_provider_ids.contains(&provider.id)
                && provider.source.as_str() == source.as_str()
        }),
        PlanCommand::ProfileLint { profile_hash, .. }
        | PlanCommand::ProfileImport { profile_hash, .. } => providers.iter().any(|provider| {
            verified_provider_ids.contains(&provider.id) && provider.profile_hash == *profile_hash
        }),
        PlanCommand::ProviderCreate {
            name,
            provider_type,
            ..
        } => providers.iter().any(|provider| {
            verified_provider_ids.contains(&provider.id)
                && provider.provider_name == *name
                && provider.provider_type == *provider_type
        }),
        _ => false,
    }
}

fn verified_provider_ids(
    repository_root: &Path,
    manifest: &CatalogManifest,
    template_name: &str,
    host_config: &HostConfig,
    adapter: &dyn OpenShellAdapter,
) -> Result<BTreeSet<String>, SandboxError> {
    let template = manifest.template(template_name)?;
    let gateway_providers = adapter.list_providers()?;
    let mut names = BTreeSet::new();
    for provider in &gateway_providers {
        if !names.insert(provider.name.as_str()) {
            return invalid_lifecycle(format!(
                "gateway returned a duplicate provider name '{}'",
                provider.name
            ));
        }
    }

    let provider_statuses = crate::status::provider_statuses(
        repository_root,
        template,
        host_config,
        &gateway_providers,
        adapter,
    )?;
    let mut verified = BTreeSet::new();
    for provider in &template.providers {
        let Some(provider_status) = provider_statuses
            .iter()
            .find(|status| status.id == provider.id)
        else {
            continue;
        };
        if provider_status.present && provider_status.identity == ProviderIdentityStatus::Mismatch {
            if provider_status.detail == "same-name provider has a different provider type" {
                return invalid_lifecycle(format!(
                    "provider '{}' has a different type in the gateway",
                    provider.provider_name
                ));
            }
            return invalid_lifecycle(format!(
                "provider '{}' does not match the pinned catalog template",
                provider.provider_name
            ));
        }
        if provider_status.identity == ProviderIdentityStatus::Verified {
            verified.insert(provider.id.clone());
        }
    }
    Ok(verified)
}

fn expected_provider_names(template: &crate::catalog::SandboxTemplate) -> BTreeSet<String> {
    verify::provider_names(&template.providers)
}

fn expected_provider_identities(
    template: &crate::catalog::SandboxTemplate,
    repository_root: &Path,
    host_config: &HostConfig,
) -> Result<Vec<ProviderIdentity>, SandboxError> {
    plan::rendered_provider_identities(repository_root, template, &template.providers, host_config)
        .map_err(SandboxError::Plan)
}

fn policy_needs_reconciliation(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    gateway_name: &str,
    expected_policy: &PolicyArtifact,
) -> Result<bool, SandboxError> {
    let expected_hash =
        crate::manifest::policy_semantic_hash_for_artifact(repository_root, expected_policy)?;
    let actual_text = adapter.read_base_policy(gateway_name)?;
    let actual_hash = crate::manifest::policy_semantic_hash_text(&actual_text)?;
    Ok(actual_hash != expected_hash)
}

fn guest_file_reconciliations(
    adapter: &dyn OpenShellAdapter,
    template: &crate::catalog::SandboxTemplate,
    gateway_name: &str,
) -> Result<Vec<GuestFileReconciliation>, SandboxError> {
    let files = crate::manifest::all_guest_files(&template.guest_adapter, &template.guest_files);
    let mut reconciliations = Vec::new();
    for file in files {
        let actual_hash = adapter.read_guest_file_hash(gateway_name, &file.destination);
        let actual_mode = adapter.read_guest_file_mode(gateway_name, &file.destination);
        let needs_upload = match actual_hash {
            Ok(output) => parse_sha256_output(&output, &file.destination)? != file.hash.to_string(),
            Err(_) => true,
        };
        let needs_mode = match actual_mode {
            Ok(output) => {
                parse_mode_output(&output)?
                    != u32::from_str_radix(file.mode.as_ref(), 8).map_err(|_| {
                        SandboxError::Validation {
                            message: format!(
                                "invalid file mode in template: {}",
                                file.mode.as_ref()
                            ),
                        }
                    })?
            }
            Err(_) => true,
        };
        reconciliations.push(GuestFileReconciliation {
            source: file.source,
            destination: file.destination,
            mode: file.mode,
            needs_upload,
            needs_mode,
        });
    }
    Ok(reconciliations)
}

fn verify_sandbox(
    repository_root: &Path,
    manifest: &CatalogManifest,
    host_config: &HostConfig,
    adapter: &dyn OpenShellAdapter,
    sandbox: &SandboxRecord,
) -> Result<SandboxVerificationReport, SandboxError> {
    let template = manifest.template(&sandbox.template_name)?;
    let plan = SandboxCreationPlan::new(
        repository_root,
        manifest,
        &sandbox.template_name,
        host_config,
        &sandbox.name,
        &sandbox.gateway_name,
    )?;
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let summary = exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;

    let mut checks = Vec::new();
    push_state_check(
        &mut checks,
        "exact-instance",
        true,
        format!(
            "gateway reports physical name '{}' for exact instance '{}'",
            sandbox.gateway_name, sandbox.instance_id
        ),
    );
    push_state_check(
        &mut checks,
        "transaction-phase",
        matches!(
            sandbox.transaction_phase,
            TransactionPhase::Verifying | TransactionPhase::Complete
        ),
        format!("phase is {:?}", sandbox.transaction_phase),
    );
    push_state_check(
        &mut checks,
        "provenance",
        sandbox.provenance == Provenance::OdsCreated,
        format!("provenance is {:?}", sandbox.provenance),
    );
    push_state_check(
        &mut checks,
        "catalog-digest",
        sandbox.catalog_digest == plan.catalog_digest,
        format!("expected {}", plan.catalog_digest),
    );
    push_state_check(
        &mut checks,
        "template-digest",
        sandbox.template_digest == plan.template_digest,
        format!("expected {}", plan.template_digest),
    );
    push_state_check(
        &mut checks,
        "plan-hash",
        sandbox.plan_hash.as_ref() == Some(&plan.plan_hash),
        format!("expected {}", plan.plan_hash),
    );
    push_state_check(
        &mut checks,
        "resolved-image",
        sandbox.resolved_image_digest == template.image.index_digest,
        format!("expected {}", template.image.index_digest),
    );

    let expected_provider_identities =
        expected_provider_identities(template, repository_root, host_config)?;
    push_state_check(
        &mut checks,
        "provider-identity",
        sandbox.provider_identities == expected_provider_identities,
        "provider identities match the pinned catalog template".to_string(),
    );
    let expected_providers = expected_provider_names(template);
    let actual_providers = summary
        .attached_providers
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    push_state_check(
        &mut checks,
        "provider-attachment",
        actual_providers == expected_providers,
        format!(
            "expected [{}]; found [{}]",
            expected_providers
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
            summary.attached_providers.join(", ")
        ),
    );

    push_adapter_check(
        &mut checks,
        "openshell-cli-version",
        adapter
            .cli_version()
            .map(|version| version == template.openshell_cli.version),
        format!("expected {}", template.openshell_cli.version),
    );
    push_adapter_check(
        &mut checks,
        "gateway-reachable",
        adapter.gateway_reachable(),
        "gateway reachable".to_string(),
    );

    let expected_identity = VmImageIdentity {
        image_reference: crate::manifest::image_reference(&template.image),
        image_identity: expected_vm_image_identity(
            &template.openshell_cli.version,
            &template.image.index_digest,
            &host_config.vm.image_account,
        ),
    };
    push_adapter_check(
        &mut checks,
        "vm-image-identity",
        adapter
            .read_vm_image_identity(&sandbox.instance_id)
            .map(|identity| identity == Some(expected_identity)),
        "host-side image identity matches the pinned template".to_string(),
    );

    verify_policy(
        repository_root,
        adapter,
        manifest,
        &sandbox.template_name,
        &sandbox.gateway_name,
        &mut checks,
    )?;
    verify_guest_files(adapter, template, &sandbox.gateway_name, &mut checks);
    verify_tools(
        repository_root,
        adapter,
        template,
        &sandbox.gateway_name,
        &mut checks,
    )?;

    let status = if checks
        .iter()
        .all(|check| check.status == SandboxCheckStatus::Ok)
    {
        SandboxVerificationStatus::Healthy
    } else {
        SandboxVerificationStatus::Unhealthy
    };
    Ok(SandboxVerificationReport {
        name: sandbox.name.clone(),
        instance_id: sandbox.instance_id.clone(),
        status,
        checks,
    })
}

fn push_state_check(
    checks: &mut Vec<SandboxVerificationCheck>,
    name: &str,
    ok: bool,
    detail: String,
) {
    checks.push(SandboxVerificationCheck {
        name: name.to_string(),
        status: if ok {
            SandboxCheckStatus::Ok
        } else {
            SandboxCheckStatus::Drift
        },
        detail,
    });
}

fn push_adapter_check(
    checks: &mut Vec<SandboxVerificationCheck>,
    name: &str,
    result: Result<bool, impl Into<SandboxError>>,
    ok_detail: String,
) {
    let (status, detail) = match result {
        Ok(true) => (SandboxCheckStatus::Ok, ok_detail),
        Ok(false) => (SandboxCheckStatus::Drift, ok_detail),
        Err(error) => (SandboxCheckStatus::Unauditable, error.into().to_string()),
    };
    checks.push(SandboxVerificationCheck {
        name: name.to_string(),
        status,
        detail,
    });
}

fn verify_policy(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    manifest: &CatalogManifest,
    template_name: &str,
    gateway_name: &str,
    checks: &mut Vec<SandboxVerificationCheck>,
) -> Result<(), SandboxError> {
    let template = manifest.template(template_name)?;
    let policy = &template.policy;
    let expected_path = policy.source.as_ref().trim_start_matches("repo://");
    let expected_text = fs::read_to_string(repository_root.join(expected_path))?;
    let expected_hash = crate::manifest::policy_semantic_hash_text(&expected_text)?;
    match adapter.read_base_policy(gateway_name) {
        Ok(text) => {
            let actual_hash = crate::manifest::policy_semantic_hash_text(&text)?;
            push_state_check(
                checks,
                "base-policy",
                actual_hash == expected_hash,
                format!("expected {expected_hash}"),
            );
        }
        Err(error) => push_adapter_check(
            checks,
            "base-policy",
            Err::<bool, SandboxError>(error.into()),
            String::new(),
        ),
    }

    let expected_names = network_policy_names(&expected_text)?;
    let provider_names = expected_provider_names(template);
    let mut expected_effective_names = expected_names;
    for provider in provider_names {
        expected_effective_names.insert(verify::provider_policy_key(&provider));
    }
    match adapter.read_effective_policy(gateway_name) {
        Ok(text) => {
            let actual_names = network_policy_names(&text)?;
            let missing = expected_effective_names
                .difference(&actual_names)
                .cloned()
                .collect::<Vec<_>>();
            let extra = actual_names
                .difference(&expected_effective_names)
                .cloned()
                .collect::<Vec<_>>();
            push_state_check(
                checks,
                "effective-policy",
                missing.is_empty() && extra.is_empty(),
                format!(
                    "missing [{}]; unknown extra [{}]",
                    missing.join(", "),
                    extra.join(", ")
                ),
            );
        }
        Err(error) => push_adapter_check(
            checks,
            "effective-policy",
            Err::<bool, SandboxError>(error.into()),
            String::new(),
        ),
    }
    Ok(())
}

fn verify_guest_files(
    adapter: &dyn OpenShellAdapter,
    template: &crate::catalog::SandboxTemplate,
    gateway_name: &str,
    checks: &mut Vec<SandboxVerificationCheck>,
) {
    for probe in verify::probe_guest_files(adapter, gateway_name, template) {
        let file = probe.file;
        let hash_result = probe.hash;
        let mode_result = probe.mode;
        let expected_mode = u32::from_str_radix(file.mode.as_ref(), 8).unwrap_or_default();
        let ok = matches!((&hash_result, &mode_result), (Ok(hash), Ok(mode)) if *hash == file.hash.to_string() && *mode == expected_mode);
        let detail = if ok {
            "hash and mode match the template".to_string()
        } else {
            format!(
                "expected hash {} and mode {}; found {:?} and {:?}",
                file.hash,
                file.mode.as_ref(),
                hash_result.as_deref().unwrap_or("unavailable"),
                mode_result
            )
        };
        let status = if hash_result.is_err() || mode_result.is_err() {
            SandboxCheckStatus::Unauditable
        } else if ok {
            SandboxCheckStatus::Ok
        } else {
            SandboxCheckStatus::Drift
        };
        checks.push(SandboxVerificationCheck {
            name: format!("guest-file:{}", file.destination.as_ref()),
            status,
            detail,
        });
    }
}

fn verify_tools(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    template: &crate::catalog::SandboxTemplate,
    gateway_name: &str,
    checks: &mut Vec<SandboxVerificationCheck>,
) -> Result<(), SandboxError> {
    let config = verify::read_mise_config(template, repository_root).map_err(verification_error)?;
    let actual_tools =
        match verify::read_mise_tools(adapter, gateway_name).map_err(verification_error)? {
            Ok(tools) => Some(tools),
            Err(error) => {
                checks.push(SandboxVerificationCheck {
                    name: "mise-tools".to_string(),
                    status: SandboxCheckStatus::Unauditable,
                    detail: error.to_string(),
                });
                return Ok(());
            }
        };

    for (name, expected) in config.tools {
        let ok = actual_tools
            .as_ref()
            .and_then(|tools| tools.get(&name))
            .and_then(|entries| verify::select_requested_tool(entries, &expected))
            .is_some_and(|tool| tool.installed && tool.active);
        checks.push(SandboxVerificationCheck {
            name: format!("mise-tool:{name}"),
            status: if ok {
                SandboxCheckStatus::Ok
            } else {
                SandboxCheckStatus::Drift
            },
            detail: format!("expected requested version {expected}"),
        });
    }
    Ok(())
}

fn network_policy_names(policy: &str) -> Result<BTreeSet<String>, SandboxError> {
    verify::network_policy_names(policy).map_err(verification_error)
}

fn managed_id_from_instance_id(instance_id: &str) -> String {
    let digest = Sha256::digest(instance_id.as_bytes());
    format!("sbx_{:x}", digest)
}

fn validate_catalog_source(value: &str) -> Result<(), SandboxError> {
    crate::checkout::validate_https_source(value).map_err(|error| SandboxError::State {
        message: format!("sandbox has an invalid catalog source: {error}"),
    })
}

fn validate_git_ref(value: &str) -> Result<(), SandboxError> {
    crate::checkout::validate_git_ref(value).map_err(|error| SandboxError::State {
        message: format!("sandbox has an invalid catalog ref: {error}"),
    })
}

fn validate_commit(value: &str) -> Result<(), SandboxError> {
    crate::checkout::validate_commit(value).map_err(|error| SandboxError::State {
        message: format!("sandbox has an invalid catalog commit: {error}"),
    })
}

fn validate_identifier(value: &str, label: &str) -> Result<(), SandboxError> {
    if value.is_empty()
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.trim() != value
        || value.len() > MAX_STRING_BYTES
    {
        return invalid_state(format!("sandbox has an invalid {label}"));
    }
    Ok(())
}
