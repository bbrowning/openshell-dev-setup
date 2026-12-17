use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha256Digest, Sha256};

use crate::execution::{ExecutionContext, ExecutionError, ExecutionOutcome, PlanExecutor};
use crate::host_state::{
    ApprovedRequest, BackupMetadata, HostStateError, HostStateStore, Provenance, ProviderIdentity,
    RestoreMetadata, Timestamp, TransactionPhase,
};
use crate::manifest::{
    Digest, Manifest as LegacyManifest, ManifestError, PolicyArtifact, PolicyVariant, Provider,
    Role as LegacyRole, RoleConfig as LegacyRoleConfig,
};
use crate::migration::{self, MigrationError};
use crate::plan::{self, GuestFileReconciliation, HostConfig, PlanCommand};
use crate::status::{
    expected_vm_image_identity, GatewayLookupError, GatewaySandbox, OpenShellAdapter,
    ProviderIdentityStatus, StatusError, VmImageIdentity, OPENSHELL_NAME_MAX_BYTES,
};
use crate::verify::{self, parse_mode_output, parse_sha256_output, VerificationError};

pub const TIER1_STATE_SCHEMA_VERSION: u32 = 2;
pub const TIER1_MANIFEST_SCHEMA_VERSION: u32 = 2;
const STATE_FILE_NAME: &str = "state.yaml";
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;
const MANIFEST_FILE_NAME: &str = "ods.lock.yaml";
const GATEWAY_NAME_MIN_SUFFIX_BYTES: usize = 6;

#[derive(Debug, thiserror::Error)]
pub enum Tier1Error {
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
    #[error(transparent)]
    Migration(#[from] MigrationError),
    #[error("invalid tier1 state: {message}")]
    State { message: String },
    #[error("invalid tier1 template manifest: {message}")]
    Template { message: String },
    #[error("tier1 sandbox name '{name}' is not managed")]
    NameNotFound { name: String },
    #[error("tier1 sandbox name '{name}' is ambiguous")]
    NameAmbiguous { name: String },
    #[error("tier1 managed ID '{managed_id}' is not managed")]
    ManagedIdNotFound { managed_id: String },
    #[error("tier1 instance ID '{instance_id}' is not managed")]
    InstanceNotFound { instance_id: String },
    #[error("invalid tier1 lifecycle input: {message}")]
    Validation { message: String },
}

fn invalid_lifecycle<T>(message: impl Into<String>) -> Result<T, Tier1Error> {
    Err(Tier1Error::Validation {
        message: message.into(),
    })
}

fn invalid_state<T>(message: impl Into<String>) -> Result<T, Tier1Error> {
    Err(Tier1Error::State {
        message: message.into(),
    })
}

fn invalid_template<T>(message: impl Into<String>) -> Result<T, Tier1Error> {
    Err(Tier1Error::Template {
        message: message.into(),
    })
}

fn template_manifest_error(error: ManifestError) -> Tier1Error {
    match error {
        ManifestError::Validation { message } => Tier1Error::Template { message },
        error => Tier1Error::Manifest(error),
    }
}

fn verification_error(error: VerificationError) -> Tier1Error {
    match error {
        VerificationError::Validation { message } => Tier1Error::Validation { message },
        VerificationError::Json(error) => Tier1Error::Json(error),
        VerificationError::Io(error) => Tier1Error::Io(error),
        VerificationError::Toml(error) => Tier1Error::Toml(error),
        VerificationError::Status(error) => Tier1Error::Status(error),
        VerificationError::Manifest(error) => Tier1Error::Manifest(error),
        VerificationError::Plan(error) => Tier1Error::Plan(error),
    }
}

fn gateway_lookup_error(error: GatewayLookupError) -> Tier1Error {
    match error {
        GatewayLookupError::DuplicateId { id } => Tier1Error::Validation {
            message: format!("gateway returned a duplicate sandbox instance ID '{id}'"),
        },
        GatewayLookupError::DuplicateName { name } => Tier1Error::Validation {
            message: format!("gateway returned a duplicate sandbox physical name '{name}'"),
        },
        GatewayLookupError::NotFound { instance_id } => Tier1Error::InstanceNotFound {
            instance_id,
        },
        GatewayLookupError::UnexpectedName {
            instance_id,
            expected_name,
            actual_name,
        } => Tier1Error::Validation {
            message: format!(
                "exact sandbox '{instance_id}' has physical name '{actual_name}' instead of '{expected_name}'"
            ),
        },
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tier1State {
    pub schema_version: u32,
    pub sandboxes: Vec<Tier1Sandbox>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tier1Sandbox {
    pub managed_id: String,
    pub name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub provenance: Provenance,
    pub transaction_phase: TransactionPhase,
    pub manifest_digest: Digest,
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

impl Tier1State {
    pub fn empty() -> Self {
        Self {
            schema_version: TIER1_STATE_SCHEMA_VERSION,
            sandboxes: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), Tier1Error> {
        if self.schema_version != TIER1_STATE_SCHEMA_VERSION {
            return invalid_state(format!(
                "unsupported tier1 state schema version {}",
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

    pub fn find_by_name(&self, name: &str) -> Result<&Tier1Sandbox, Tier1Error> {
        let mut matches = self.sandboxes.iter().filter(|sandbox| sandbox.name == name);
        let Some(sandbox) = matches.next() else {
            return Err(Tier1Error::NameNotFound {
                name: name.to_string(),
            });
        };
        if matches.next().is_some() {
            return Err(Tier1Error::NameAmbiguous {
                name: name.to_string(),
            });
        }
        Ok(sandbox)
    }

    pub fn find_by_instance(&self, instance_id: &str) -> Result<&Tier1Sandbox, Tier1Error> {
        self.sandboxes
            .iter()
            .find(|sandbox| sandbox.instance_id == instance_id)
            .ok_or_else(|| Tier1Error::InstanceNotFound {
                instance_id: instance_id.to_string(),
            })
    }

    pub fn rename(&mut self, managed_id: &str, new_name: &str) -> Result<(), Tier1Error> {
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

    pub fn insert(&mut self, sandbox: Tier1Sandbox) -> Result<(), Tier1Error> {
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
    ) -> Result<&mut Tier1Sandbox, Tier1Error> {
        self.sandboxes
            .iter_mut()
            .find(|sandbox| sandbox.managed_id == managed_id)
            .ok_or_else(|| Tier1Error::ManagedIdNotFound {
                managed_id: managed_id.to_string(),
            })
    }

    pub fn remove(&mut self, managed_id: &str) -> Result<Tier1Sandbox, Tier1Error> {
        let index = self
            .sandboxes
            .iter()
            .position(|sandbox| sandbox.managed_id == managed_id)
            .ok_or_else(|| Tier1Error::ManagedIdNotFound {
                managed_id: managed_id.to_string(),
            })?;
        let removed = self.sandboxes.remove(index);
        self.validate()?;
        Ok(removed)
    }
}

impl Tier1Sandbox {
    fn validate(&self) -> Result<(), Tier1Error> {
        self.created_at.validate()?;
        self.updated_at.validate()?;
        if self.updated_at < self.created_at {
            return invalid_state(format!(
                "sandbox '{}' has an update timestamp before its creation timestamp",
                self.name
            ));
        }

        validate_identifier(&self.managed_id, "managed ID")?;
        if !self.managed_id.starts_with("t1_") {
            return invalid_state(format!(
                "managed ID '{}' must use the t1_ prefix",
                self.managed_id
            ));
        }
        let encoded = &self.managed_id["t1_".len()..];
        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return invalid_state(format!(
                "managed ID '{}' must contain 64 lowercase hexadecimal characters after t1_",
                self.managed_id
            ));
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
pub struct Tier1StateStore {
    inner: HostStateStore,
}

impl Tier1StateStore {
    pub fn new(state_directory: impl Into<PathBuf>) -> Self {
        Self {
            inner: HostStateStore::new(state_directory),
        }
    }

    pub fn for_home(home: &Path) -> Self {
        Self::new(home.join(".local/state/ods"))
    }

    pub fn read(&self) -> Result<Option<Tier1State>, Tier1Error> {
        let Some(schema) = self
            .inner
            .read_yaml_file::<StateSchemaVersion>(STATE_FILE_NAME, MAX_STATE_BYTES)?
        else {
            return Ok(None);
        };
        match schema.schema_version {
            TIER1_STATE_SCHEMA_VERSION => self
                .inner
                .read_yaml_file::<Tier1State>(STATE_FILE_NAME, MAX_STATE_BYTES)?
                .map(|state| {
                    state.validate()?;
                    Ok(state)
                })
                .transpose(),
            1 => invalid_state(
                "tier1 state uses schema v1; named lifecycle requires schema v2 state",
            ),
            version => invalid_state(format!("unsupported tier1 state schema version {version}")),
        }
    }

    pub fn try_mutate(
        &self,
        operation: impl FnOnce(Option<Tier1State>) -> Result<Tier1State, Tier1Error>,
    ) -> Result<Tier1State, Tier1Error> {
        let _guard = self.inner.try_acquire_mutation_lock()?;
        let current = self.read()?;
        let next = operation(current)?;
        next.validate()?;
        self.inner
            .write_yaml_file(STATE_FILE_NAME, &next, MAX_STATE_BYTES, |_| Ok(()))?;
        Ok(next)
    }

    fn write(&self, state: &Tier1State) -> Result<(), Tier1Error> {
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
pub enum Tier1ListFilter {
    All,
    Managed,
    Foreign,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1ListEntry {
    pub kind: Tier1EntryKind,
    pub name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub phase: String,
    pub attached_providers: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Tier1EntryKind {
    Managed,
    Foreign,
}

impl Tier1EntryKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Foreign => "foreign",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1ShowRecord {
    pub sandbox: Tier1Sandbox,
    pub phase: String,
    pub attached_providers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1CreateSummary {
    pub name: String,
    pub managed_id: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub plan_hash: Digest,
    pub transaction_phase: TransactionPhase,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier1CheckStatus {
    Ok,
    Drift,
    Unauditable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1VerificationCheck {
    pub name: String,
    pub status: Tier1CheckStatus,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier1VerificationStatus {
    Healthy,
    Unhealthy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1VerificationReport {
    pub name: String,
    pub instance_id: String,
    pub status: Tier1VerificationStatus,
    pub checks: Vec<Tier1VerificationCheck>,
}

impl Tier1VerificationReport {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 verify\n");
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

impl Tier1VerificationStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
        }
    }
}

impl Tier1CheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Drift => "drift",
            Self::Unauditable => "unauditable",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1CreationPlan {
    pub logical_name: String,
    pub gateway_name: String,
    pub template_name: String,
    pub template_digest: Digest,
    pub manifest_digest: Digest,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: Digest,
    pub execution_manifest: LegacyManifest,
}

impl Tier1CreationPlan {
    pub fn new(
        repository_root: &Path,
        templates: &Tier1TemplateManifest,
        host_config: &HostConfig,
        logical_name: &str,
        gateway_name: &str,
    ) -> Result<Self, Tier1Error> {
        let template_name = "tier1";
        let execution_manifest =
            templates.execution_manifest(repository_root, template_name, gateway_name)?;
        let legacy_plan = plan::render_prevalidated(
            repository_root,
            &execution_manifest,
            LegacyRole::Default,
            host_config,
        )?;
        let template_digest = templates.template_digest(template_name)?;
        let manifest_digest = templates.semantic_digest()?;
        let input = Tier1CreationPlanHashInput {
            schema_version: TIER1_MANIFEST_SCHEMA_VERSION,
            gateway_name,
            template_name,
            template_digest: &template_digest,
            manifest_digest: &manifest_digest,
            image_reference: &legacy_plan.image_reference,
            policy_variant: legacy_plan.policy_variant.as_deref(),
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
            manifest_digest,
            commands: legacy_plan.commands.clone(),
            plan_hash: Digest::from_sha256_bytes(&canonical),
            execution_manifest,
        })
    }
}

#[derive(Serialize)]
struct Tier1CreationPlanHashInput<'a> {
    schema_version: u32,
    gateway_name: &'a str,
    template_name: &'a str,
    template_digest: &'a Digest,
    manifest_digest: &'a Digest,
    image_reference: &'a str,
    policy_variant: Option<&'a str>,
    policy: &'a PolicyArtifact,
    resources: &'a crate::manifest::Resources,
    commands: &'a [PlanCommand],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1ReconciliationPlan {
    pub logical_name: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub creation_plan_hash: Digest,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1ReconciliationSummary {
    pub name: String,
    pub instance_id: String,
    pub gateway_name: String,
    pub reconciliation_plan_hash: Digest,
    pub command_count: usize,
    pub report: Tier1VerificationReport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier1BackupSelector<'a> {
    Name(&'a str),
    Instance(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier1BackupSourceKind {
    Managed,
    Foreign,
}

impl Tier1BackupSourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Managed => "managed",
            Self::Foreign => "foreign",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1BackupSummary {
    pub source_kind: Tier1BackupSourceKind,
    pub logical_name: Option<String>,
    pub gateway_name: String,
    pub instance_id: String,
    pub backup: migration::SourceBackup,
}

impl Tier1BackupSummary {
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
    store: &Tier1StateStore,
    adapter: &dyn OpenShellAdapter,
    filter: Tier1ListFilter,
) -> Result<Vec<Tier1ListEntry>, Tier1Error> {
    let state = store.read()?.unwrap_or_else(Tier1State::empty);
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;

    let mut entries = Vec::new();
    if filter != Tier1ListFilter::Foreign {
        for sandbox in &state.sandboxes {
            let summary = exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;
            entries.push(Tier1ListEntry {
                kind: Tier1EntryKind::Managed,
                name: sandbox.name.clone(),
                gateway_name: sandbox.gateway_name.clone(),
                instance_id: sandbox.instance_id.clone(),
                phase: summary.phase.clone(),
                attached_providers: sorted_providers(summary),
            });
        }
    }
    if filter != Tier1ListFilter::Managed {
        let managed_instance_ids = state
            .sandboxes
            .iter()
            .map(|sandbox| sandbox.instance_id.as_str())
            .collect::<BTreeSet<_>>();
        for summary in &summaries {
            if managed_instance_ids.contains(summary.id.as_str()) {
                continue;
            }
            entries.push(Tier1ListEntry {
                kind: Tier1EntryKind::Foreign,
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
    store: &Tier1StateStore,
    adapter: &dyn OpenShellAdapter,
    name: &str,
) -> Result<Tier1ShowRecord, Tier1Error> {
    let state = store.read()?.ok_or_else(|| Tier1Error::NameNotFound {
        name: name.to_string(),
    })?;
    let sandbox = state.find_by_name(name)?.clone();
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let summary = exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;

    Ok(Tier1ShowRecord {
        sandbox,
        phase: summary.phase.clone(),
        attached_providers: sorted_providers(summary),
    })
}

pub fn rename(
    store: &Tier1StateStore,
    name: &str,
    new_name: &str,
) -> Result<Tier1Sandbox, Tier1Error> {
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| Tier1Error::NameNotFound {
        name: name.to_string(),
    })?;
    let managed_id = state.find_by_name(name)?.managed_id.clone();
    state.rename(&managed_id, new_name)?;
    store.write(&state)?;
    Ok(state.find_by_name(new_name)?.clone())
}

#[allow(clippy::too_many_arguments)]
pub fn create(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    name: &str,
    gateway_name: Option<&str>,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<Tier1CreateSummary, Tier1Error> {
    validate_identifier(name, "logical name")?;
    templates.validate(repository_root)?;
    let store = Tier1StateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.unwrap_or_else(Tier1State::empty);
    if state.sandboxes.iter().any(|sandbox| sandbox.name == name) {
        return invalid_lifecycle(format!("logical name '{name}' is already in use"));
    }

    if adapter.cli_version()? != templates.openshell_cli.version {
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
        templates.template("tier1")?.gateway_name_prefix.as_str(),
        name,
        gateway_name,
    )?;
    let plan =
        Tier1CreationPlan::new(repository_root, templates, host_config, name, &gateway_name)?;
    let verified_provider_ids =
        verified_provider_ids(repository_root, templates, host_config, adapter)?;

    let mut instance_id = None;
    let context = ExecutionContext {
        repository_root,
        manifest: &plan.execution_manifest,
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
            let sandbox = Tier1Sandbox {
                managed_id: managed_id_from_instance_id(&created_instance_id),
                name: name.to_string(),
                gateway_name: gateway_name.clone(),
                instance_id: created_instance_id,
                provenance: Provenance::OdsCreated,
                transaction_phase: TransactionPhase::Creating,
                manifest_digest: plan.manifest_digest.clone(),
                template_name: plan.template_name.clone(),
                template_digest: plan.template_digest.clone(),
                plan_hash: Some(plan.plan_hash.clone()),
                resolved_image_digest: plan.execution_manifest.image.index_digest.clone(),
                provider_identities: expected_provider_identities(
                    &plan,
                    repository_root,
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
        if provider_setup_already_present(
            command,
            &plan.execution_manifest,
            LegacyRole::Default,
            &verified_provider_ids,
        ) {
            continue;
        }
        executor.execute(command, context)?;
    }

    let instance_id = instance_id.ok_or_else(|| Tier1Error::Validation {
        message: "creation plan completed without creating a sandbox".to_string(),
    })?;
    let summaries = adapter.list_sandboxes()?;
    validate_gateway_summaries(&summaries)?;
    let summary = exact_gateway(&summaries, &instance_id, &gateway_name)?;
    let expected_providers = expected_provider_names(&plan.execution_manifest)?;
    if summary.attached_providers.iter().collect::<BTreeSet<_>>()
        != expected_providers.iter().collect::<BTreeSet<_>>()
    {
        return invalid_lifecycle("created sandbox is missing expected provider attachments");
    }

    let sandbox = state
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.instance_id == instance_id)
        .ok_or_else(|| Tier1Error::InstanceNotFound {
            instance_id: instance_id.clone(),
        })?;
    sandbox.transaction_phase = TransactionPhase::Verifying;
    sandbox.updated_at = Timestamp::now()?;
    let managed_id = sandbox.managed_id.clone();
    let transaction_phase = sandbox.transaction_phase;
    store.write(&state)?;

    Ok(Tier1CreateSummary {
        name: name.to_string(),
        managed_id,
        gateway_name,
        instance_id,
        plan_hash: plan.plan_hash,
        transaction_phase,
    })
}

pub fn verify(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    name: &str,
) -> Result<Tier1VerificationReport, Tier1Error> {
    let store = Tier1StateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| Tier1Error::NameNotFound {
        name: name.to_string(),
    })?;
    let sandbox = state.find_by_name(name)?.clone();
    let report = verify_sandbox(repository_root, templates, host_config, adapter, &sandbox)?;
    if report.status == Tier1VerificationStatus::Healthy
        && sandbox.transaction_phase == TransactionPhase::Verifying
    {
        let target = state
            .sandboxes
            .iter_mut()
            .find(|candidate| candidate.managed_id == sandbox.managed_id)
            .ok_or_else(|| Tier1Error::ManagedIdNotFound {
                managed_id: sandbox.managed_id.clone(),
            })?;
        target.transaction_phase = TransactionPhase::Complete;
        target.updated_at = Timestamp::now()?;
        store.write(&state)?;
    }
    Ok(report)
}

pub fn reconcile(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
    name: &str,
) -> Result<Tier1ReconciliationSummary, Tier1Error> {
    let store = Tier1StateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| Tier1Error::NameNotFound {
        name: name.to_string(),
    })?;
    let sandbox = state.find_by_name(name)?.clone();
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

    let creation_plan = Tier1CreationPlan::new(
        repository_root,
        templates,
        host_config,
        &sandbox.name,
        &sandbox.gateway_name,
    )?;
    if sandbox.plan_hash.as_ref() != Some(&creation_plan.plan_hash) {
        return invalid_lifecycle("sandbox creation plan does not match the reviewed template");
    }
    let policy = template_policy(templates)?;
    let policy_needs_reconciliation =
        policy_needs_reconciliation(repository_root, adapter, &sandbox.gateway_name, policy)?;
    let guest_files = guest_file_reconciliations(
        repository_root,
        adapter,
        &creation_plan.execution_manifest,
        &sandbox.gateway_name,
    )?;
    let expected_providers = expected_provider_names(&creation_plan.execution_manifest)?;
    let attached_providers = summaries
        .iter()
        .find(|summary| summary.id == sandbox.instance_id)
        .ok_or_else(|| Tier1Error::InstanceNotFound {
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

    let input = Tier1ReconciliationPlanHashInput {
        schema_version: TIER1_MANIFEST_SCHEMA_VERSION,
        logical_name: sandbox.name.as_str(),
        gateway_name: sandbox.gateway_name.as_str(),
        instance_id: sandbox.instance_id.as_str(),
        creation_plan_hash: &creation_plan.plan_hash,
        commands: &commands,
    };
    let canonical = serde_json::to_vec(&input)?;
    let reconciliation_plan = Tier1ReconciliationPlan {
        logical_name: sandbox.name.clone(),
        gateway_name: sandbox.gateway_name.clone(),
        instance_id: sandbox.instance_id.clone(),
        creation_plan_hash: creation_plan.plan_hash.clone(),
        plan_hash: Digest::from_sha256_bytes(&canonical),
        commands,
    };

    let context = ExecutionContext {
        repository_root,
        manifest: &creation_plan.execution_manifest,
        host_config,
    };
    for command in &reconciliation_plan.commands {
        let summaries = adapter.list_sandboxes()?;
        validate_gateway_summaries(&summaries)?;
        exact_gateway(&summaries, &sandbox.instance_id, &sandbox.gateway_name)?;
        executor.execute(command, context)?;
    }

    let report = verify_sandbox(repository_root, templates, host_config, adapter, &sandbox)?;
    if report.status != Tier1VerificationStatus::Healthy {
        return invalid_lifecycle(format!(
            "reconciliation did not restore a healthy sandbox:\n{}",
            report.human_readable()
        ));
    }
    let target = state
        .sandboxes
        .iter_mut()
        .find(|candidate| candidate.managed_id == sandbox.managed_id)
        .ok_or_else(|| Tier1Error::ManagedIdNotFound {
            managed_id: sandbox.managed_id.clone(),
        })?;
    if target.transaction_phase == TransactionPhase::Verifying {
        target.transaction_phase = TransactionPhase::Complete;
        target.updated_at = Timestamp::now()?;
        store.write(&state)?;
    }

    Ok(Tier1ReconciliationSummary {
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
    selector: Tier1BackupSelector<'_>,
    adapter: &dyn OpenShellAdapter,
) -> Result<Tier1BackupSummary, Tier1Error> {
    let store = Tier1StateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.unwrap_or_else(Tier1State::empty);

    let (source_kind, logical_name, managed_sandbox, source_instance_id, source_gateway_name) =
        match selector {
            Tier1BackupSelector::Name(name) => {
                let sandbox = state.find_by_name(name)?.clone();
                if sandbox.transaction_phase != TransactionPhase::Complete {
                    return invalid_lifecycle(format!(
                        "sandbox '{}' is in an incomplete transaction phase",
                        sandbox.name
                    ));
                }
                (
                    Tier1BackupSourceKind::Managed,
                    Some(sandbox.name.clone()),
                    Some(sandbox.clone()),
                    sandbox.instance_id.clone(),
                    sandbox.gateway_name.clone(),
                )
            }
            Tier1BackupSelector::Instance(instance_id) => {
                validate_instance_id(instance_id)?;
                let summaries = adapter.list_sandboxes()?;
                validate_gateway_summaries(&summaries)?;
                let matches = summaries
                    .iter()
                    .filter(|summary| summary.id == instance_id)
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    return Err(Tier1Error::InstanceNotFound {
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
                        Tier1BackupSourceKind::Managed,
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
                        Tier1BackupSourceKind::Foreign,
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
            .ok_or(Tier1Error::ManagedIdNotFound { managed_id })?;
        let timestamp = Timestamp::now()?;
        target.backup = Some(BackupMetadata {
            backup_id: backup.manifest.backup_id.clone(),
            checksum: backup.manifest.archive_sha256.clone(),
            created_at: timestamp,
        });
        target.updated_at = timestamp;
        store.write(&state)?;
    }

    Ok(Tier1BackupSummary {
        source_kind,
        logical_name,
        gateway_name: source_gateway_name.clone(),
        instance_id: source_instance_id.clone(),
        backup,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tier1RestoreSummary {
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
    pub verification: Tier1VerificationReport,
}

impl Tier1RestoreSummary {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 restore\n");
        output.push_str(&format!(
            "Status: restore applied; verification {}\n",
            self.verification.status.label()
        ));
        output.push_str("Mode: plan-hash-gated; exact-instance target\n");
        output.push_str("Schema version: 2\n");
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

pub fn restore(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    backup_id: &str,
    target_name: &str,
    plan_hash: &Digest,
) -> Result<Tier1RestoreSummary, Tier1Error> {
    // Recompute and fully re-verify the restore plan before any write; the
    // operator-accepted plan hash must match or restore fails closed.
    let plan = migration::restore_plan(repository_root, home, backup_id, target_name, adapter)?;
    if &plan.plan_hash != plan_hash {
        return invalid_lifecycle(format!(
            "the supplied plan hash {plan_hash} does not match the restore plan {}; restore was not started",
            plan.plan_hash
        ));
    }
    let counts = migration::restore_apply(home, &plan, adapter)?;
    adapter.sync_guest(&plan.target_instance_id)?;

    // Record the backup and the accepted restore plan before verification so
    // tier1 state is truthful even if verification reports drift.
    let timestamp = Timestamp::now()?;
    let recorded = record_restore(home, &plan, timestamp);
    if let Err(error) = recorded {
        return invalid_lifecycle(format!(
            "restore was applied to '{target_name}' but recording the restore in tier1 state failed: {error}; inspect 'ods t1 show --name {target_name}' and rerun 'ods t1 restore' once state is healthy"
        ));
    }

    let verification = verify(
        repository_root,
        templates,
        host_config,
        home,
        adapter,
        target_name,
    )?;

    Ok(Tier1RestoreSummary {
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
) -> Result<(), Tier1Error> {
    let store = Tier1StateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| Tier1Error::NameNotFound {
        name: plan.target_name.clone(),
    })?;
    let target = state
        .sandboxes
        .iter_mut()
        .find(|candidate| candidate.managed_id == plan.target_managed_id)
        .ok_or_else(|| Tier1Error::ManagedIdNotFound {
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
pub struct Tier1DeletionSummary {
    pub name: String,
    pub managed_id: String,
    pub gateway_name: String,
    pub instance_id: String,
    pub deletion_plan_hash: Digest,
    pub record_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tier1DeletionStep {
    Sync,
    Stop,
    Delete,
}

impl Tier1DeletionStep {
    fn label(&self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Stop => "stop",
            Self::Delete => "delete",
        }
    }
}

#[derive(Serialize)]
struct Tier1DeletionPlanHashInput<'a> {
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

/// Delete one ODS-managed tier1 record together with its exact gateway sandbox.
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
) -> Result<Tier1DeletionSummary, Tier1Error> {
    validate_instance_id(instance_id)?;
    let store = Tier1StateStore::for_home(home);
    let _guard = store.inner.try_acquire_mutation_lock()?;
    let mut state = store.read()?.ok_or_else(|| Tier1Error::NameNotFound {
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

    let steps: Vec<Tier1DeletionStep> = match matching.first() {
        Some(summary) => {
            if summary.name != record.gateway_name {
                return invalid_lifecycle(format!(
                    "gateway instance '{instance_id}' has physical name '{}' instead of '{}'",
                    summary.name, record.gateway_name
                ));
            }
            match summary.phase.as_str() {
                "Ready" => vec![
                    Tier1DeletionStep::Sync,
                    Tier1DeletionStep::Stop,
                    Tier1DeletionStep::Delete,
                ],
                "Stopped" if resuming => vec![Tier1DeletionStep::Delete],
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
        Digest::from_sha256_bytes(&serde_json::to_vec(&Tier1DeletionPlanHashInput {
            schema_version: TIER1_MANIFEST_SCHEMA_VERSION,
            managed_id: &record.managed_id,
            logical_name: &record.name,
            gateway_name: &record.gateway_name,
            instance_id: &record.instance_id,
            template_digest: &record.template_digest,
            creation_plan_hash: record.plan_hash.as_ref(),
            attached_providers: &attached_providers,
            steps: steps.iter().map(Tier1DeletionStep::label).collect(),
        })?);

    let record_only = steps.is_empty() && !resuming;
    if !resuming && !record_only {
        let target = state
            .sandboxes
            .iter_mut()
            .find(|candidate| candidate.managed_id == record.managed_id)
            .ok_or_else(|| Tier1Error::ManagedIdNotFound {
                managed_id: record.managed_id.clone(),
            })?;
        target.transaction_phase = TransactionPhase::Deleting;
        target.updated_at = Timestamp::now()?;
        store.write(&state)?;
    }

    for step in &steps {
        match step {
            Tier1DeletionStep::Sync => adapter.sync_guest(instance_id)?,
            Tier1DeletionStep::Stop => adapter.stop_sandbox(instance_id)?,
            Tier1DeletionStep::Delete => adapter.delete_sandbox(instance_id)?,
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

    Ok(Tier1DeletionSummary {
        name: record.name,
        managed_id: record.managed_id,
        gateway_name: record.gateway_name,
        instance_id: record.instance_id,
        deletion_plan_hash,
        record_only,
    })
}

#[derive(Serialize)]
struct Tier1ReconciliationPlanHashInput<'a> {
    schema_version: u32,
    logical_name: &'a str,
    gateway_name: &'a str,
    instance_id: &'a str,
    creation_plan_hash: &'a Digest,
    commands: &'a [PlanCommand],
}

fn validate_gateway_summaries(summaries: &[GatewaySandbox]) -> Result<(), Tier1Error> {
    crate::status::validate_gateway_summaries(summaries).map_err(gateway_lookup_error)
}

fn exact_gateway<'a>(
    summaries: &'a [GatewaySandbox],
    instance_id: &str,
    gateway_name: &str,
) -> Result<&'a GatewaySandbox, Tier1Error> {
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
    state: &Tier1State,
    summaries: &[GatewaySandbox],
    prefix: &str,
    logical_name: &str,
    explicit_name: Option<&str>,
) -> Result<String, Tier1Error> {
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
        .ok_or_else(|| Tier1Error::State {
            message: format!(
                "template gateway name prefix '{prefix}' leaves no room for a unique suffix within OpenShell's {OPENSHELL_NAME_MAX_BYTES}-character limit"
            ),
        })?;

    let nanoseconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| Tier1Error::State {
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

fn validate_instance_id(value: &str) -> Result<(), Tier1Error> {
    if !crate::status::is_safe_sandbox_id(value) {
        return invalid_lifecycle("gateway returned an unsafe sandbox instance ID");
    }
    Ok(())
}

pub(crate) fn provider_setup_already_present(
    command: &PlanCommand,
    manifest: &LegacyManifest,
    role: LegacyRole,
    verified_provider_ids: &BTreeSet<String>,
) -> bool {
    let Some(role_config) = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == role)
    else {
        return false;
    };

    match command {
        PlanCommand::RenderProviderProfile { source, .. } => {
            role_config.providers.iter().any(|provider| {
                verified_provider_ids.contains(&provider.id)
                    && provider.source.as_str() == source.as_str()
            })
        }
        PlanCommand::ProfileLint { profile_hash, .. }
        | PlanCommand::ProfileImport { profile_hash, .. } => {
            role_config.providers.iter().any(|provider| {
                verified_provider_ids.contains(&provider.id)
                    && provider.profile_hash == *profile_hash
            })
        }
        PlanCommand::ProviderCreate {
            name,
            provider_type,
            ..
        } => role_config.providers.iter().any(|provider| {
            verified_provider_ids.contains(&provider.id)
                && provider.provider_name == *name
                && provider.provider_type == *provider_type
        }),
        _ => false,
    }
}

fn verified_provider_ids(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    adapter: &dyn OpenShellAdapter,
) -> Result<BTreeSet<String>, Tier1Error> {
    let template = templates.template("tier1")?;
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

    let execution_manifest =
        templates.execution_manifest(repository_root, "tier1", "unused-name")?;
    let provider_statuses = crate::status::provider_statuses(
        repository_root,
        &execution_manifest,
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
                "provider '{}' does not match the reviewed profile",
                provider.provider_name
            ));
        }
        if provider_status.identity == ProviderIdentityStatus::Verified {
            verified.insert(provider.id.clone());
        }
    }
    Ok(verified)
}

fn expected_provider_names(manifest: &LegacyManifest) -> Result<BTreeSet<String>, Tier1Error> {
    let role = manifest
        .roles
        .iter()
        .find(|role| role.role == LegacyRole::Default)
        .ok_or_else(|| Tier1Error::Validation {
            message: "template execution manifest has no role".to_string(),
        })?;
    Ok(verify::provider_names(&role.providers))
}

fn expected_provider_identities(
    plan: &Tier1CreationPlan,
    repository_root: &Path,
    host_config: &HostConfig,
) -> Result<Vec<ProviderIdentity>, Tier1Error> {
    let role = plan
        .execution_manifest
        .roles
        .iter()
        .find(|role| role.role == LegacyRole::Default)
        .ok_or_else(|| Tier1Error::Validation {
            message: "template execution manifest has no role".to_string(),
        })?;
    plan::rendered_provider_identities(
        repository_root,
        &plan.execution_manifest,
        &role.providers,
        host_config,
    )
    .map_err(Tier1Error::Plan)
}

fn template_policy(templates: &Tier1TemplateManifest) -> Result<&PolicyArtifact, Tier1Error> {
    let template = templates.template("tier1")?;
    if let Some(policy) = &template.policy {
        return Ok(policy);
    }
    let variant_name = template
        .policy_variant
        .as_deref()
        .ok_or_else(|| Tier1Error::Template {
            message: "tier1 template has neither a policy nor a policy variant".to_string(),
        })?;
    templates
        .policy_variants
        .iter()
        .find(|variant| variant.name == variant_name)
        .map(|variant| &variant.policy)
        .ok_or_else(|| Tier1Error::Template {
            message: format!("tier1 template references unknown policy variant '{variant_name}'"),
        })
}

fn policy_needs_reconciliation(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    gateway_name: &str,
    expected_policy: &PolicyArtifact,
) -> Result<bool, Tier1Error> {
    let expected_hash =
        crate::manifest::policy_semantic_hash_for_artifact(repository_root, expected_policy)?;
    let actual_text = adapter.read_base_policy(gateway_name)?;
    let actual_hash = crate::manifest::policy_semantic_hash_text(&actual_text)?;
    Ok(actual_hash != expected_hash)
}

fn guest_file_reconciliations(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    manifest: &LegacyManifest,
    gateway_name: &str,
) -> Result<Vec<GuestFileReconciliation>, Tier1Error> {
    let files = manifest.all_guest_files();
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
                        Tier1Error::Validation {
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
    let _ = repository_root;
    Ok(reconciliations)
}

fn verify_sandbox(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    adapter: &dyn OpenShellAdapter,
    sandbox: &Tier1Sandbox,
) -> Result<Tier1VerificationReport, Tier1Error> {
    templates.validate(repository_root)?;
    let plan = Tier1CreationPlan::new(
        repository_root,
        templates,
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
        "manifest-digest",
        sandbox.manifest_digest == plan.manifest_digest,
        format!("expected {}", plan.manifest_digest),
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
        sandbox.resolved_image_digest == plan.execution_manifest.image.index_digest,
        format!("expected {}", plan.execution_manifest.image.index_digest),
    );

    let expected_provider_identities =
        expected_provider_identities(&plan, repository_root, host_config)?;
    push_state_check(
        &mut checks,
        "provider-identity",
        sandbox.provider_identities == expected_provider_identities,
        "provider identities match the reviewed template".to_string(),
    );
    let expected_providers = expected_provider_names(&plan.execution_manifest)?;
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
            .map(|version| version == templates.openshell_cli.version),
        format!("expected {}", templates.openshell_cli.version),
    );
    push_adapter_check(
        &mut checks,
        "gateway-reachable",
        adapter.gateway_reachable(),
        "gateway reachable".to_string(),
    );

    let expected_identity = VmImageIdentity {
        image_reference: templates.image_reference(),
        image_identity: expected_vm_image_identity(
            &templates.openshell_cli.version,
            &templates.image.index_digest,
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
        templates,
        &sandbox.gateway_name,
        &mut checks,
    )?;
    verify_guest_files(
        adapter,
        &plan.execution_manifest,
        &sandbox.gateway_name,
        &mut checks,
    );
    verify_tools(
        repository_root,
        adapter,
        &plan.execution_manifest,
        &sandbox.gateway_name,
        &mut checks,
    )?;

    let status = if checks
        .iter()
        .all(|check| check.status == Tier1CheckStatus::Ok)
    {
        Tier1VerificationStatus::Healthy
    } else {
        Tier1VerificationStatus::Unhealthy
    };
    Ok(Tier1VerificationReport {
        name: sandbox.name.clone(),
        instance_id: sandbox.instance_id.clone(),
        status,
        checks,
    })
}

fn push_state_check(
    checks: &mut Vec<Tier1VerificationCheck>,
    name: &str,
    ok: bool,
    detail: String,
) {
    checks.push(Tier1VerificationCheck {
        name: name.to_string(),
        status: if ok {
            Tier1CheckStatus::Ok
        } else {
            Tier1CheckStatus::Drift
        },
        detail,
    });
}

fn push_adapter_check(
    checks: &mut Vec<Tier1VerificationCheck>,
    name: &str,
    result: Result<bool, impl Into<Tier1Error>>,
    ok_detail: String,
) {
    let (status, detail) = match result {
        Ok(true) => (Tier1CheckStatus::Ok, ok_detail),
        Ok(false) => (Tier1CheckStatus::Drift, ok_detail),
        Err(error) => (Tier1CheckStatus::Unauditable, error.into().to_string()),
    };
    checks.push(Tier1VerificationCheck {
        name: name.to_string(),
        status,
        detail,
    });
}

fn verify_policy(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    templates: &Tier1TemplateManifest,
    gateway_name: &str,
    checks: &mut Vec<Tier1VerificationCheck>,
) -> Result<(), Tier1Error> {
    let policy = template_policy(templates)?;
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
            Err::<bool, Tier1Error>(error.into()),
            String::new(),
        ),
    }

    let expected_names = network_policy_names(&expected_text)?;
    let provider_names = expected_provider_names(&templates.execution_manifest(
        repository_root,
        "tier1",
        gateway_name,
    )?)?;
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
            Err::<bool, Tier1Error>(error.into()),
            String::new(),
        ),
    }
    Ok(())
}

fn verify_guest_files(
    adapter: &dyn OpenShellAdapter,
    manifest: &LegacyManifest,
    gateway_name: &str,
    checks: &mut Vec<Tier1VerificationCheck>,
) {
    for probe in verify::probe_guest_files(adapter, gateway_name, manifest) {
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
            Tier1CheckStatus::Unauditable
        } else if ok {
            Tier1CheckStatus::Ok
        } else {
            Tier1CheckStatus::Drift
        };
        checks.push(Tier1VerificationCheck {
            name: format!("guest-file:{}", file.destination.as_ref()),
            status,
            detail,
        });
    }
}

fn verify_tools(
    repository_root: &Path,
    adapter: &dyn OpenShellAdapter,
    manifest: &LegacyManifest,
    gateway_name: &str,
    checks: &mut Vec<Tier1VerificationCheck>,
) -> Result<(), Tier1Error> {
    let config = verify::read_mise_config(manifest, repository_root).map_err(verification_error)?;
    let actual_tools =
        match verify::read_mise_tools(adapter, gateway_name).map_err(verification_error)? {
            Ok(tools) => Some(tools),
            Err(error) => {
                checks.push(Tier1VerificationCheck {
                    name: "mise-tools".to_string(),
                    status: Tier1CheckStatus::Unauditable,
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
        checks.push(Tier1VerificationCheck {
            name: format!("mise-tool:{name}"),
            status: if ok {
                Tier1CheckStatus::Ok
            } else {
                Tier1CheckStatus::Drift
            },
            detail: format!("expected requested version {expected}"),
        });
    }
    Ok(())
}

fn network_policy_names(policy: &str) -> Result<BTreeSet<String>, Tier1Error> {
    verify::network_policy_names(policy).map_err(verification_error)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tier1TemplateManifest {
    pub schema_version: u32,
    pub openshell_cli: crate::manifest::OpenShellCli,
    pub image: crate::manifest::Image,
    pub resources: crate::manifest::Resources,
    pub base_policy: PolicyArtifact,
    pub guest_adapter: crate::manifest::GuestFile,
    pub guest_files: Vec<crate::manifest::GuestFile>,
    pub host_substitutions: Vec<crate::manifest::HostSubstitution>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_variants: Vec<PolicyVariant>,
    pub sandbox_templates: Vec<SandboxTemplate>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxTemplate {
    pub name: String,
    pub gateway_name_prefix: String,
    pub deletion_policy: DeletionPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_variant: Option<String>,
    pub providers: Vec<Provider>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeletionPolicy {
    Managed,
}

impl Tier1TemplateManifest {
    pub fn load(repository_root: &Path) -> Result<Self, Tier1Error> {
        let path = repository_root.join(MANIFEST_FILE_NAME);
        let text = crate::manifest::read_regular_file(&path, MAX_MANIFEST_BYTES)
            .map_err(template_manifest_error)?;
        let manifest = Self::parse(&text)?;
        manifest.validate(repository_root)?;
        Ok(manifest)
    }

    pub fn parse(text: &str) -> Result<Self, Tier1Error> {
        Ok(serde_yaml::from_str(text)?)
    }

    pub fn from_legacy(
        legacy: &LegacyManifest,
        repository_root: &Path,
    ) -> Result<Self, Tier1Error> {
        legacy.validate(repository_root)?;
        let default = legacy
            .roles
            .iter()
            .find(|role| role.role == LegacyRole::Default)
            .ok_or_else(|| Tier1Error::Template {
                message: "legacy manifest is missing the default role".to_string(),
            })?;

        let manifest = Self {
            schema_version: TIER1_MANIFEST_SCHEMA_VERSION,
            openshell_cli: legacy.openshell_cli.clone(),
            image: legacy.image.clone(),
            resources: legacy.resources.clone(),
            base_policy: legacy.base_policy.clone(),
            guest_adapter: legacy.guest_adapter.clone(),
            guest_files: legacy.guest_files.clone(),
            host_substitutions: legacy.host_substitutions.clone(),
            policy_variants: legacy.policy_variants.clone(),
            sandbox_templates: vec![default_template(default)?],
        };
        manifest.validate(repository_root)?;
        Ok(manifest)
    }

    pub fn validate(&self, repository_root: &Path) -> Result<(), Tier1Error> {
        self.validate_shape()?;
        LegacyManifest::validate_openshell_cli(&self.openshell_cli)?;
        LegacyManifest::validate_image(&self.image)?;
        LegacyManifest::validate_resources(&self.resources)?;
        LegacyManifest::validate_policy_artifact(&self.base_policy, repository_root)?;
        crate::manifest::validate_host_substitutions(&self.host_substitutions)
            .map_err(template_manifest_error)?;

        let mut variant_names = BTreeSet::new();
        for variant in &self.policy_variants {
            if !variant_names.insert(variant.name.as_str()) {
                return invalid_template(format!("duplicate policy variant '{}'", variant.name));
            }
            LegacyManifest::validate_policy_artifact(&variant.policy, repository_root)?;
        }

        LegacyManifest::validate_guest_file(&self.guest_adapter, repository_root)?;
        let mut destinations = BTreeSet::new();
        destinations.insert(self.guest_adapter.destination.as_ref());
        for guest_file in &self.guest_files {
            LegacyManifest::validate_guest_file(guest_file, repository_root)?;
            if !destinations.insert(guest_file.destination.as_ref()) {
                return invalid_template(format!(
                    "duplicate guest destination '{}'",
                    guest_file.destination.as_ref()
                ));
            }
        }

        self.validate_template_shape()?;
        for template in &self.sandbox_templates {
            if let Some(policy) = &template.policy {
                LegacyManifest::validate_policy_artifact(policy, repository_root)?;
            }
            for provider in &template.providers {
                LegacyManifest::validate_provider(provider, repository_root)?;
            }
        }
        Ok(())
    }

    pub fn template(&self, name: &str) -> Result<&SandboxTemplate, Tier1Error> {
        let mut matches = self
            .sandbox_templates
            .iter()
            .filter(|template| template.name == name);
        let Some(template) = matches.next() else {
            return invalid_template(format!("unknown tier1 template '{name}'"));
        };
        if matches.next().is_some() {
            return invalid_template(format!("tier1 template '{name}' is ambiguous"));
        }
        Ok(template)
    }

    pub fn template_digest(&self, name: &str) -> Result<Digest, Tier1Error> {
        let template = self.template(name)?;
        let value = serde_json::to_value(template)?;
        Ok(crate::manifest::canonical_digest(&value)?)
    }

    pub fn semantic_digest(&self) -> Result<Digest, Tier1Error> {
        let value = serde_json::to_value(self)?;
        Ok(crate::manifest::canonical_digest(&value)?)
    }

    pub fn image_reference(&self) -> String {
        crate::manifest::image_reference(&self.image)
    }

    pub fn load_transitional(repository_root: &Path) -> Result<Self, Tier1Error> {
        let path = repository_root.join(MANIFEST_FILE_NAME);
        let text = crate::manifest::read_regular_file(&path, MAX_MANIFEST_BYTES)
            .map_err(template_manifest_error)?;
        #[derive(Deserialize)]
        struct ManifestSchema {
            schema_version: u32,
        }
        let schema: ManifestSchema = serde_yaml::from_str(&text)?;
        if schema.schema_version == 1 {
            let legacy = LegacyManifest::parse(&text)?;
            Self::from_legacy(&legacy, repository_root)
        } else {
            let manifest = Self::parse(&text)?;
            manifest.validate(repository_root)?;
            Ok(manifest)
        }
    }

    pub fn execution_manifest(
        &self,
        repository_root: &Path,
        template_name: &str,
        gateway_name: &str,
    ) -> Result<LegacyManifest, Tier1Error> {
        self.validate(repository_root)?;
        let template = self.template(template_name)?;
        let role = LegacyRoleConfig {
            role: LegacyRole::Default,
            physical_name_template: gateway_name.to_string(),
            deletion_policy: crate::manifest::DeletionPolicy::Never,
            policy: template.policy.clone(),
            policy_variant: template.policy_variant.clone(),
            providers: template.providers.clone(),
        };
        let manifest = LegacyManifest {
            schema_version: 1,
            openshell_cli: self.openshell_cli.clone(),
            image: self.image.clone(),
            resources: self.resources.clone(),
            base_policy: self.base_policy.clone(),
            guest_adapter: self.guest_adapter.clone(),
            guest_files: self.guest_files.clone(),
            host_substitutions: self.host_substitutions.clone(),
            policy_variants: self.policy_variants.clone(),
            roles: vec![role],
        };
        manifest.validate_single_role_profile(repository_root, LegacyRole::Default)?;
        Ok(manifest)
    }

    fn validate_shape(&self) -> Result<(), Tier1Error> {
        if self.schema_version != TIER1_MANIFEST_SCHEMA_VERSION {
            return invalid_template(format!(
                "unsupported tier1 manifest schema version {}",
                self.schema_version
            ));
        }
        validate_strings(&serde_json::to_value(self)?)?;
        Ok(())
    }

    fn validate_template_shape(&self) -> Result<(), Tier1Error> {
        let placeholders = crate::manifest::validate_host_substitutions(&self.host_substitutions)
            .map_err(template_manifest_error)?;
        if self.sandbox_templates.is_empty() {
            return invalid_template("manifest must define at least one tier1 template");
        }

        let mut names = BTreeSet::new();
        for template in &self.sandbox_templates {
            if !names.insert(template.name.as_str()) {
                return invalid_template(format!("duplicate tier1 template '{}'", template.name));
            }
            validate_identifier(&template.name, "template name")?;
            validate_identifier(&template.gateway_name_prefix, "gateway name prefix")?;

            match (&template.policy, &template.policy_variant) {
                (Some(_), Some(_)) => {
                    return invalid_template(format!(
                        "template '{}' defines both a policy and policy_variant",
                        template.name
                    ));
                }
                (None, Some(variant_name)) => {
                    if !self
                        .policy_variants
                        .iter()
                        .any(|variant| variant.name == *variant_name)
                    {
                        return invalid_template(format!(
                            "template '{}' references unknown policy variant '{variant_name}'",
                            template.name
                        ));
                    }
                }
                (None, None) => {
                    return invalid_template(format!(
                        "template '{}' must define either a policy or policy_variant",
                        template.name
                    ));
                }
                _ => {}
            }

            let mut provider_ids = BTreeSet::new();
            let mut provider_names = BTreeSet::new();
            for provider in &template.providers {
                if !provider_ids.insert(provider.id.as_str()) {
                    return invalid_template(format!(
                        "duplicate provider '{}' in template '{}'",
                        provider.id, template.name
                    ));
                }
                if !provider_names.insert(provider.provider_name.as_str()) {
                    return invalid_template(format!(
                        "duplicate provider name '{}' in template '{}'",
                        provider.provider_name, template.name
                    ));
                }
                for endpoint in &provider.endpoints {
                    crate::manifest::validate_endpoint_substitution(endpoint, &placeholders)
                        .map_err(template_manifest_error)?;
                }
                if provider.provider_type.is_empty() || provider.credential.is_empty() {
                    return invalid_template(format!(
                        "provider '{}' in template '{}' must define a type and credential",
                        provider.id, template.name
                    ));
                }
            }
        }

        Ok(())
    }
}

fn default_template(role: &LegacyRoleConfig) -> Result<SandboxTemplate, Tier1Error> {
    let gateway_name_prefix = role
        .physical_name_template
        .strip_suffix("-default")
        .unwrap_or(&role.physical_name_template)
        .to_string();
    Ok(SandboxTemplate {
        name: "tier1".to_string(),
        gateway_name_prefix,
        deletion_policy: DeletionPolicy::Managed,
        policy: role.policy.clone(),
        policy_variant: role.policy_variant.clone(),
        providers: role.providers.clone(),
    })
}

fn managed_id_from_instance_id(instance_id: &str) -> String {
    let digest = Sha256::digest(instance_id.as_bytes());
    format!("t1_{:x}", digest)
}

fn validate_identifier(value: &str, label: &str) -> Result<(), Tier1Error> {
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

fn validate_strings(value: &serde_json::Value) -> Result<(), Tier1Error> {
    crate::manifest::validate_tier1_json_strings(value).map_err(template_manifest_error)
}
