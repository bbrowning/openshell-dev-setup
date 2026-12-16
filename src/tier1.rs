use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha256Digest, Sha256};

use crate::execution::{ExecutionContext, ExecutionError, ExecutionOutcome, PlanExecutor};
use crate::host_state::{
    ApprovedRequest, BackupMetadata, HostStateError, HostStateStore, Provenance, ProviderIdentity,
    Timestamp, TransactionPhase,
};
use crate::manifest::{
    Digest, Manifest as LegacyManifest, ManifestError, PolicyArtifact, PolicyVariant, Provider,
    ProviderEndpoint, Role as LegacyRole, RoleConfig as LegacyRoleConfig,
};
use crate::plan::{self, GuestFileReconciliation, HostConfig, PlanCommand};
use crate::status::{
    expected_vm_image_identity, GatewaySandbox, OpenShellAdapter, StatusError, VmImageIdentity,
};
use crate::verify::{parse_mode_output, parse_sha256_output};

pub const TIER1_STATE_SCHEMA_VERSION: u32 = 2;
pub const TIER1_MANIFEST_SCHEMA_VERSION: u32 = 2;
const STATE_FILE_NAME: &str = "state.yaml";
const MAX_STATE_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;
const MANIFEST_FILE_NAME: &str = "ods.lock.yaml";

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
    #[error("invalid tier1 state: {message}")]
    State { message: String },
    #[error("invalid tier1 template manifest: {message}")]
    Template { message: String },
    #[error("tier1 sandbox name '{name}' is not managed")]
    NameNotFound { name: String },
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
            return invalid_state(format!("logical name '{name}' is ambiguous"));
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
        if provider_setup_already_present(command, &plan.execution_manifest, &verified_provider_ids)
        {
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
    let mut instance_ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for summary in summaries {
        if !instance_ids.insert(summary.id.as_str()) {
            return invalid_lifecycle(format!(
                "gateway returned a duplicate sandbox instance ID '{}'",
                summary.id
            ));
        }
        if !names.insert(summary.name.as_str()) {
            return invalid_lifecycle(format!(
                "gateway returned a duplicate sandbox physical name '{}'",
                summary.name
            ));
        }
    }
    Ok(())
}

fn exact_gateway<'a>(
    summaries: &'a [GatewaySandbox],
    instance_id: &str,
    gateway_name: &str,
) -> Result<&'a GatewaySandbox, Tier1Error> {
    validate_gateway_summaries(summaries)?;
    let summary = summaries
        .iter()
        .find(|summary| summary.id == instance_id)
        .ok_or_else(|| Tier1Error::InstanceNotFound {
            instance_id: instance_id.to_string(),
        })?;
    if summary.name != gateway_name {
        return invalid_lifecycle(format!(
            "exact sandbox '{instance_id}' has physical name '{}' instead of '{gateway_name}'",
            summary.name
        ));
    }
    Ok(summary)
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
        if used_by_state.contains(name) || used_by_gateway.contains(name) {
            return invalid_lifecycle(format!("gateway physical name '{name}' is already in use"));
        }
        return Ok(name.to_string());
    }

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
        let candidate = format!("{prefix}-{}", &suffix[..12]);
        if !used_by_state.contains(candidate.as_str())
            && !used_by_gateway.contains(candidate.as_str())
        {
            return Ok(candidate);
        }
    }
    invalid_lifecycle("could not choose a unique gateway physical name")
}

fn validate_instance_id(value: &str) -> Result<(), Tier1Error> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return invalid_lifecycle("gateway returned an unsafe sandbox instance ID");
    }
    Ok(())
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

    let mut verified = BTreeSet::new();
    for provider in &template.providers {
        let expected = crate::status::rendered_provider_profile(
            repository_root,
            &templates.execution_manifest(repository_root, "tier1", "unused-name")?,
            provider,
            host_config,
        )?;
        let Some(actual_gateway_provider) = gateway_providers
            .iter()
            .find(|gateway_provider| gateway_provider.name == provider.provider_name)
        else {
            continue;
        };
        if actual_gateway_provider.provider_type != provider.provider_type {
            return invalid_lifecycle(format!(
                "provider '{}' has a different type in the gateway",
                provider.provider_name
            ));
        }
        let actual = adapter.describe_provider_profile(&provider.provider_type)?;
        if expected.semantic_mismatch(&actual).is_some() {
            return invalid_lifecycle(format!(
                "provider '{}' does not match the reviewed profile",
                provider.provider_name
            ));
        }
        verified.insert(provider.id.clone());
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
    Ok(role
        .providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect())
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
    role.providers
        .iter()
        .map(|provider| {
            plan::rendered_provider_identity(
                repository_root,
                &plan.execution_manifest,
                provider,
                host_config,
            )
            .map_err(Tier1Error::Plan)
        })
        .collect()
}

fn provider_setup_already_present(
    command: &PlanCommand,
    manifest: &LegacyManifest,
    verified_provider_ids: &BTreeSet<String>,
) -> bool {
    let Some(role) = manifest
        .roles
        .iter()
        .find(|role| role.role == LegacyRole::Default)
    else {
        return false;
    };

    match command {
        PlanCommand::RenderProviderProfile { source, .. } => {
            role.providers.iter().any(|provider| {
                verified_provider_ids.contains(&provider.id) && provider.source == *source
            })
        }
        PlanCommand::ProfileLint { profile_hash, .. }
        | PlanCommand::ProfileImport { profile_hash, .. } => {
            role.providers.iter().any(|provider| {
                verified_provider_ids.contains(&provider.id)
                    && provider.profile_hash == *profile_hash
            })
        }
        PlanCommand::ProviderCreate {
            name,
            provider_type,
            ..
        } => role.providers.iter().any(|provider| {
            verified_provider_ids.contains(&provider.id)
                && provider.provider_name == *name
                && provider.provider_type == *provider_type
        }),
        _ => false,
    }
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
    let expected_path = expected_policy
        .source
        .as_ref()
        .trim_start_matches("repo://");
    let expected_text = fs::read_to_string(repository_root.join(expected_path))?;
    let expected_hash = crate::manifest::policy_semantic_hash_text(&expected_text)?;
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
    let mut files = vec![manifest.guest_adapter.clone()];
    files.extend(manifest.guest_files.iter().cloned());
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
        expected_effective_names.insert(provider_policy_key(&provider));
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
    let mut files = vec![manifest.guest_adapter.clone()];
    files.extend(manifest.guest_files.iter().cloned());
    for file in files {
        let hash_result = adapter
            .read_guest_file_hash(gateway_name, &file.destination)
            .and_then(|output| {
                parse_sha256_output(&output, &file.destination).map_err(|error| {
                    StatusError::Validation {
                        message: error.to_string(),
                    }
                })
            });
        let mode_result = adapter
            .read_guest_file_mode(gateway_name, &file.destination)
            .and_then(|output| {
                parse_mode_output(&output).map_err(|error| StatusError::Validation {
                    message: error.to_string(),
                })
            });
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

#[derive(Deserialize)]
struct MiseConfig {
    tools: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct MiseTool {
    version: String,
    requested_version: String,
    installed: bool,
    active: bool,
}

fn verify_tools(
    adapter: &dyn OpenShellAdapter,
    manifest: &LegacyManifest,
    gateway_name: &str,
    checks: &mut Vec<Tier1VerificationCheck>,
) -> Result<(), Tier1Error> {
    let config_file = manifest
        .guest_files
        .iter()
        .find(|file| file.destination.as_ref() == "/sandbox/.config/mise/config.toml")
        .ok_or_else(|| Tier1Error::Validation {
            message: "tier1 template is missing the pinned mise configuration".to_string(),
        })?;
    let config_text =
        fs::read_to_string(config_file.source.as_ref().trim_start_matches("repo://"))?;
    let config: MiseConfig = toml::from_str(&config_text)?;
    let output = adapter.read_tool_versions(gateway_name);
    let actual_tools = match output {
        Ok(output) => Some(parse_mise_output(&output)?),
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
            .is_some_and(|tool| {
                tool.installed && tool.active && tool.requested_version == expected
            });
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

fn parse_mise_output(output: &str) -> Result<BTreeMap<String, MiseTool>, Tier1Error> {
    let value: serde_json::Value = serde_json::from_str(output)?;
    let Some(object) = value.as_object() else {
        return invalid_lifecycle("mise JSON output must be an object");
    };
    let mut tools = BTreeMap::new();
    for (name, entries) in object {
        let Some(entries) = entries.as_array() else {
            return invalid_lifecycle(format!("mise tool '{name}' must have an array of entries"));
        };
        let Some(entry) = entries.first() else {
            return invalid_lifecycle(format!("mise tool '{name}' has no entries"));
        };
        let tool: MiseTool = serde_json::from_value(entry.clone())?;
        tools.insert(name.clone(), tool);
    }
    Ok(tools)
}

fn network_policy_names(policy: &str) -> Result<BTreeSet<String>, Tier1Error> {
    let value: serde_yaml::Value = serde_yaml::from_str(policy)?;
    let Some(policies) = value.get("network_policies") else {
        return invalid_lifecycle("policy has no network_policies section");
    };
    let mut names = BTreeSet::new();
    match policies {
        serde_yaml::Value::Sequence(policies) => {
            for policy in policies {
                let Some(name) = policy.get("name").and_then(serde_yaml::Value::as_str) else {
                    return invalid_lifecycle("every network policy must have a string name");
                };
                if !names.insert(name.to_string()) {
                    return invalid_lifecycle(format!("policy contains duplicate layer '{name}'"));
                }
            }
        }
        serde_yaml::Value::Mapping(policies) => {
            for (key, policy) in policies {
                let Some(key) = key.as_str() else {
                    return invalid_lifecycle("every network policy key must be a string");
                };
                if !names.insert(key.to_string()) {
                    return invalid_lifecycle(format!("policy contains duplicate layer '{key}'"));
                }
                if let Some(name) = policy.get("name").and_then(serde_yaml::Value::as_str) {
                    if name != key && !names.insert(name.to_string()) {
                        return invalid_lifecycle(format!(
                            "policy contains duplicate layer '{name}'"
                        ));
                    }
                }
            }
        }
        _ => return invalid_lifecycle("policy network_policies must be an array or mapping"),
    }
    Ok(names)
}

fn provider_policy_key(provider_name: &str) -> String {
    let sanitized = provider_name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '_' {
                character.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string();
    if sanitized.is_empty() {
        "_provider_unnamed".to_string()
    } else {
        format!("_provider_{sanitized}")
    }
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
        let metadata = fs::symlink_metadata(&path).map_err(ManifestError::from)?;
        if metadata.file_type().is_symlink() {
            return invalid_template("manifest must be a regular file, not a symlink");
        }
        if metadata.len() > MAX_MANIFEST_BYTES {
            return invalid_template(format!(
                "manifest is {} bytes; maximum is {MAX_MANIFEST_BYTES}",
                metadata.len()
            ));
        }
        let text = fs::read_to_string(path).map_err(ManifestError::from)?;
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
        self.validate_host_substitutions()?;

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
        let canonical = serde_json::to_vec(&value)?;
        Ok(Digest::from_sha256_bytes(&canonical))
    }

    pub fn semantic_digest(&self) -> Result<Digest, Tier1Error> {
        let canonical = serde_json::to_vec(self)?;
        Ok(Digest::from_sha256_bytes(&canonical))
    }

    pub fn image_reference(&self) -> String {
        format!(
            "{}/{}@{}",
            self.image.registry, self.image.repository, self.image.index_digest
        )
    }

    pub fn load_transitional(repository_root: &Path) -> Result<Self, Tier1Error> {
        let path = repository_root.join(MANIFEST_FILE_NAME);
        let metadata = fs::symlink_metadata(&path).map_err(ManifestError::from)?;
        if metadata.file_type().is_symlink() {
            return invalid_template("manifest must be a regular file, not a symlink");
        }
        if metadata.len() > MAX_MANIFEST_BYTES {
            return invalid_template(format!(
                "manifest is {} bytes; maximum is {MAX_MANIFEST_BYTES}",
                metadata.len()
            ));
        }
        let text = fs::read_to_string(path).map_err(ManifestError::from)?;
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
                    validate_endpoint(endpoint, &self.host_substitutions)?;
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

    fn validate_host_substitutions(&self) -> Result<(), Tier1Error> {
        let mut placeholders = BTreeSet::new();
        let mut keys = Vec::new();
        for substitution in &self.host_substitutions {
            let inner_end = substitution.placeholder.len().saturating_sub(1);
            if !(substitution.placeholder.starts_with('<')
                && substitution.placeholder.ends_with('>')
                && inner_end > 1
                && substitution.placeholder[1..inner_end]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
            {
                return invalid_template("host substitution placeholder must be <kebab-case-name>");
            }
            if !placeholders.insert(substitution.placeholder.as_str()) {
                return invalid_template(format!(
                    "duplicate host substitution placeholder '{}'",
                    substitution.placeholder
                ));
            }
            if keys.contains(&substitution.host_config_key) {
                return invalid_template("duplicate host substitution configuration key");
            }
            keys.push(substitution.host_config_key);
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

fn validate_endpoint(
    endpoint: &ProviderEndpoint,
    substitutions: &[crate::manifest::HostSubstitution],
) -> Result<(), Tier1Error> {
    let declared = substitutions
        .iter()
        .any(|substitution| substitution.placeholder == endpoint.host);
    if (endpoint.host.starts_with('<') || endpoint.host.ends_with('>')) && !declared {
        return invalid_template(format!(
            "provider endpoint '{}' uses an undeclared host substitution",
            endpoint.host
        ));
    }
    if !declared && (endpoint.host.contains('<') || endpoint.host.contains('>')) {
        return invalid_template("provider endpoint contains malformed substitution syntax");
    }
    Ok(())
}

fn validate_strings(value: &serde_json::Value) -> Result<(), Tier1Error> {
    match value {
        serde_json::Value::String(text) => {
            if text.len() > MAX_STRING_BYTES {
                return invalid_template(format!("string exceeds {MAX_STRING_BYTES} bytes"));
            }
            if text.starts_with("ghp_")
                || text.starts_with("github_pat_")
                || text.starts_with("sk-")
                || text.to_ascii_lowercase().contains("bearer ")
            {
                return invalid_template("manifest contains a secret-shaped value");
            }
            Ok(())
        }
        serde_json::Value::Array(values) => values.iter().try_for_each(validate_strings),
        serde_json::Value::Object(values) => values.values().try_for_each(validate_strings),
        _ => Ok(()),
    }
}
