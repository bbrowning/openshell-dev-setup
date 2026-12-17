use std::{collections::BTreeSet, path::Path};

use crate::{
    execution::{ExecutionContext, ExecutionOutcome, PlanExecutor},
    host_state::{HostState, HostStateError, Provenance, RoleState, Timestamp, TransactionPhase},
    journal::{CreationJournal, JournalStore, JournalTransaction, ResumePoint},
    manifest::{Manifest, Role},
    occupancy::{self, Occupancy},
    plan::{self, GuestFileReconciliation, HostConfig, Plan, PlanCommand},
    status::{
        self, ImageIdentityStatus, OpenShellAdapter, ProviderIdentityStatus, SandboxClassification,
        StatusReport,
    },
    verify::{self, VerificationStatus},
};

#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    #[error(transparent)]
    Manifest(#[from] crate::manifest::ManifestError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    Status(#[from] status::StatusError),
    #[error(transparent)]
    Journal(#[from] crate::journal::JournalError),
    #[error(transparent)]
    Occupancy(#[from] occupancy::OccupancyError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error(transparent)]
    Execution(#[from] crate::execution::ExecutionError),
    #[error(transparent)]
    Verification(#[from] crate::verify::VerificationError),
    #[error("tier1 create/resume is invalid: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, LifecycleError> {
    Err(LifecycleError::Validation {
        message: message.into(),
    })
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Default => "default",
        Role::Test => "test",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleSummary {
    pub instance_id: String,
    pub phase: TransactionPhase,
    pub plan_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationSummary {
    pub instance_id: String,
    pub physical_name: String,
    pub creation_plan_hash: String,
    pub reconciliation_plan_hash: String,
    pub command_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationOutcome {
    pub summary: ReconciliationSummary,
    pub report: verify::VerificationReport,
}

pub fn create(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    role: Role,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<LifecycleSummary, LifecycleError> {
    let rendered_plan = plan::render(repository_root, manifest, role, host_config)?;
    let store = JournalStore::for_home_and_role(home, role);
    let transaction = store.begin_transaction()?;

    if transaction.read_journal()?.is_some() {
        return invalid(format!(
            "creation journal already exists; use 'ods t1 resume --role {}'",
            role_name(role)
        ));
    }

    let verified_provider_ids =
        run_status_preflight(repository_root, manifest, host_config, home, role, adapter)?;
    let host_state = transaction.read_host_state()?;
    let sandboxes = adapter.list_sandboxes()?;
    occupancy::ensure_create_allowed(
        role,
        physical_name(&rendered_plan)?,
        host_state.as_ref(),
        &sandboxes,
    )?;

    let timestamp = Timestamp::now()?;
    transaction.initialize_journal(&rendered_plan, timestamp)?;
    execute_remaining(
        &transaction,
        repository_root,
        manifest,
        host_config,
        adapter,
        executor,
        &rendered_plan,
        host_state,
        &verified_provider_ids,
    )
}

pub fn resume(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    role: Role,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<LifecycleSummary, LifecycleError> {
    let rendered_plan = plan::render(repository_root, manifest, role, host_config)?;
    let store = JournalStore::for_home_and_role(home, role);
    let transaction = store.begin_transaction()?;
    let journal = transaction
        .read_journal()?
        .ok_or_else(|| LifecycleError::Validation {
            message: "creation journal is absent".to_string(),
        })?;
    journal.validate_against_plan(&rendered_plan)?;

    let verified_provider_ids =
        run_status_preflight(repository_root, manifest, host_config, home, role, adapter)?;
    let host_state = transaction.read_host_state()?;
    execute_remaining(
        &transaction,
        repository_root,
        manifest,
        host_config,
        adapter,
        executor,
        &rendered_plan,
        host_state,
        &verified_provider_ids,
    )
}

pub fn reconcile(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    role: Role,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<ReconciliationOutcome, LifecycleError> {
    let rendered_plan = plan::render(repository_root, manifest, role, host_config)?;
    let store = JournalStore::for_home_and_role(home, role);
    let transaction = store.begin_transaction()?;
    let host_state = transaction
        .read_host_state()?
        .ok_or_else(|| LifecycleError::Validation {
            message: "host state is absent".to_string(),
        })?;
    let journal = transaction
        .read_journal()?
        .ok_or_else(|| LifecycleError::Validation {
            message: "creation journal is absent".to_string(),
        })?;
    let role_state = validate_reconciliation_state(
        repository_root,
        &host_state,
        host_config,
        &journal,
        &rendered_plan,
        manifest,
    )?;
    let physical_name = physical_name(&rendered_plan)?;
    validate_reconciliation_occupancy(&host_state, role_state, physical_name, adapter)?;
    run_reconciliation_status_preflight(
        repository_root,
        manifest,
        host_config,
        home,
        role,
        adapter,
    )?;

    let policy_needs_reconciliation =
        base_policy_needs_reconciliation(adapter, physical_name, repository_root, manifest, role)?;
    let guest_files = guest_file_reconciliations(adapter, physical_name, manifest)?;
    let reconciliation_plan = plan::render_reconciliation(
        &rendered_plan,
        &role_state.instance_id,
        policy_needs_reconciliation,
        guest_files,
    )?;
    let context = ExecutionContext {
        repository_root,
        manifest,
        host_config,
    };
    for command in &reconciliation_plan.commands {
        executor.execute(command, context)?;
    }
    drop(transaction);

    let report = verify::run(repository_root, manifest, host_config, home, role, adapter)?;
    if report.status != VerificationStatus::Healthy {
        return invalid(format!(
            "reconciliation did not restore a healthy sandbox:\n{}",
            report.human_readable()
        ));
    }

    Ok(ReconciliationOutcome {
        summary: ReconciliationSummary {
            instance_id: role_state.instance_id.clone(),
            physical_name: physical_name.to_string(),
            creation_plan_hash: rendered_plan.plan_hash.to_string(),
            reconciliation_plan_hash: reconciliation_plan.plan_hash.to_string(),
            command_count: reconciliation_plan.commands.len(),
        },
        report,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_remaining(
    transaction: &JournalTransaction<'_>,
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
    rendered_plan: &Plan,
    mut host_state: Option<HostState>,
    verified_provider_ids: &BTreeSet<String>,
) -> Result<LifecycleSummary, LifecycleError> {
    let context = ExecutionContext {
        repository_root,
        manifest,
        host_config,
    };
    let mut journal = transaction
        .read_journal()?
        .ok_or_else(|| LifecycleError::Validation {
            message: "creation journal is absent".to_string(),
        })?;

    loop {
        let timestamp = Timestamp::now()?;
        let next_state = reconcile_host_state(
            host_state.as_ref(),
            &journal,
            repository_root,
            manifest,
            host_config,
            rendered_plan,
            timestamp,
        )?;
        validate_transaction_occupancy(&next_state, &journal, rendered_plan, adapter)?;
        if journal.instance_id.is_some() {
            transaction.write_host_state(&next_state)?;
        }
        host_state = Some(next_state);

        let resume_point = journal.resume_point(rendered_plan)?;
        let ResumePoint::Command { command_index, .. } = resume_point else {
            let instance_id =
                journal
                    .instance_id
                    .clone()
                    .ok_or_else(|| LifecycleError::Validation {
                        message: "completed journal has no instance ID".to_string(),
                    })?;

            return Ok(LifecycleSummary {
                instance_id,
                phase: journal.phase,
                plan_hash: rendered_plan.plan_hash.to_string(),
            });
        };

        let command = &rendered_plan.commands[command_index];
        let outcome = if (matches!(command, PlanCommand::SandboxCreate { .. })
            && journal.instance_id.is_some())
            || provider_setup_already_present(
                command,
                manifest,
                rendered_plan.role,
                verified_provider_ids,
            ) {
            ExecutionOutcome::Completed
        } else {
            executor.execute(command, context)?
        };

        journal = match outcome {
            ExecutionOutcome::Completed => {
                if matches!(command, PlanCommand::SandboxCreate { .. }) {
                    transaction.complete_sandbox_create(rendered_plan, timestamp)?
                } else {
                    transaction.complete_command(rendered_plan, command_index, timestamp)?
                }
            }
            ExecutionOutcome::SandboxCreated { instance_id } => {
                let mut candidate = journal.clone();
                candidate.instance_id = Some(instance_id.clone());
                let timestamp = Timestamp::now()?;
                let candidate_state = reconcile_host_state(
                    host_state.as_ref(),
                    &candidate,
                    repository_root,
                    manifest,
                    host_config,
                    rendered_plan,
                    timestamp,
                )?;
                validate_transaction_occupancy(
                    &candidate_state,
                    &candidate,
                    rendered_plan,
                    adapter,
                )?;

                let timestamp = Timestamp::now()?;
                transaction.record_instance_id(rendered_plan, &instance_id, timestamp)?;
                transaction.complete_sandbox_create(rendered_plan, timestamp)?
            }
        };
    }
}

fn run_status_preflight(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    role: Role,
    adapter: &dyn OpenShellAdapter,
) -> Result<BTreeSet<String>, LifecycleError> {
    let report = status::run_with_manifest(repository_root, manifest, host_config, home, adapter)?;
    require_check(&report, "openshell-cli-version")?;
    require_check(&report, "gateway-reachable")?;

    for provider in &report.providers {
        if provider.identity == ProviderIdentityStatus::Mismatch {
            return invalid(format!(
                "provider '{}' has a conflicting live identity: {}",
                provider.id, provider.detail
            ));
        }
    }

    Ok(verified_provider_ids(manifest, role, &report))
}

fn run_reconciliation_status_preflight(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    role: Role,
    adapter: &dyn OpenShellAdapter,
) -> Result<(), LifecycleError> {
    let report = status::run_with_manifest(repository_root, manifest, host_config, home, adapter)?;
    require_check(&report, "openshell-cli-version")?;
    require_check(&report, "gateway-reachable")?;
    if !report.ok {
        return invalid(format!(
            "status preflight failed; image or provider identity drift is not reconcilable:\n{}",
            report.human_readable()
        ));
    }

    let sandbox = report
        .sandboxes
        .iter()
        .find(|sandbox| {
            sandbox.classification
                == match role {
                    Role::Default => SandboxClassification::Default,
                    Role::Test => SandboxClassification::Test,
                }
        })
        .ok_or_else(|| LifecycleError::Validation {
            message: format!(
                "gateway is missing the exact managed/{} sandbox",
                role_name(role)
            ),
        })?;
    if sandbox.image_identity != ImageIdentityStatus::Verified {
        return invalid("managed sandbox image identity is not verified");
    }
    for provider in &report.providers {
        if !provider.present || provider.identity != ProviderIdentityStatus::Verified {
            return invalid(format!(
                "provider '{}' identity is not verified: {}",
                provider.id, provider.detail
            ));
        }
    }

    Ok(())
}

fn validate_reconciliation_occupancy(
    host_state: &HostState,
    role_state: &RoleState,
    physical_name: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<(), LifecycleError> {
    let sandboxes = adapter.list_sandboxes()?;
    let preflight = occupancy::check(role_state.role, physical_name, Some(host_state), &sandboxes)?;
    if preflight.classification != Occupancy::managed(role_state.role)
        || preflight.selected_instance_id.as_deref() != Some(role_state.instance_id.as_str())
    {
        return invalid(format!(
            "instance '{}' is not the exact managed/{} sandbox; found {}",
            role_state.instance_id,
            role_name(role_state.role),
            preflight.classification
        ));
    }

    let sandbox = sandboxes
        .iter()
        .find(|sandbox| sandbox.id == role_state.instance_id)
        .ok_or_else(|| LifecycleError::Validation {
            message: format!(
                "gateway is missing exact instance '{}'",
                role_state.instance_id
            ),
        })?;
    if sandbox.name != physical_name {
        return invalid(format!(
            "gateway instance '{}' has unexpected physical name '{}'",
            role_state.instance_id, sandbox.name
        ));
    }
    if sandbox.phase != "Ready" {
        return invalid(format!(
            "gateway instance '{}' has unsupported phase '{}'",
            role_state.instance_id, sandbox.phase
        ));
    }

    Ok(())
}

fn validate_reconciliation_state<'a>(
    repository_root: &Path,
    host_state: &'a HostState,
    host_config: &HostConfig,
    journal: &CreationJournal,
    rendered_plan: &Plan,
    manifest: &Manifest,
) -> Result<&'a RoleState, LifecycleError> {
    host_state.validate()?;
    let role_state = host_state
        .roles
        .iter()
        .find(|role_state| role_state.role == rendered_plan.role)
        .ok_or_else(|| LifecycleError::Validation {
            message: format!(
                "host state is missing the {} role",
                role_name(rendered_plan.role)
            ),
        })?;

    if role_state.provenance != Provenance::OdsCreated {
        return invalid("role is not ods-created; foreign sandboxes cannot be reconciled");
    }
    if role_state.transaction_phase != TransactionPhase::Complete {
        return invalid(format!(
            "role is not a complete verified transaction; run 'ods t1 verify --role {}'",
            role_name(rendered_plan.role)
        ));
    }
    if role_state.manifest_digest != rendered_plan.manifest_digest {
        return invalid("host state does not match the reviewed manifest");
    }
    if role_state.plan_hash.as_ref() != Some(&rendered_plan.plan_hash) {
        return invalid("host state does not match the reviewed creation plan");
    }
    if role_state.resolved_image_digest != manifest.image.index_digest {
        return invalid("host state does not match the manifest image digest");
    }

    let provider_identities =
        expected_provider_identities(repository_root, manifest, host_config, rendered_plan)?;
    if role_state.provider_identities != provider_identities {
        return invalid("host state does not match the reviewed provider identities");
    }

    journal.validate_against_plan(rendered_plan)?;
    if role_state.created_at < journal.created_at || role_state.created_at > journal.updated_at {
        return invalid("host state creation metadata does not match the creation journal");
    }
    if journal.instance_id.as_deref() != Some(role_state.instance_id.as_str()) {
        return invalid("host state and journal record different instance IDs");
    }
    if journal.resume_point(rendered_plan)? != ResumePoint::Verify {
        return invalid("creation journal is incomplete");
    }

    Ok(role_state)
}

fn base_policy_needs_reconciliation(
    adapter: &dyn OpenShellAdapter,
    physical_name: &str,
    repository_root: &Path,
    manifest: &Manifest,
    role: Role,
) -> Result<bool, LifecycleError> {
    let expected_policy = manifest.role_policy(role)?;
    let expected_hash =
        crate::manifest::policy_semantic_hash_for_artifact(repository_root, expected_policy)?;
    let actual_text = adapter.read_base_policy(physical_name)?;
    let actual_hash = crate::manifest::policy_semantic_hash_text(&actual_text)?;

    Ok(actual_hash != expected_hash)
}

fn guest_file_reconciliations(
    adapter: &dyn OpenShellAdapter,
    physical_name: &str,
    manifest: &Manifest,
) -> Result<Vec<GuestFileReconciliation>, LifecycleError> {
    let all_files = manifest.all_guest_files();
    let mut reconciliations = Vec::new();

    for file in all_files {
        let actual_hash = adapter
            .read_guest_file_hash(physical_name, &file.destination)
            .and_then(|output| verify::parse_sha256_output(&output, &file.destination))?;
        let actual_mode = adapter
            .read_guest_file_mode(physical_name, &file.destination)
            .and_then(|output| verify::parse_mode_output(&output))?;
        let expected_mode =
            u32::from_str_radix(file.mode.as_ref(), 8).expect("manifest mode is valid octal");
        let needs_upload = actual_hash != file.hash.to_string();
        let needs_mode = actual_mode != expected_mode;
        if needs_upload || needs_mode {
            reconciliations.push(GuestFileReconciliation {
                source: file.source,
                destination: file.destination,
                mode: file.mode,
                needs_upload,
                needs_mode,
            });
        }
    }

    Ok(reconciliations)
}

fn verified_provider_ids(
    manifest: &Manifest,
    role: Role,
    report: &StatusReport,
) -> BTreeSet<String> {
    let Some(role_config) = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == role)
    else {
        return BTreeSet::new();
    };

    role_config
        .providers
        .iter()
        .filter(|provider| {
            report.providers.iter().any(|status| {
                status.id == provider.id && status.identity == ProviderIdentityStatus::Verified
            })
        })
        .map(|provider| provider.id.clone())
        .collect()
}

pub(crate) fn provider_setup_already_present(
    command: &PlanCommand,
    manifest: &Manifest,
    role: Role,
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

fn require_check(report: &StatusReport, name: &str) -> Result<(), LifecycleError> {
    report
        .checks
        .iter()
        .find(|check| check.name == name)
        .filter(|check| check.ok)
        .map(|_| ())
        .ok_or_else(|| LifecycleError::Validation {
            message: format!("status preflight failed for '{name}'"),
        })
}

fn physical_name(rendered_plan: &Plan) -> Result<&str, LifecycleError> {
    rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .ok_or_else(|| LifecycleError::Validation {
            message: "plan has no sandbox-create command".to_string(),
        })
}

fn validate_transaction_occupancy(
    host_state: &HostState,
    journal: &CreationJournal,
    rendered_plan: &Plan,
    adapter: &dyn OpenShellAdapter,
) -> Result<(), LifecycleError> {
    let sandboxes = adapter.list_sandboxes()?;
    let preflight = occupancy::check(
        rendered_plan.role,
        physical_name(rendered_plan)?,
        Some(host_state),
        &sandboxes,
    )?;

    match journal.instance_id.as_deref() {
        None => {
            if !preflight.create_allowed {
                return invalid(format!(
                    "resume is blocked by {}: {}",
                    preflight.classification,
                    "the planned sandbox must be absent before sandbox-create"
                ));
            }
        }
        Some(instance_id) => {
            if preflight.classification != occupancy::Occupancy::managed(rendered_plan.role)
                || preflight.selected_instance_id.as_deref() != Some(instance_id)
            {
                return invalid(format!(
                    "journal instance '{instance_id}' is not the exact managed sandbox; found {}",
                    preflight.classification
                ));
            }
        }
    }

    Ok(())
}

fn reconcile_host_state(
    current: Option<&HostState>,
    journal: &CreationJournal,
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    rendered_plan: &Plan,
    timestamp: Timestamp,
) -> Result<HostState, LifecycleError> {
    if let Some(current) = current {
        current.validate()?;
    }

    let Some(instance_id) = journal.instance_id.clone() else {
        if current.is_some_and(|state| {
            state
                .roles
                .iter()
                .any(|role_state| role_state.role == rendered_plan.role)
        }) {
            return invalid(
                "host state claims the selected role before the journal records an instance ID",
            );
        }

        return Ok(current.cloned().unwrap_or(HostState {
            schema_version: 1,
            roles: Vec::new(),
        }));
    };

    let provider_identities =
        expected_provider_identities(repository_root, manifest, host_config, rendered_plan)?;
    let mut next = current.cloned().unwrap_or(HostState {
        schema_version: 1,
        roles: Vec::new(),
    });
    let existing = next
        .roles
        .iter_mut()
        .find(|role_state| role_state.role == rendered_plan.role);

    if let Some(existing) = existing {
        if existing.instance_id != instance_id
            || existing.provenance != Provenance::OdsCreated
            || existing.manifest_digest != rendered_plan.manifest_digest
            || existing.plan_hash.as_ref() != Some(&rendered_plan.plan_hash)
            || existing.resolved_image_digest != manifest.image.index_digest
            || existing.provider_identities != provider_identities
        {
            return invalid("host state does not match the creation journal and reviewed manifest");
        }
        if existing.transaction_phase == TransactionPhase::Complete
            && journal.phase == TransactionPhase::Verifying
        {
            return invalid(format!(
                "creation transaction is already complete; use 'ods t1 verify --role {}'",
                role_name(rendered_plan.role)
            ));
        }
        if matches!(
            existing.transaction_phase,
            TransactionPhase::Verifying | TransactionPhase::Complete
        ) && existing.transaction_phase != journal.phase
        {
            return invalid("host state is ahead of the creation journal");
        }
        if timestamp < existing.created_at {
            return invalid("system clock moved backwards before the role was created");
        }

        existing.transaction_phase = journal.phase;
        existing.updated_at = timestamp;
    } else {
        next.roles.push(RoleState {
            role: rendered_plan.role,
            instance_id,
            provenance: Provenance::OdsCreated,
            transaction_phase: journal.phase,
            manifest_digest: rendered_plan.manifest_digest.clone(),
            plan_hash: Some(rendered_plan.plan_hash.clone()),
            resolved_image_digest: manifest.image.index_digest.clone(),
            provider_identities,
            approved_requests: Vec::new(),
            backup: None,
            created_at: timestamp,
            updated_at: timestamp,
        });
    }

    next.validate()?;
    Ok(next)
}

fn expected_provider_identities(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    rendered_plan: &Plan,
) -> Result<Vec<crate::host_state::ProviderIdentity>, LifecycleError> {
    let role_config = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == rendered_plan.role)
        .ok_or_else(|| LifecycleError::Validation {
            message: format!(
                "manifest is missing the '{}' role",
                role_name(rendered_plan.role)
            ),
        })?;

    plan::rendered_provider_identities(
        repository_root,
        manifest,
        &role_config.providers,
        host_config,
    )
    .map_err(LifecycleError::Plan)
}
