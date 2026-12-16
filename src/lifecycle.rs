use std::{collections::BTreeSet, fs, path::Path};

use serde::Serialize;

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
    #[error("tier1 delete is invalid: {message}")]
    DeleteValidation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, LifecycleError> {
    Err(LifecycleError::Validation {
        message: message.into(),
    })
}

fn invalid_delete<T>(message: impl Into<String>) -> Result<T, LifecycleError> {
    Err(LifecycleError::DeleteValidation {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeletionPlan {
    pub schema_version: u32,
    pub role: Role,
    pub instance_id: String,
    pub physical_name: String,
    pub manifest_digest: crate::manifest::Digest,
    pub creation_plan_hash: crate::manifest::Digest,
    pub providers: Vec<String>,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: crate::manifest::Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletionSummary {
    pub instance_id: String,
    pub physical_name: String,
    pub creation_plan_hash: String,
    pub deletion_plan_hash: String,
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

pub struct DeletionTarget {
    pub role: Role,
    pub instance_id: String,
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

pub fn delete(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    target: DeletionTarget,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<DeletionSummary, LifecycleError> {
    if target.role != Role::Test {
        return invalid_delete("tier1 deletion supports only --role test");
    }
    validate_instance_id(&target.instance_id)?;
    let instance_id = target.instance_id.as_str();

    let rendered_plan = plan::render(repository_root, manifest, Role::Test, host_config)?;
    let store = JournalStore::for_home_and_role(home, Role::Test);
    let transaction = store.begin_transaction()?;
    let host_state =
        transaction
            .read_host_state()?
            .ok_or_else(|| LifecycleError::DeleteValidation {
                message: "host state is absent".to_string(),
            })?;
    let journal = transaction
        .read_journal()?
        .ok_or_else(|| LifecycleError::DeleteValidation {
            message: "creation journal is absent".to_string(),
        })?;

    run_deletion_status_preflight(repository_root, manifest, host_config, home, adapter)?;
    let physical_name = physical_name(&rendered_plan)?;
    let role_state = validate_deletion_state(
        repository_root,
        &host_state,
        host_config,
        &journal,
        &rendered_plan,
        instance_id,
        manifest,
    )?;
    let providers = deletion_provider_names(manifest)?;
    validate_deletion_gateway(adapter, &host_state, instance_id, physical_name, &providers)?;

    let deletion_plan = render_deletion_plan(
        role_state,
        &rendered_plan,
        instance_id,
        physical_name,
        providers,
    );
    let context = ExecutionContext {
        repository_root,
        manifest,
        host_config,
    };
    for command in &deletion_plan.commands {
        executor.execute(command, context)?;
    }

    let sandboxes = adapter.list_sandboxes()?;
    if sandboxes.iter().any(|sandbox| sandbox.id == instance_id) {
        return invalid_delete("gateway still reports the exact sandbox after deletion");
    }
    transaction.remove_lifecycle_files()?;

    Ok(DeletionSummary {
        instance_id: target.instance_id.clone(),
        physical_name: physical_name.to_string(),
        creation_plan_hash: rendered_plan.plan_hash.to_string(),
        deletion_plan_hash: deletion_plan.plan_hash.to_string(),
    })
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
    require_delete_check(&report, "openshell-cli-version")?;
    require_delete_check(&report, "gateway-reachable")?;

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
    let expected_path = expected_policy
        .source
        .as_ref()
        .trim_start_matches("repo://");
    let expected_text = fs::read_to_string(repository_root.join(expected_path))?;
    let expected_hash = crate::manifest::policy_semantic_hash_text(&expected_text)?;
    let actual_text = adapter.read_base_policy(physical_name)?;
    let actual_hash = crate::manifest::policy_semantic_hash_text(&actual_text)?;

    Ok(actual_hash != expected_hash)
}

fn guest_file_reconciliations(
    adapter: &dyn OpenShellAdapter,
    physical_name: &str,
    manifest: &Manifest,
) -> Result<Vec<GuestFileReconciliation>, LifecycleError> {
    let mut all_files = vec![manifest.guest_adapter.clone()];
    all_files.extend(manifest.guest_files.iter().cloned());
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

fn run_deletion_status_preflight(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
) -> Result<(), LifecycleError> {
    let report = status::run_with_manifest(repository_root, manifest, host_config, home, adapter)?;
    require_check(&report, "openshell-cli-version")?;
    require_check(&report, "gateway-reachable")?;

    let expected_provider_ids = deletion_provider_ids(manifest)?;
    for provider_id in expected_provider_ids {
        let Some(provider) = report
            .providers
            .iter()
            .find(|provider| provider.id == provider_id)
        else {
            return invalid_delete(format!("provider '{provider_id}' is missing from status"));
        };
        if !provider.present || provider.identity != ProviderIdentityStatus::Verified {
            return invalid_delete(format!(
                "provider '{provider_id}' is not verified: {}",
                provider.detail
            ));
        }
    }

    Ok(())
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

fn deletion_provider_ids(manifest: &Manifest) -> Result<BTreeSet<String>, LifecycleError> {
    let role_config = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == Role::Test)
        .ok_or_else(|| LifecycleError::DeleteValidation {
            message: "manifest is missing the test role".to_string(),
        })?;

    Ok(role_config
        .providers
        .iter()
        .map(|provider| provider.id.clone())
        .collect())
}

fn deletion_provider_names(manifest: &Manifest) -> Result<Vec<String>, LifecycleError> {
    let role_config = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == Role::Test)
        .ok_or_else(|| LifecycleError::DeleteValidation {
            message: "manifest is missing the test role".to_string(),
        })?;

    Ok(role_config
        .providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect())
}

fn validate_deletion_state<'a>(
    repository_root: &Path,
    host_state: &'a HostState,
    host_config: &HostConfig,
    journal: &CreationJournal,
    rendered_plan: &Plan,
    instance_id: &str,
    manifest: &Manifest,
) -> Result<&'a RoleState, LifecycleError> {
    let physical_name = physical_name(rendered_plan)?;
    host_state.validate()?;
    let role_state = host_state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Test)
        .ok_or_else(|| LifecycleError::DeleteValidation {
            message: "host state is missing the test role".to_string(),
        })?;

    if role_state.instance_id != instance_id {
        let detail = if instance_id == physical_name {
            format!(
                "'{instance_id}' is the physical sandbox name, not an instance ID; \
                 run 'ods status' and pass the exact managed/test instance ID"
            )
        } else {
            format!(
                "requested instance ID '{instance_id}' does not match host state; \
                 run 'ods status' and pass the exact managed/test instance ID"
            )
        };
        return invalid_delete(detail);
    }
    if role_state.provenance != Provenance::OdsCreated {
        return invalid_delete("test role is not ods-created; adopted sandboxes cannot be deleted");
    }
    if role_state.transaction_phase != TransactionPhase::Complete {
        return invalid_delete("test role is not a complete verified transaction");
    }
    if role_state.manifest_digest != rendered_plan.manifest_digest {
        return invalid_delete("host state does not match the reviewed manifest");
    }
    if role_state.plan_hash.as_ref() != Some(&rendered_plan.plan_hash) {
        return invalid_delete("host state does not match the reviewed creation plan");
    }
    if role_state.resolved_image_digest != manifest.image.index_digest {
        return invalid_delete("host state does not match the manifest image digest");
    }

    let provider_identities =
        expected_provider_identities(repository_root, manifest, host_config, rendered_plan)?;
    if role_state.provider_identities != provider_identities {
        return invalid_delete("host state does not match the reviewed provider identities");
    }

    journal.validate_against_plan(rendered_plan)?;
    if role_state.created_at < journal.created_at || role_state.created_at > journal.updated_at {
        return invalid_delete("host state creation metadata does not match the creation journal");
    }
    if journal.instance_id.as_deref() != Some(instance_id) {
        return invalid_delete("host state and journal record different instance IDs");
    }
    if journal.resume_point(rendered_plan)? != ResumePoint::Verify {
        return invalid_delete("creation journal is incomplete");
    }

    Ok(role_state)
}

fn validate_deletion_gateway(
    adapter: &dyn OpenShellAdapter,
    host_state: &HostState,
    instance_id: &str,
    physical_name: &str,
    providers: &[String],
) -> Result<(), LifecycleError> {
    let sandboxes = adapter.list_sandboxes()?;
    let exact_id_matches = sandboxes
        .iter()
        .filter(|sandbox| sandbox.id == instance_id)
        .count();
    let physical_name_matches = sandboxes
        .iter()
        .filter(|sandbox| sandbox.name == physical_name)
        .count();
    if exact_id_matches > 1 || physical_name_matches > 1 {
        return invalid_delete("gateway sandbox identity is ambiguous");
    }
    if exact_id_matches == 0 {
        if physical_name_matches > 0 {
            return invalid_delete("the planned physical name belongs to a foreign sandbox");
        }
        return invalid_delete(format!("gateway is missing exact instance '{instance_id}'"));
    }

    let preflight = occupancy::check(Role::Test, physical_name, Some(host_state), &sandboxes)?;
    if preflight.classification != Occupancy::ManagedTest
        || preflight.selected_instance_id.as_deref() != Some(instance_id)
    {
        return invalid_delete(format!(
            "instance '{instance_id}' is not the exact managed/test sandbox; found {}",
            preflight.classification
        ));
    }

    let sandbox = sandboxes
        .iter()
        .find(|sandbox| sandbox.id == instance_id)
        .ok_or_else(|| LifecycleError::DeleteValidation {
            message: format!("gateway is missing exact instance '{instance_id}'"),
        })?;
    if sandbox.name != physical_name {
        return invalid_delete(format!(
            "gateway instance '{instance_id}' has unexpected physical name '{}",
            sandbox.name
        ));
    }
    if sandbox.phase != "Ready" {
        return invalid_delete(format!(
            "gateway instance '{instance_id}' has unsupported phase '{}'",
            sandbox.phase
        ));
    }

    let actual_providers = sandbox
        .attached_providers
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let expected_providers = providers
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if actual_providers != expected_providers {
        return invalid_delete("gateway attached-provider set does not match the test role");
    }

    Ok(())
}

fn render_deletion_plan(
    role_state: &RoleState,
    rendered_plan: &Plan,
    instance_id: &str,
    physical_name: &str,
    providers: Vec<String>,
) -> DeletionPlan {
    let commands = vec![
        PlanCommand::SandboxSync {
            instance_id: instance_id.to_string(),
            name: physical_name.to_string(),
            providers: providers.clone(),
        },
        PlanCommand::SandboxStop {
            instance_id: instance_id.to_string(),
            name: physical_name.to_string(),
            providers: providers.clone(),
        },
        PlanCommand::SandboxDelete {
            instance_id: instance_id.to_string(),
            name: physical_name.to_string(),
            providers: providers.clone(),
        },
    ];
    let plan_hash = canonical_deletion_plan_hash(
        &role_state.manifest_digest,
        &rendered_plan.plan_hash,
        instance_id,
        physical_name,
        &providers,
        &commands,
    );

    DeletionPlan {
        schema_version: 1,
        role: Role::Test,
        instance_id: instance_id.to_string(),
        physical_name: physical_name.to_string(),
        manifest_digest: role_state.manifest_digest.clone(),
        creation_plan_hash: rendered_plan.plan_hash.clone(),
        providers,
        commands,
        plan_hash,
    }
}

fn canonical_deletion_plan_hash(
    manifest_digest: &crate::manifest::Digest,
    creation_plan_hash: &crate::manifest::Digest,
    instance_id: &str,
    physical_name: &str,
    providers: &[String],
    commands: &[PlanCommand],
) -> crate::manifest::Digest {
    #[derive(Serialize)]
    struct DeletePlanHashInput<'a> {
        schema_version: u32,
        role: Role,
        manifest_digest: &'a crate::manifest::Digest,
        creation_plan_hash: &'a crate::manifest::Digest,
        instance_id: &'a str,
        physical_name: &'a str,
        providers: &'a [String],
        commands: &'a [PlanCommand],
    }

    let input = DeletePlanHashInput {
        schema_version: 1,
        role: Role::Test,
        manifest_digest,
        creation_plan_hash,
        instance_id,
        physical_name,
        providers,
        commands,
    };
    let canonical = serde_json::to_vec(&input).expect("deletion plan hash input is serializable");
    crate::manifest::Digest::from_sha256_bytes(&canonical)
}

fn validate_instance_id(value: &str) -> Result<(), LifecycleError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return invalid_delete("instance ID must be an exact safe gateway identifier");
    }

    Ok(())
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

fn require_delete_check(report: &StatusReport, name: &str) -> Result<(), LifecycleError> {
    report
        .checks
        .iter()
        .find(|check| check.name == name)
        .filter(|check| check.ok)
        .map(|_| ())
        .ok_or_else(|| LifecycleError::DeleteValidation {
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

    role_config
        .providers
        .iter()
        .map(|provider| {
            plan::rendered_provider_identity(repository_root, manifest, provider, host_config)
                .map_err(LifecycleError::Plan)
        })
        .collect()
}
