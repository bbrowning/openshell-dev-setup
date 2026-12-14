use std::collections::BTreeSet;
use std::path::Path;

use crate::{
    execution::{ExecutionContext, ExecutionOutcome, PlanExecutor},
    host_state::{HostState, HostStateError, Provenance, RoleState, Timestamp, TransactionPhase},
    journal::{CreationJournal, JournalStore, JournalTransaction, ResumePoint},
    manifest::{Manifest, Role},
    occupancy::{self, Occupancy},
    plan::{self, HostConfig, Plan, PlanCommand},
    status::{self, OpenShellAdapter, ProviderIdentityStatus, StatusReport},
};

#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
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
    #[error("tier1 create/resume is invalid: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, LifecycleError> {
    Err(LifecycleError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleSummary {
    pub instance_id: String,
    pub phase: TransactionPhase,
    pub plan_hash: String,
}

pub fn create(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<LifecycleSummary, LifecycleError> {
    let rendered_plan = plan::render(repository_root, manifest, Role::Test, host_config)?;
    let store = JournalStore::for_home(home);
    let transaction = store.begin_transaction()?;

    if transaction.read_journal()?.is_some() {
        return invalid("creation journal already exists; use 'ods t1 resume --role test'");
    }

    let verified_provider_ids =
        run_status_preflight(repository_root, manifest, host_config, home, adapter)?;
    let host_state = transaction.read_host_state()?;
    let sandboxes = adapter.list_sandboxes()?;
    occupancy::ensure_create_allowed(
        Role::Test,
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
    adapter: &dyn OpenShellAdapter,
    executor: &dyn PlanExecutor,
) -> Result<LifecycleSummary, LifecycleError> {
    let rendered_plan = plan::render(repository_root, manifest, Role::Test, host_config)?;
    let store = JournalStore::for_home(home);
    let transaction = store.begin_transaction()?;
    let journal = transaction
        .read_journal()?
        .ok_or_else(|| LifecycleError::Validation {
            message: "creation journal is absent".to_string(),
        })?;
    journal.validate_against_plan(&rendered_plan)?;

    let verified_provider_ids =
        run_status_preflight(repository_root, manifest, host_config, home, adapter)?;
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
            || provider_setup_already_present(command, manifest, verified_provider_ids)
        {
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

    Ok(verified_test_provider_ids(manifest, &report))
}

fn verified_test_provider_ids(manifest: &Manifest, report: &StatusReport) -> BTreeSet<String> {
    let Some(role_config) = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == Role::Test)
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

fn provider_setup_already_present(
    command: &PlanCommand,
    manifest: &Manifest,
    verified_provider_ids: &BTreeSet<String>,
) -> bool {
    let Some(role_config) = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == Role::Test)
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
        Role::Test,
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
            if preflight.classification != Occupancy::ManagedTest
                || preflight.selected_instance_id.as_deref() != Some(instance_id)
            {
                return invalid(format!(
                    "journal instance '{instance_id}' is not the exact managed/test sandbox; found {}",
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
                .any(|role_state| role_state.role == Role::Test)
        }) {
            return invalid(
                "host state claims the test role before the journal records an instance ID",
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
        .find(|role_state| role_state.role == Role::Test);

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
            return invalid(
                "test creation transaction is already complete; use 'ods t1 verify --role test'",
            );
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
            role: Role::Test,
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
            message: "manifest is missing the test role".to_string(),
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
