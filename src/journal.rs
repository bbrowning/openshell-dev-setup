use std::path::{Path, PathBuf};

use crate::{
    host_state::{HostStateError, HostStateStore, Timestamp, TransactionPhase},
    manifest::{Digest, Role},
    plan::{Plan, PlanCommand},
};
use serde::{Deserialize, Serialize};

pub const JOURNAL_SCHEMA_VERSION: u32 = 1;
pub const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;
const TEST_JOURNAL_FILE_NAME: &str = "journal.yaml";
const DEFAULT_JOURNAL_FILE_NAME: &str = "journal-default.yaml";

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error("invalid creation journal: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, JournalError> {
    Err(JournalError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CreationJournal {
    pub schema_version: u32,
    pub role: Role,
    pub manifest_digest: Digest,
    pub plan_hash: Digest,
    pub phase: TransactionPhase,
    pub instance_id: Option<String>,
    pub commands: Vec<JournalCommand>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalCommand {
    pub command_index: usize,
    pub phase: TransactionPhase,
    pub completed_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumePoint {
    Command {
        phase: TransactionPhase,
        command_index: usize,
    },
    Verify,
}

impl CreationJournal {
    pub fn new(plan: &Plan, timestamp: Timestamp) -> Result<Self, JournalError> {
        if plan.commands.is_empty() {
            return invalid("creation plan must contain at least one command");
        }
        if plan
            .commands
            .iter()
            .filter(|command| matches!(command, PlanCommand::SandboxCreate { .. }))
            .count()
            != 1
        {
            return invalid("creation plan must contain exactly one sandbox-create command");
        }

        timestamp.validate()?;
        Ok(Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            role: plan.role,
            manifest_digest: plan.manifest_digest.clone(),
            plan_hash: plan.plan_hash.clone(),
            phase: TransactionPhase::RecordedPlan,
            instance_id: None,
            commands: plan
                .commands
                .iter()
                .enumerate()
                .map(|(command_index, command)| JournalCommand {
                    command_index,
                    phase: command_phase(command),
                    completed_at: None,
                })
                .collect(),
            created_at: timestamp,
            updated_at: timestamp,
        })
    }

    pub fn resume_point(&self, plan: &Plan) -> Result<ResumePoint, JournalError> {
        self.validate_against_plan(plan)?;
        Ok(self.unvalidated_resume_point())
    }

    pub fn validate_against_plan(&self, plan: &Plan) -> Result<(), JournalError> {
        if self.schema_version != JOURNAL_SCHEMA_VERSION {
            return invalid(format!(
                "unsupported journal schema version {}",
                self.schema_version
            ));
        }
        if self.role != plan.role {
            return invalid(format!(
                "journal role {:?} does not match plan role {:?}",
                self.role, plan.role
            ));
        }
        if self.manifest_digest != plan.manifest_digest {
            return invalid("journal manifest digest does not match the plan");
        }
        if self.plan_hash != plan.plan_hash {
            return invalid("journal plan hash does not match the plan");
        }
        if self.commands.len() != plan.commands.len() {
            return invalid("journal command count does not match the plan");
        }

        for (entry, command) in self.commands.iter().zip(&plan.commands) {
            if entry.command_index >= plan.commands.len() {
                return invalid("journal command index is outside the plan");
            }
            if entry.phase != command_phase(command) {
                return invalid(format!(
                    "journal command {} has the wrong transaction phase",
                    entry.command_index
                ));
            }
        }

        for (index, entry) in self.commands.iter().enumerate() {
            if entry.command_index != index {
                return invalid(format!(
                    "journal command index {entry_index} is out of order",
                    entry_index = entry.command_index
                ));
            }
        }

        self.validate_completion_order()?;
        if self.phase != self.derived_phase() {
            return invalid("journal transaction phase does not match command completions");
        }
        self.validate_instance_id(plan)?;

        Ok(())
    }

    fn unvalidated_resume_point(&self) -> ResumePoint {
        self.commands
            .iter()
            .find(|command| command.completed_at.is_none())
            .map(|command| ResumePoint::Command {
                phase: command.phase,
                command_index: command.command_index,
            })
            .unwrap_or(ResumePoint::Verify)
    }

    fn derived_phase(&self) -> TransactionPhase {
        if self
            .commands
            .iter()
            .all(|command| command.completed_at.is_some())
        {
            TransactionPhase::Verifying
        } else if self
            .commands
            .iter()
            .any(|command| command.completed_at.is_some())
        {
            self.commands
                .iter()
                .find(|command| command.completed_at.is_none())
                .expect("at least one command is incomplete")
                .phase
        } else {
            TransactionPhase::RecordedPlan
        }
    }

    fn validate_completion_order(&self) -> Result<(), JournalError> {
        self.created_at.validate()?;
        self.updated_at.validate()?;
        if self.updated_at < self.created_at {
            return invalid("journal update timestamp precedes its creation timestamp");
        }

        let previous_completion = self
            .commands
            .iter()
            .filter_map(|command| command.completed_at)
            .next_back()
            .unwrap_or(self.created_at);
        let mut found_incomplete = false;
        for command in &self.commands {
            match command.completed_at {
                Some(completed_at) => {
                    completed_at.validate()?;
                    if found_incomplete {
                        return invalid(format!(
                            "journal command {} completes after an earlier gap",
                            command.command_index
                        ));
                    }
                    if completed_at < self.created_at {
                        return invalid(format!(
                            "journal command {} completion timestamp is out of order",
                            command.command_index
                        ));
                    }
                }
                None => found_incomplete = true,
            }
        }

        if self.updated_at < previous_completion {
            return invalid("journal update timestamp precedes the latest recorded operation");
        }

        Ok(())
    }

    fn validate_instance_id(&self, plan: &Plan) -> Result<(), JournalError> {
        if let Some(instance_id) = &self.instance_id {
            if instance_id.is_empty()
                || instance_id.contains('/')
                || instance_id.contains('\\')
                || instance_id.contains('\0')
                || instance_id.trim() != instance_id
            {
                return invalid("journal contains an invalid instance ID");
            }
        }

        let Some(sandbox_create_index) = sandbox_create_index(plan) else {
            return invalid("creation plan must contain exactly one sandbox-create command");
        };
        let sandbox_create_complete = self.commands[sandbox_create_index].completed_at.is_some();
        if sandbox_create_complete && self.instance_id.is_none() {
            return invalid("completed sandbox-create command has no instance ID");
        }

        Ok(())
    }

    fn complete_command(
        &mut self,
        plan: &Plan,
        command_index: usize,
        timestamp: Timestamp,
    ) -> Result<(), JournalError> {
        self.validate_against_plan(plan)?;
        let next_index = self.next_command_index()?;
        if command_index < next_index {
            return invalid(format!(
                "journal command {command_index} is already complete"
            ));
        }
        if command_index > next_index {
            return invalid(format!(
                "journal command {command_index} completes before earlier commands"
            ));
        }
        if matches!(
            plan.commands[command_index],
            PlanCommand::SandboxCreate { .. }
        ) {
            return invalid("sandbox-create completion requires an instance ID");
        }

        timestamp.validate()?;
        self.finish_command(command_index, timestamp)
    }

    fn complete_sandbox_create(
        &mut self,
        plan: &Plan,
        timestamp: Timestamp,
    ) -> Result<(), JournalError> {
        self.validate_against_plan(plan)?;
        let sandbox_create_index =
            sandbox_create_index(plan).ok_or_else(|| JournalError::Validation {
                message: "creation plan must contain exactly one sandbox-create command"
                    .to_string(),
            })?;
        let next_index = self.next_command_index()?;
        if sandbox_create_index < next_index {
            return invalid("journal sandbox-create command is already complete");
        }
        if sandbox_create_index > next_index {
            return invalid("journal sandbox-create command completes before earlier commands");
        }
        if self.instance_id.is_none() {
            return invalid("sandbox-create completion requires a recorded instance ID");
        }

        timestamp.validate()?;
        self.finish_command(sandbox_create_index, timestamp)
    }

    fn record_instance_id(
        &mut self,
        plan: &Plan,
        instance_id: &str,
        timestamp: Timestamp,
    ) -> Result<(), JournalError> {
        self.validate_against_plan(plan)?;
        if let Some(recorded_instance_id) = &self.instance_id {
            if recorded_instance_id != instance_id {
                return invalid("journal instance ID cannot change");
            }
        } else if instance_id.is_empty()
            || instance_id.contains('/')
            || instance_id.contains('\\')
            || instance_id.contains('\0')
            || instance_id.trim() != instance_id
        {
            return invalid("journal instance ID is invalid");
        }

        timestamp.validate()?;
        if timestamp < self.updated_at {
            return invalid("journal instance-ID timestamp is out of order");
        }
        self.instance_id = Some(instance_id.to_string());
        self.updated_at = timestamp;
        Ok(())
    }

    fn next_command_index(&self) -> Result<usize, JournalError> {
        self.commands
            .iter()
            .position(|command| command.completed_at.is_none())
            .map(|position| self.commands[position].command_index)
            .ok_or_else(|| JournalError::Validation {
                message: "all journal commands are already complete".to_string(),
            })
    }

    fn finish_command(
        &mut self,
        command_index: usize,
        timestamp: Timestamp,
    ) -> Result<(), JournalError> {
        let completed_at = self.commands[command_index].completed_at;
        if completed_at.is_some() {
            return invalid(format!(
                "journal command {command_index} is already complete"
            ));
        }
        if timestamp < self.updated_at {
            return invalid("journal command completion timestamp is out of order");
        }

        self.commands[command_index].completed_at = Some(timestamp);
        self.updated_at = timestamp;
        self.phase = self.derived_phase();
        Ok(())
    }
}

pub fn command_phase(command: &PlanCommand) -> TransactionPhase {
    match command {
        PlanCommand::RenderProviderProfile { .. }
        | PlanCommand::ProfileLint { .. }
        | PlanCommand::ProfileImport { .. }
        | PlanCommand::ProviderCreate { .. } => TransactionPhase::Preflight,
        PlanCommand::SandboxCreate { .. } => TransactionPhase::Creating,
        PlanCommand::MakeDirectories { .. }
        | PlanCommand::RenderGuestEnvironment { .. }
        | PlanCommand::UploadGuestFile { .. }
        | PlanCommand::UploadRenderedFile { .. }
        | PlanCommand::SetGuestFileMode { .. } => TransactionPhase::Uploading,
        PlanCommand::InstallPinnedTools { .. } => TransactionPhase::Installing,
        PlanCommand::AttachProvider { .. } => TransactionPhase::AttachingProviders,
        PlanCommand::SetSandboxPolicy { .. }
        | PlanCommand::SandboxSync { .. }
        | PlanCommand::SandboxStop { .. }
        | PlanCommand::SandboxDelete { .. } => TransactionPhase::Complete,
    }
}

fn sandbox_create_index(plan: &Plan) -> Option<usize> {
    plan.commands
        .iter()
        .position(|command| matches!(command, PlanCommand::SandboxCreate { .. }))
}

#[derive(Debug)]
pub struct JournalStore {
    host_store: HostStateStore,
    role: Role,
    journal_file_name: &'static str,
}

pub struct JournalTransaction<'a> {
    store: &'a JournalStore,
    _guard: crate::host_state::MutationLock,
}

impl JournalStore {
    pub fn new(state_directory: impl Into<PathBuf>) -> Self {
        Self::new_for_role(state_directory, Role::Test)
    }

    pub fn new_for_role(state_directory: impl Into<PathBuf>, role: Role) -> Self {
        let journal_file_name = journal_file_name(role);
        Self {
            host_store: HostStateStore::new(state_directory),
            role,
            journal_file_name,
        }
    }

    pub fn for_home(home: &Path) -> Self {
        Self::for_home_and_role(home, Role::Test)
    }

    pub fn for_home_and_role(home: &Path, role: Role) -> Self {
        let journal_file_name = journal_file_name(role);
        Self {
            host_store: HostStateStore::for_home(home),
            role,
            journal_file_name,
        }
    }

    pub fn read(&self) -> Result<Option<CreationJournal>, JournalError> {
        self.host_store.validate_permissions()?;
        self.read_unlocked()
    }

    pub fn initialize(
        &self,
        plan: &Plan,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        let _guard = self.host_store.try_acquire_mutation_lock()?;
        if plan.role != self.role {
            return invalid(format!(
                "journal store role {:?} does not match plan role {:?}",
                self.role, plan.role
            ));
        }
        if self.read_unlocked()?.is_some() {
            return invalid("creation journal already exists");
        }

        let journal = CreationJournal::new(plan, timestamp)?;
        self.host_store.write_yaml_file(
            self.journal_file_name,
            &journal,
            MAX_JOURNAL_BYTES,
            |_| Ok(()),
        )?;
        Ok(journal)
    }

    pub fn begin_transaction(&self) -> Result<JournalTransaction<'_>, JournalError> {
        Ok(JournalTransaction {
            store: self,
            _guard: self.host_store.try_acquire_mutation_lock()?,
        })
    }

    pub fn record_instance_id(
        &self,
        plan: &Plan,
        instance_id: &str,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        let _guard = self.host_store.try_acquire_mutation_lock()?;
        let mut journal = self
            .read_unlocked()?
            .ok_or_else(|| JournalError::Validation {
                message: "creation journal is absent".to_string(),
            })?;
        journal.record_instance_id(plan, instance_id, timestamp)?;
        self.write_unlocked(&journal, |_| Ok(()))?;
        Ok(journal)
    }

    pub fn complete_command(
        &self,
        plan: &Plan,
        command_index: usize,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        self.complete_command_with_hook(plan, command_index, timestamp, |_| Ok(()))
    }

    pub fn complete_sandbox_create(
        &self,
        plan: &Plan,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        self.complete_sandbox_create_with_hook(plan, timestamp, |_| Ok(()))
    }

    pub fn resume_point(&self, plan: &Plan) -> Result<ResumePoint, JournalError> {
        self.read()?
            .ok_or_else(|| JournalError::Validation {
                message: "creation journal is absent".to_string(),
            })?
            .resume_point(plan)
    }

    fn complete_command_with_hook(
        &self,
        plan: &Plan,
        command_index: usize,
        timestamp: Timestamp,
        before_commit: impl FnOnce(&Path) -> Result<(), HostStateError>,
    ) -> Result<CreationJournal, JournalError> {
        let _guard = self.host_store.try_acquire_mutation_lock()?;
        let mut journal = self
            .read_unlocked()?
            .ok_or_else(|| JournalError::Validation {
                message: "creation journal is absent".to_string(),
            })?;
        journal.complete_command(plan, command_index, timestamp)?;
        self.write_unlocked(&journal, before_commit)?;
        Ok(journal)
    }

    fn complete_sandbox_create_with_hook(
        &self,
        plan: &Plan,
        timestamp: Timestamp,
        before_commit: impl FnOnce(&Path) -> Result<(), HostStateError>,
    ) -> Result<CreationJournal, JournalError> {
        let _guard = self.host_store.try_acquire_mutation_lock()?;
        let mut journal = self
            .read_unlocked()?
            .ok_or_else(|| JournalError::Validation {
                message: "creation journal is absent".to_string(),
            })?;
        journal.complete_sandbox_create(plan, timestamp)?;
        self.write_unlocked(&journal, before_commit)?;
        Ok(journal)
    }

    fn read_unlocked(&self) -> Result<Option<CreationJournal>, JournalError> {
        Ok(self
            .host_store
            .read_yaml_file::<CreationJournal>(self.journal_file_name, MAX_JOURNAL_BYTES)?)
    }

    fn write_unlocked(
        &self,
        journal: &CreationJournal,
        before_commit: impl FnOnce(&Path) -> Result<(), HostStateError>,
    ) -> Result<(), JournalError> {
        Ok(self.host_store.write_yaml_file(
            self.journal_file_name,
            journal,
            MAX_JOURNAL_BYTES,
            before_commit,
        )?)
    }
}

impl<'a> JournalTransaction<'a> {
    pub fn read_journal(&self) -> Result<Option<CreationJournal>, JournalError> {
        self.store.read_unlocked()
    }

    pub fn initialize_journal(
        &self,
        plan: &Plan,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        if self.read_journal()?.is_some() {
            return invalid("creation journal already exists");
        }

        let journal = CreationJournal::new(plan, timestamp)?;
        self.write_journal(&journal)?;
        Ok(journal)
    }

    pub fn record_instance_id(
        &self,
        plan: &Plan,
        instance_id: &str,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        let mut journal = self.required_journal()?;
        journal.record_instance_id(plan, instance_id, timestamp)?;
        self.write_journal(&journal)?;
        Ok(journal)
    }

    pub fn complete_command(
        &self,
        plan: &Plan,
        command_index: usize,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        let mut journal = self.required_journal()?;
        journal.complete_command(plan, command_index, timestamp)?;
        self.write_journal(&journal)?;
        Ok(journal)
    }

    pub fn complete_sandbox_create(
        &self,
        plan: &Plan,
        timestamp: Timestamp,
    ) -> Result<CreationJournal, JournalError> {
        let mut journal = self.required_journal()?;
        journal.complete_sandbox_create(plan, timestamp)?;
        self.write_journal(&journal)?;
        Ok(journal)
    }

    pub fn read_host_state(&self) -> Result<Option<crate::host_state::HostState>, JournalError> {
        Ok(self
            .store
            .host_store
            .read_yaml_file::<crate::host_state::HostState>(
                "state.yaml",
                crate::host_state::MAX_STATE_BYTES,
            )?)
    }

    pub fn write_host_state(
        &self,
        state: &crate::host_state::HostState,
    ) -> Result<(), JournalError> {
        Ok(self.store.host_store.write_yaml_file(
            "state.yaml",
            state,
            crate::host_state::MAX_STATE_BYTES,
            |_| Ok(()),
        )?)
    }

    pub(crate) fn remove_lifecycle_files(&self) -> Result<(), JournalError> {
        self.store
            .host_store
            .remove_yaml_file(self.store.journal_file_name)?;
        if let Some(mut state) = self.read_host_state()? {
            state
                .roles
                .retain(|role_state| role_state.role != self.store.role);
            if state.roles.is_empty() {
                self.store.host_store.remove_yaml_file("state.yaml")?;
            } else {
                self.write_host_state(&state)?;
            }
        }

        Ok(())
    }

    fn required_journal(&self) -> Result<CreationJournal, JournalError> {
        self.read_journal()?
            .ok_or_else(|| JournalError::Validation {
                message: "creation journal is absent".to_string(),
            })
    }

    fn write_journal(&self, journal: &CreationJournal) -> Result<(), JournalError> {
        self.store.write_unlocked(journal, |_| Ok(()))
    }
}

fn journal_file_name(role: Role) -> &'static str {
    match role {
        Role::Default => DEFAULT_JOURNAL_FILE_NAME,
        Role::Test => TEST_JOURNAL_FILE_NAME,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        host_state::HostStateError,
        manifest::{Manifest, Role as ManifestRole},
        plan::{self, HostConfig},
    };
    use std::fs;
    use std::path::PathBuf;

    fn timestamp(value: u64) -> Timestamp {
        Timestamp {
            unix_seconds: value,
            nanoseconds: 0,
        }
    }

    fn rendered_plan() -> plan::Plan {
        let repository_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let manifest = Manifest::load(&repository_root).expect("repository manifest");
        let host_config = HostConfig::new("llm.example.internal").expect("host config");
        plan::render(
            &repository_root,
            &manifest,
            ManifestRole::Test,
            &host_config,
        )
        .expect("rendered plan")
    }

    #[test]
    fn crash_before_journal_commit_leaves_previous_complete_journal() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let store = JournalStore::new(directory.path().join("ods"));
        let plan = rendered_plan();
        store
            .initialize(&plan, timestamp(1))
            .expect("initialize journal");
        store
            .complete_command(&plan, 0, timestamp(2))
            .expect("complete first command");

        let error = store
            .complete_command_with_hook(&plan, 1, timestamp(3), |temporary_path| {
                assert!(temporary_path.exists());
                Err(HostStateError::Validation {
                    message: "simulated crash before commit".to_string(),
                })
            })
            .expect_err("interrupted commit");

        assert!(error.to_string().contains("simulated crash"), "{error}");
        let journal = store.read().expect("read journal").expect("journal");
        assert!(journal.commands[0].completed_at.is_some());
        assert!(journal.commands[1].completed_at.is_none());
        assert_eq!(
            journal
                .resume_point(&plan)
                .expect("resume point after crash"),
            ResumePoint::Command {
                phase: journal.commands[1].phase,
                command_index: 1,
            }
        );
    }

    #[test]
    fn journal_reads_do_not_create_state_paths() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let store = JournalStore::new(directory.path().join("ods"));

        let journal = store.read().expect("read absent journal");

        assert!(journal.is_none());
        assert!(!directory.path().join("ods").exists());
    }

    #[test]
    fn journal_writes_use_restricted_modes() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let state_directory = directory.path().join("ods");
        let store = JournalStore::new(state_directory.clone());
        let plan = rendered_plan();
        store
            .initialize(&plan, timestamp(1))
            .expect("initialize journal");

        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&state_directory)
                .expect("state directory")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(state_directory.join("journal.yaml"))
                .expect("journal file")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
