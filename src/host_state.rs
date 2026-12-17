use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::manifest::{CredentialPlacement, Digest, ProviderCategory, ProviderEndpoint, Role};
use fs2::FileExt;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const MAX_STATE_BYTES: u64 = 1024 * 1024;
const STATE_FILE_NAME: &str = "state.yaml";
const LOCK_FILE_NAME: &str = "mutation.lock";
const MAX_STRING_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum HostStateError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("another host-state mutation already holds the lock")]
    LockConflict,
    #[error("invalid host state: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, HostStateError> {
    Err(HostStateError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostState {
    pub schema_version: u32,
    pub roles: Vec<RoleState>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleState {
    pub role: Role,
    pub instance_id: String,
    pub provenance: Provenance,
    pub transaction_phase: TransactionPhase,
    pub manifest_digest: Digest,
    pub plan_hash: Option<Digest>,
    pub resolved_image_digest: Digest,
    pub provider_identities: Vec<ProviderIdentity>,
    pub approved_requests: Vec<ApprovedRequest>,
    pub backup: Option<BackupMetadata>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    OdsCreated,
    AdoptedAsIs,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransactionPhase {
    Idle,
    Preflight,
    RecordedPlan,
    Creating,
    Created,
    Uploading,
    Installing,
    AttachingProviders,
    Verifying,
    Complete,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderIdentity {
    pub id: String,
    pub profile_hash: Digest,
    pub category: ProviderCategory,
    pub endpoints: Vec<ProviderEndpoint>,
    pub credentials: Vec<CredentialPlacement>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovedRequest {
    pub request_id: String,
    pub snapshot_hash: Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackupMetadata {
    pub backup_id: String,
    pub checksum: Digest,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RestoreMetadata {
    pub backup_id: String,
    pub plan_hash: Digest,
    pub created_at: Timestamp,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    pub unix_seconds: u64,
    pub nanoseconds: u32,
}

impl Timestamp {
    pub fn now() -> Result<Self, HostStateError> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| HostStateError::Validation {
                message: format!("system clock is before the Unix epoch: {error}"),
            })?;
        Ok(Self {
            unix_seconds: duration.as_secs(),
            nanoseconds: duration.subsec_nanos(),
        })
    }

    pub(crate) fn validate(&self) -> Result<(), HostStateError> {
        if self.nanoseconds >= 1_000_000_000 {
            return invalid("timestamp nanoseconds must be less than one second");
        }

        Ok(())
    }
}

impl HostState {
    pub fn validate(&self) -> Result<(), HostStateError> {
        if self.schema_version != 1 {
            return invalid(format!(
                "unsupported host-state schema version {}",
                self.schema_version
            ));
        }

        let value = serde_json::to_value(self)?;
        validate_strings(&value)?;

        let mut roles = Vec::new();
        let mut instance_ids = Vec::new();
        for role_state in &self.roles {
            if roles.contains(&role_state.role) {
                return invalid(format!(
                    "duplicate role '{}' in host state",
                    role_state.role_name()
                ));
            }
            roles.push(role_state.role);
            if instance_ids.contains(&role_state.instance_id) {
                return invalid(format!(
                    "duplicate instance ID '{}' across roles",
                    role_state.instance_id
                ));
            }
            instance_ids.push(role_state.instance_id.clone());
            role_state.validate()?;
        }

        Ok(())
    }
}

impl RoleState {
    fn validate(&self) -> Result<(), HostStateError> {
        self.created_at.validate()?;
        self.updated_at.validate()?;

        if self.instance_id.is_empty()
            || self.instance_id.contains('/')
            || self.instance_id.contains('\\')
            || self.instance_id.contains('\0')
            || self.instance_id.trim() != self.instance_id
        {
            return invalid(format!(
                "role '{}' has an invalid instance ID",
                self.role_name()
            ));
        }

        match (self.provenance, self.plan_hash.as_ref()) {
            (Provenance::OdsCreated, Some(_)) | (Provenance::AdoptedAsIs, None) => {}
            (Provenance::OdsCreated, None) => {
                return invalid(format!(
                    "role '{}' with ods-created provenance must record a plan hash",
                    self.role_name()
                ));
            }
            (Provenance::AdoptedAsIs, Some(_)) => {
                return invalid(format!(
                    "role '{}' with adopted-as-is provenance must use an explicit null plan hash",
                    self.role_name()
                ));
            }
        }

        if self.provenance == Provenance::AdoptedAsIs
            && self.transaction_phase != TransactionPhase::Complete
        {
            return invalid(format!(
                "role '{}' with adopted-as-is provenance must be complete",
                self.role_name()
            ));
        }

        if self.updated_at < self.created_at {
            return invalid(format!(
                "role '{}' has an update timestamp before its creation timestamp",
                self.role_name()
            ));
        }

        let mut provider_ids = Vec::new();
        for provider in &self.provider_identities {
            if provider_ids.contains(&provider.id) {
                return invalid(format!(
                    "duplicate provider '{}' in role '{}'",
                    provider.id,
                    self.role_name()
                ));
            }
            provider_ids.push(provider.id.clone());
        }

        let mut request_ids = Vec::new();
        if let Some(backup) = &self.backup {
            backup.created_at.validate()?;
        }

        for request in &self.approved_requests {
            if request_ids.contains(&request.request_id) {
                return invalid(format!(
                    "duplicate approved request '{}' in role '{}'",
                    request.request_id,
                    self.role_name()
                ));
            }
            request_ids.push(request.request_id.clone());
        }

        Ok(())
    }

    pub(crate) fn role_name(&self) -> &'static str {
        match self.role {
            Role::Default => "default",
            Role::Test => "test",
        }
    }
}

#[derive(Debug)]
pub struct HostStateStore {
    state_directory: PathBuf,
}

impl HostStateStore {
    pub fn new(state_directory: impl Into<PathBuf>) -> Self {
        Self {
            state_directory: state_directory.into(),
        }
    }

    pub fn for_home(home: &Path) -> Self {
        Self::new(home.join(".local/state/ods"))
    }

    pub fn read(&self) -> Result<Option<HostState>, HostStateError> {
        self.validate_directory_permissions()?;
        self.read_unlocked()
    }

    pub fn try_acquire_mutation_lock(&self) -> Result<MutationLock, HostStateError> {
        self.acquire_mutation_lock(false)
    }

    pub(crate) fn validate_permissions(&self) -> Result<(), HostStateError> {
        self.validate_directory_permissions()
    }

    fn acquire_mutation_lock(&self, blocking: bool) -> Result<MutationLock, HostStateError> {
        self.ensure_state_directory()?;
        let lock_path = self.state_directory.join(LOCK_FILE_NAME);
        if let Ok(metadata) = fs::symlink_metadata(&lock_path) {
            if metadata.file_type().is_symlink() {
                return invalid("mutation lock path must be a regular file, not a symlink");
            }
            if !metadata.is_file() {
                return invalid("mutation lock path must be a regular file");
            }
        }

        let file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        if blocking {
            file.lock_exclusive()?;
        } else if let Err(error) = file.try_lock_exclusive() {
            if error.kind() != ErrorKind::WouldBlock {
                return Err(error.into());
            }
            return Err(HostStateError::LockConflict);
        }

        Ok(MutationLock { file })
    }

    pub fn try_mutate(
        &self,
        operation: impl FnOnce(Option<HostState>) -> Result<HostState, HostStateError>,
    ) -> Result<HostState, HostStateError> {
        let _guard = self.try_acquire_mutation_lock()?;
        let current = self.read_unlocked()?;
        let next = operation(current)?;
        next.validate()?;
        self.write_unlocked(&next, |_| Ok(()))?;
        Ok(next)
    }

    pub fn mutate(
        &self,
        operation: impl FnOnce(Option<HostState>) -> Result<HostState, HostStateError>,
    ) -> Result<HostState, HostStateError> {
        let guard = self.acquire_mutation_lock(true)?;
        let current = self.read_unlocked()?;
        let next = operation(current)?;
        next.validate()?;
        self.write_unlocked(&next, |_| Ok(()))?;
        drop(guard);
        Ok(next)
    }

    fn read_unlocked(&self) -> Result<Option<HostState>, HostStateError> {
        self.read_yaml_file::<HostState>(STATE_FILE_NAME, MAX_STATE_BYTES)
    }

    fn write_unlocked(
        &self,
        state: &HostState,
        before_commit: impl FnOnce(&Path) -> Result<(), HostStateError>,
    ) -> Result<(), HostStateError> {
        state.validate()?;
        self.write_yaml_file(STATE_FILE_NAME, state, MAX_STATE_BYTES, before_commit)
    }

    pub(crate) fn read_yaml_file<T: DeserializeOwned>(
        &self,
        file_name: &str,
        max_bytes: u64,
    ) -> Result<Option<T>, HostStateError> {
        let path = self.state_directory.join(file_name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            return invalid(format!("{file_name} must be a regular file, not a symlink"));
        }
        if !metadata.is_file() {
            return invalid(format!("{file_name} must be a regular file"));
        }
        if metadata.len() > max_bytes {
            return invalid(format!(
                "{file_name} is {} bytes; maximum is {max_bytes}",
                metadata.len()
            ));
        }
        if permission_mode(&path)? != 0o600 {
            return invalid(format!("{file_name} must use mode 0600"));
        }

        let text = fs::read_to_string(path)?;
        Ok(Some(serde_yaml::from_str(&text)?))
    }

    pub(crate) fn remove_yaml_file(&self, file_name: &str) -> Result<(), HostStateError> {
        let path = self.state_directory.join(file_name);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if metadata.file_type().is_symlink() {
            return invalid(format!("{file_name} must be a regular file, not a symlink"));
        }
        if !metadata.is_file() {
            return invalid(format!("{file_name} must be a regular file"));
        }
        if permission_mode(&path)? != 0o600 {
            return invalid(format!("{file_name} must use mode 0600"));
        }

        fs::remove_file(&path)?;
        Ok(())
    }

    pub(crate) fn write_yaml_file<T: Serialize>(
        &self,
        file_name: &str,
        value: &T,
        max_bytes: u64,
        before_commit: impl FnOnce(&Path) -> Result<(), HostStateError>,
    ) -> Result<(), HostStateError> {
        let text = serde_yaml::to_string(value)?;
        if text.len() as u64 > max_bytes {
            return invalid(format!(
                "serialized {file_name} is {} bytes; maximum is {max_bytes}",
                text.len()
            ));
        }

        let path = self.state_directory.join(file_name);
        let mut temporary = tempfile::Builder::new()
            .prefix(".ods-state-")
            .suffix(".tmp")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .tempfile_in(&self.state_directory)?;
        temporary.write_all(text.as_bytes())?;
        temporary.flush()?;
        temporary.as_file().sync_all()?;
        let temporary_path = temporary.into_temp_path();

        before_commit(&temporary_path)?;
        temporary_path
            .persist(path)
            .map_err(|error| HostStateError::Io(error.error))?;
        File::open(&self.state_directory)?.sync_all()?;

        Ok(())
    }

    fn ensure_state_directory(&self) -> Result<(), HostStateError> {
        if !self.state_directory.exists() {
            fs::create_dir_all(&self.state_directory)?;
            fs::set_permissions(
                &self.state_directory,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )?;
        }
        self.validate_directory_permissions()
    }

    fn validate_directory_permissions(&self) -> Result<(), HostStateError> {
        if !self.state_directory.exists() {
            return Ok(());
        }

        let metadata = fs::symlink_metadata(&self.state_directory)?;
        if metadata.file_type().is_symlink() {
            return invalid("state directory must be a directory, not a symlink");
        }
        if !metadata.is_dir() {
            return invalid("state path must be a directory");
        }
        if permission_mode(&self.state_directory)? != 0o700 {
            return invalid("state directory must use mode 0700");
        }

        Ok(())
    }
}

#[derive(Debug)]
pub struct MutationLock {
    file: File,
}

impl Drop for MutationLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn permission_mode(path: &Path) -> Result<u32, HostStateError> {
    use std::os::unix::fs::PermissionsExt;

    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

fn validate_strings(value: &serde_json::Value) -> Result<(), HostStateError> {
    match value {
        serde_json::Value::String(text) => {
            if text.len() > MAX_STRING_BYTES {
                return invalid(format!("string exceeds {MAX_STRING_BYTES} bytes"));
            }
            if text.starts_with("ghp_")
                || text.starts_with("github_pat_")
                || text.starts_with("sk-")
                || text.to_ascii_lowercase().contains("bearer ")
            {
                return invalid("host state contains a secret-shaped value");
            }
            Ok(())
        }
        serde_json::Value::Array(values) => values.iter().try_for_each(validate_strings),
        serde_json::Value::Object(values) => values.values().try_for_each(validate_strings),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_state() -> HostState {
        let timestamp = Timestamp {
            unix_seconds: 1,
            nanoseconds: 0,
        };
        HostState {
            schema_version: 1,
            roles: vec![RoleState {
                role: Role::Default,
                instance_id: "instance-1".to_string(),
                provenance: Provenance::OdsCreated,
                transaction_phase: TransactionPhase::Complete,
                manifest_digest: Digest::try_from(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                        .to_string(),
                )
                .unwrap(),
                plan_hash: Some(
                    Digest::try_from(
                        "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                    )
                    .unwrap(),
                ),
                resolved_image_digest: Digest::try_from(
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_string(),
                )
                .unwrap(),
                provider_identities: Vec::new(),
                approved_requests: Vec::new(),
                backup: None,
                created_at: timestamp,
                updated_at: timestamp,
            }],
        }
    }

    #[test]
    fn read_does_not_create_state_or_lock_paths() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let store = HostStateStore::new(directory.path().join("ods"));

        let state = store.read().expect("read empty state");

        assert!(state.is_none());
        assert!(!directory.path().join("ods").exists());
    }

    #[test]
    fn mutation_creates_restricted_paths_and_writes_atomically() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let store = HostStateStore::new(directory.path().join("ods"));

        store
            .try_mutate(|_| Ok(valid_state()))
            .expect("state mutation");

        assert_eq!(
            permission_mode(&directory.path().join("ods")).unwrap(),
            0o700
        );
        assert_eq!(
            permission_mode(&directory.path().join("ods/state.yaml")).unwrap(),
            0o600
        );
        assert_eq!(
            permission_mode(&directory.path().join("ods/mutation.lock")).unwrap(),
            0o600
        );
        assert!(store.read().expect("read state").is_some());
    }

    #[test]
    fn second_mutation_attempt_fails_fast_while_locked() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let store = HostStateStore::new(directory.path().join("ods"));
        let _guard = store.try_acquire_mutation_lock().expect("first lock");

        let error = store
            .try_acquire_mutation_lock()
            .expect_err("second lock should fail");

        assert!(matches!(error, HostStateError::LockConflict));
    }

    #[test]
    fn crash_before_commit_leaves_previous_complete_state() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let store = HostStateStore::new(directory.path().join("ods"));
        let original = valid_state();
        store
            .try_mutate({
                let original = original.clone();
                move |_| Ok(original)
            })
            .expect("initial state");

        let mut interrupted = valid_state();
        interrupted.roles[0].instance_id = "instance-2".to_string();
        let error = store
            .write_unlocked(&interrupted, |temporary_path| {
                assert!(temporary_path.exists());
                invalid("simulated crash before atomic commit")
            })
            .expect_err("write should be interrupted");

        assert!(error.to_string().contains("simulated crash"));
        let current = store.read().expect("read after crash").expect("old state");
        assert_eq!(current.roles[0].instance_id, "instance-1");
    }

    #[test]
    fn provenance_and_plan_hash_are_cross_validated() {
        let mut state = valid_state();
        state.roles[0].provenance = Provenance::AdoptedAsIs;
        let error = state
            .validate()
            .expect_err("adopted state cannot claim a plan");

        assert!(
            error
                .to_string()
                .contains("adopted-as-is provenance must use an explicit null plan hash"),
            "{error}"
        );
    }

    #[test]
    fn duplicate_roles_are_rejected() {
        let mut state = valid_state();
        state.roles.push(state.roles[0].clone());
        let error = state.validate().expect_err("duplicate role should fail");

        assert!(error.to_string().contains("duplicate role"), "{error}");
    }

    #[test]
    fn duplicate_instance_ids_across_roles_are_rejected() {
        let mut state = valid_state();
        let mut test_role = state.roles[0].clone();
        test_role.role = Role::Test;
        state.roles.push(test_role);

        let error = state
            .validate()
            .expect_err("duplicate instance ID should fail");

        assert!(
            error.to_string().contains("duplicate instance ID"),
            "{error}"
        );
    }

    #[test]
    fn unknown_state_fields_are_rejected() {
        let text = serde_yaml::to_string(&valid_state()).unwrap() + "unexpected: true\n";
        let error = serde_yaml::from_str::<HostState>(&text).expect_err("unknown field");

        assert!(
            error.to_string().contains("unknown field `unexpected`"),
            "{error}"
        );
    }

    #[test]
    fn wrong_state_directory_mode_fails_closed() {
        let directory = tempfile::tempdir().expect("temporary state parent");
        let state_directory = directory.path().join("ods");
        fs::create_dir_all(&state_directory).expect("state directory");
        fs::set_permissions(
            &state_directory,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("permissive mode");
        let store = HostStateStore::new(state_directory);

        let error = store.read().expect_err("wrong mode should fail");

        assert!(error.to_string().contains("mode 0700"), "{error}");
    }

    #[test]
    fn invalid_timestamps_are_rejected() {
        let mut state = valid_state();
        state.roles[0].created_at.nanoseconds = 1_000_000_000;
        let error = state.validate().expect_err("invalid timestamp");

        assert!(
            error
                .to_string()
                .contains("timestamp nanoseconds must be less than one second"),
            "{error}"
        );
    }
}
