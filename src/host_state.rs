use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::manifest::{CredentialPlacement, Digest, ProviderCategory, ProviderEndpoint};
use fs2::FileExt;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

const LOCK_FILE_NAME: &str = "mutation.lock";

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
    Deleting,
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

    pub fn try_acquire_mutation_lock(&self) -> Result<MutationLock, HostStateError> {
        self.acquire_mutation_lock(false)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_timestamps_are_rejected() {
        let timestamp = Timestamp {
            unix_seconds: 1,
            nanoseconds: 1_000_000_000,
        };
        let error = timestamp.validate().expect_err("invalid timestamp");

        assert!(
            error
                .to_string()
                .contains("timestamp nanoseconds must be less than one second"),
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

        let error = store
            .try_acquire_mutation_lock()
            .expect_err("wrong mode should fail");

        assert!(error.to_string().contains("mode 0700"), "{error}");
    }
}
