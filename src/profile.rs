use crate::manifest::{Digest, Manifest, ManifestError};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};
use thiserror::Error;

const PROFILE_STORE_SCHEMA_VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("profile I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid profiles.yaml: {0}")]
    Store(#[from] serde_yaml::Error),
    #[error("invalid profile: {0}")]
    Manifest(#[from] ManifestError),
    #[error("invalid profile: {message}")]
    Validation { message: String },
    #[error("git failed: {message}")]
    Git { message: String },
}

impl ProfileError {
    fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
        }
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError::validation(message))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileStore {
    schema_version: u8,
    profiles: BTreeMap<String, ProfileRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileRecord {
    source: String,
    #[serde(rename = "ref")]
    git_ref: String,
    commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    manifest_digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledProfile {
    alias: String,
    root: PathBuf,
    record: Option<ProfileRecord>,
    manifest_digest: Digest,
}

impl ProfileStore {
    pub fn load(home: &Path) -> Result<Self, ProfileError> {
        let config_directory = home.join(".config/ods");
        if !config_directory.exists() {
            return Ok(Self::default());
        }
        require_directory_mode(&config_directory, 0o700, "ods config directory")?;

        let store_path = config_directory.join("profiles.yaml");
        if !store_path.exists() {
            return Ok(Self::default());
        }
        require_regular_file_mode(&store_path, 0o600, "profiles.yaml")?;
        let store: Self = serde_yaml::from_str(&fs::read_to_string(store_path)?)?;
        store.validate(home)?;
        Ok(store)
    }

    pub fn records(&self) -> impl Iterator<Item = (&String, &ProfileRecord)> {
        self.profiles.iter()
    }

    pub fn resolve(&self, home: &Path, alias: &str) -> Result<InstalledProfile, ProfileError> {
        let record = self.profiles.get(alias).ok_or_else(|| {
            ProfileError::validation(format!("profile '{alias}' is not installed"))
        })?;
        let root = profile_root(home, &record.manifest_digest);
        let manifest = load_profile_manifest(&root)?;
        if manifest.semantic_digest()? != record.manifest_digest {
            return invalid(format!(
                "installed profile '{alias}' does not match its recorded manifest digest"
            ));
        }

        Ok(InstalledProfile {
            alias: alias.to_string(),
            root,
            record: Some(record.clone()),
            manifest_digest: record.manifest_digest.clone(),
        })
    }

    fn save(&self, home: &Path) -> Result<(), ProfileError> {
        let config_directory = home.join(".config/ods");
        ensure_directory_mode(&config_directory, 0o700, "ods config directory")?;
        let store_path = config_directory.join("profiles.yaml");
        if store_path.exists() {
            require_regular_file_mode(&store_path, 0o600, "profiles.yaml")?;
        }

        let text = serde_yaml::to_string(self)?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".ods-profiles-")
            .suffix(".tmp")
            .permissions(PermissionsExt::from_mode(0o600))
            .tempfile_in(&config_directory)?;
        temporary.write_all(text.as_bytes())?;
        temporary.flush()?;
        temporary
            .persist(&store_path)
            .map_err(|error| ProfileError::Io(error.error))?;

        Ok(())
    }

    fn validate(&self, home: &Path) -> Result<(), ProfileError> {
        if self.schema_version != PROFILE_STORE_SCHEMA_VERSION {
            return invalid(format!(
                "unsupported profiles.yaml schema version {}",
                self.schema_version
            ));
        }

        for (alias, record) in &self.profiles {
            validate_alias(alias, "profile alias")?;
            record.validate()?;
            let profile = self.resolve(home, alias)?;
            if profile.record.as_ref() != Some(record) {
                return invalid(format!(
                    "profile '{alias}' has inconsistent stored metadata"
                ));
            }
        }

        Ok(())
    }
}

impl Default for ProfileStore {
    fn default() -> Self {
        Self {
            schema_version: PROFILE_STORE_SCHEMA_VERSION,
            profiles: BTreeMap::new(),
        }
    }
}

impl ProfileRecord {
    fn validate(&self) -> Result<(), ProfileError> {
        validate_https_source(&self.source)?;
        validate_git_ref(&self.git_ref)?;
        validate_commit(&self.commit)?;
        if let Some(path) = &self.path {
            validate_relative_path(path, "profile path")?;
        }
        Ok(())
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn git_ref(&self) -> &str {
        &self.git_ref
    }

    pub fn commit(&self) -> &str {
        &self.commit
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    pub fn manifest_digest(&self) -> &Digest {
        &self.manifest_digest
    }
}

impl InstalledProfile {
    pub fn alias(&self) -> &str {
        &self.alias
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn record(&self) -> Option<&ProfileRecord> {
        self.record.as_ref()
    }

    pub fn manifest_digest(&self) -> &Digest {
        &self.manifest_digest
    }

    pub fn development(root: PathBuf, manifest_digest: Digest) -> Self {
        Self {
            alias: "development".to_string(),
            root,
            record: None,
            manifest_digest,
        }
    }
}

pub fn install(
    home: &Path,
    source: &str,
    git_ref: &str,
    profile_path: Option<&str>,
    alias: &str,
) -> Result<InstalledProfile, ProfileError> {
    validate_https_source(source)?;
    validate_git_ref(git_ref)?;
    if let Some(path) = profile_path {
        validate_relative_path(path, "profile path")?;
    }
    validate_alias(alias, "profile alias")?;

    let checkout_parent = tempfile::tempdir()?;
    let checkout = checkout_parent.path().join("checkout");
    run_git(&[
        "clone",
        "--quiet",
        "--branch",
        git_ref,
        "--single-branch",
        source,
        &checkout.to_string_lossy(),
    ])?;
    let commit = run_git(&["-C", &checkout.to_string_lossy(), "rev-parse", "HEAD"])?;
    validate_commit(commit.trim())?;

    install_from_checkout(
        home,
        &checkout,
        source,
        git_ref,
        commit.trim(),
        profile_path,
        alias,
    )
}

pub fn install_from_checkout(
    home: &Path,
    checkout: &Path,
    source: &str,
    git_ref: &str,
    commit: &str,
    profile_path: Option<&str>,
    alias: &str,
) -> Result<InstalledProfile, ProfileError> {
    validate_https_source(source)?;
    validate_git_ref(git_ref)?;
    validate_commit(commit)?;
    if let Some(path) = profile_path {
        validate_relative_path(path, "profile path")?;
    }
    validate_alias(alias, "profile alias")?;

    let mut store = ProfileStore::load(home)?;
    let profile_root = checkout_root(checkout, profile_path, "profile path")?;
    let manifest = load_profile_manifest(&profile_root)?;
    let manifest_digest = manifest.semantic_digest()?;
    let destination = profile_root_path(home, &manifest_digest);
    let profiles_directory = home.join(".local/share/ods/profiles");
    ensure_directory_mode(&profiles_directory, 0o700, "ODS profiles directory")?;

    if destination.exists() {
        let existing_manifest = load_profile_manifest(&destination)?;
        if existing_manifest.semantic_digest()? != manifest_digest {
            return invalid("manifest digest collision in the installed profile directory");
        }
    } else {
        let staging = tempfile::tempdir_in(&profiles_directory)?;
        let staged_profile = staging.path().join("profile");
        copy_profile(&profile_root, &staged_profile, "profile")?;
        fs::rename(&staged_profile, &destination)?;
    }

    store.profiles.insert(
        alias.to_string(),
        ProfileRecord {
            source: source.to_string(),
            git_ref: git_ref.to_string(),
            commit: commit.to_string(),
            path: profile_path.map(str::to_string),
            manifest_digest,
        },
    );
    store.validate(home)?;
    store.save(home)?;
    store.resolve(home, alias)
}

pub fn validate_profile_path(path: &Path) -> Result<(Manifest, Digest), ProfileError> {
    let root_metadata = fs::symlink_metadata(path)?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return invalid("profile path must be a directory, not a symlink");
    }
    let manifest = load_profile_manifest(path)?;
    let digest = manifest.semantic_digest()?;
    Ok((manifest, digest))
}

fn load_profile_manifest(root: &Path) -> Result<Manifest, ProfileError> {
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid("installed profile root must be a directory, not a symlink");
    }
    Ok(Manifest::load(root)?)
}

pub(crate) fn checkout_root(
    checkout: &Path,
    path: Option<&str>,
    label: &str,
) -> Result<PathBuf, ProfileError> {
    if path.is_none() {
        return Ok(checkout.to_path_buf());
    }
    let relative = path.expect("checked above");
    validate_relative_path(relative, label)?;
    let mut current = checkout.to_path_buf();
    for component in relative.split('/') {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            return invalid(format!("{label} traverses a symlink"));
        }
    }
    if !current.is_dir() {
        return invalid(format!("{label} is not a directory"));
    }
    Ok(current)
}

pub(crate) fn copy_profile(
    source: &Path,
    destination: &Path,
    label: &str,
) -> Result<(), ProfileError> {
    fs::create_dir(destination)?;
    fs::set_permissions(destination, PermissionsExt::from_mode(0o700))?;
    copy_profile_directory(source, destination, true, label)
}

pub(crate) fn copy_profile_directory(
    source: &Path,
    destination: &Path,
    is_root: bool,
    label: &str,
) -> Result<(), ProfileError> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if is_root && name == ".git" {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            return invalid(format!(
                "{label} contains a symlink: {}",
                entry.path().display()
            ));
        }

        let destination_path = destination.join(&name);
        if metadata.is_dir() {
            fs::create_dir(&destination_path)?;
            fs::set_permissions(&destination_path, PermissionsExt::from_mode(0o700))?;
            copy_profile_directory(&entry.path(), &destination_path, false, label)?;
        } else if metadata.is_file() {
            fs::copy(entry.path(), &destination_path)?;
            let mode = metadata.permissions().mode() & 0o777;
            fs::set_permissions(&destination_path, PermissionsExt::from_mode(mode))?;
        } else {
            return invalid(format!(
                "{label} contains a non-regular file: {}",
                entry.path().display()
            ));
        }
    }

    Ok(())
}

pub(crate) fn run_git(args: &[&str]) -> Result<String, ProfileError> {
    let output = Command::new("git").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ProfileError::Git {
            message: if stderr.is_empty() {
                format!(
                    "git {} exited with status {}",
                    args.join(" "),
                    output.status
                )
            } else {
                stderr
            },
        });
    }

    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_string())
        .map_err(|error| ProfileError::Git {
            message: format!("git returned non-UTF-8 output: {error}"),
        })
}

pub(crate) fn validate_https_source(source: &str) -> Result<(), ProfileError> {
    let remainder = source
        .strip_prefix("https://")
        .ok_or_else(|| ProfileError::validation("Git source must use HTTPS"))?;
    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\')
    {
        return invalid("Git source must include a host and must not contain credentials");
    }

    let host_end = if let Some(bracket_end) = authority
        .strip_prefix('[')
        .and_then(|_| authority.find(']'))
    {
        bracket_end + 1
    } else {
        authority.rfind(':').unwrap_or(authority.len())
    };
    let (host, port) = authority.split_at(host_end);
    if host.is_empty()
        || (!host.starts_with('[') && host.contains('/'))
        || (host.starts_with('[') && (!host.ends_with(']') || host.len() < 3))
    {
        return invalid("Git source has an invalid host");
    }
    if let Some(port) = port.strip_prefix(':') {
        if port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return invalid("Git source has an invalid port");
        }
    }

    let path_and_more = &remainder[authority_end..];
    if !path_and_more.starts_with('/')
        || path_and_more == "/"
        || path_and_more.contains('?')
        || path_and_more.contains('#')
        || path_and_more
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\')
    {
        return invalid("Git source has an invalid repository path");
    }

    Ok(())
}

pub(crate) fn validate_git_ref(value: &str) -> Result<(), ProfileError> {
    if value.is_empty()
        || value.len() > 255
        || value.starts_with('-')
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\t')
        || value.contains("..")
        || value.contains('\\')
        || value.contains('~')
        || value.contains('^')
        || value.contains(':')
        || value.contains('?')
        || value.contains('*')
        || value.contains('[')
    {
        return invalid("Git ref must be a 1-255 character tag or branch name");
    }

    Ok(())
}

pub(crate) fn validate_commit(value: &str) -> Result<(), ProfileError> {
    if (value.len() != 40 && value.len() != 64)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
    {
        return invalid("Git commit must be a lowercase hexadecimal object ID");
    }

    Ok(())
}

pub(crate) fn validate_alias(value: &str, label: &str) -> Result<(), ProfileError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return invalid(format!("{label} must be 1-128 lowercase name characters"));
    }

    Ok(())
}

pub(crate) fn validate_relative_path(value: &str, label: &str) -> Result<(), ProfileError> {
    if value.is_empty()
        || value.len() > 4096
        || value.starts_with('/')
        || value
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return invalid(format!("{label} must be a safe relative directory path"));
    }

    Ok(())
}

fn profile_root_path(home: &Path, digest: &Digest) -> PathBuf {
    home.join(".local/share/ods/profiles").join(digest.as_ref())
}

fn profile_root(home: &Path, digest: &Digest) -> PathBuf {
    profile_root_path(home, digest)
}

pub(crate) fn ensure_directory_mode(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<(), ProfileError> {
    let created_directly = !path.exists();
    fs::create_dir_all(path)?;
    if created_directly {
        fs::set_permissions(path, PermissionsExt::from_mode(mode))?;
    }
    require_directory_mode(path, mode, label)
}

pub(crate) fn require_directory_mode(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<(), ProfileError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid(format!("{label} must be a directory, not a symlink"));
    }
    if metadata.permissions().mode() & 0o777 != mode {
        return invalid(format!("{label} must use mode 0{mode:o}"));
    }

    Ok(())
}

pub(crate) fn require_regular_file_mode(
    path: &Path,
    mode: u32,
    label: &str,
) -> Result<(), ProfileError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid(format!("{label} must be a regular file, not a symlink"));
    }
    if metadata.permissions().mode() & 0o777 != mode {
        return invalid(format!("{label} must use mode 0{mode:o}"));
    }

    Ok(())
}
