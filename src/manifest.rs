use std::{
    collections::BTreeSet,
    fmt, fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha256Digest, Sha256};

pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;
const MANIFEST_FILE_NAME: &str = "ods.lock.yaml";

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid manifest: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, ManifestError> {
    Err(ManifestError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Digest(String);

impl Digest {
    fn validate(value: &str) -> Result<(), ManifestError> {
        let encoded = value
            .strip_prefix("sha256:")
            .ok_or_else(|| ManifestError::Validation {
                message: "digest must use the sha256 algorithm".to_string(),
            })?;

        if encoded.len() != 64
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return invalid("sha256 digest must contain 64 lowercase hexadecimal characters");
        }

        Ok(())
    }

    pub(crate) fn from_sha256_bytes(bytes: &[u8]) -> Self {
        Self(format!("sha256:{:x}", Sha256::digest(bytes)))
    }

    fn from_reader(mut reader: impl std::io::Read) -> Result<Self, ManifestError> {
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];

        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            Sha256Digest::update(&mut digest, &buffer[..count]);
        }

        Ok(Self(format!("sha256:{:x}", digest.finalize())))
    }
}

impl TryFrom<String> for Digest {
    type Error = ManifestError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl From<Digest> for String {
    fn from(value: Digest) -> Self {
        value.0
    }
}

impl AsRef<str> for Digest {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepoArtifact(String);

impl RepoArtifact {
    const PREFIX: &'static str = "repo://";

    fn repository_path(&self) -> Result<&str, ManifestError> {
        let path = self
            .0
            .strip_prefix(Self::PREFIX)
            .ok_or_else(|| ManifestError::Validation {
                message: "repository artifact must use repo://".to_string(),
            })?;

        validate_repo_path(path)?;
        Ok(path)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RepoArtifact {
    type Error = ManifestError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let path = value
            .strip_prefix(Self::PREFIX)
            .ok_or_else(|| ManifestError::Validation {
                message: "repository artifact must use repo://".to_string(),
            })?;
        validate_repo_path(path)?;
        Ok(Self(value))
    }
}

impl From<RepoArtifact> for String {
    fn from(value: RepoArtifact) -> Self {
        value.0
    }
}

impl AsRef<str> for RepoArtifact {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RepoArtifact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct GuestPath(String);

impl GuestPath {
    fn validate(value: &str) -> Result<(), ManifestError> {
        if !value.starts_with("/sandbox/") {
            return invalid("guest destination must be absolute and rooted at /sandbox");
        }

        validate_path_components(value.strip_prefix('/').unwrap_or(value))?;
        Ok(())
    }
}

impl TryFrom<String> for GuestPath {
    type Error = ManifestError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl From<GuestPath> for String {
    fn from(value: GuestPath) -> Self {
        value.0
    }
}

impl AsRef<str> for GuestPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct FileMode(String);

impl FileMode {
    fn validate(value: &str) -> Result<(), ManifestError> {
        if value.len() != 4
            || !value.starts_with('0')
            || !value.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
        {
            return invalid("file mode must be a four-character octal string");
        }

        Ok(())
    }
}

impl TryFrom<String> for FileMode {
    type Error = ManifestError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl From<FileMode> for String {
    fn from(value: FileMode) -> Self {
        value.0
    }
}

impl AsRef<str> for FileMode {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn validate_repo_path(path: &str) -> Result<(), ManifestError> {
    if path.is_empty() || path.starts_with('/') {
        return invalid("repository artifact path must be relative to the repository root");
    }

    validate_path_components(path)
}

fn validate_path_components(path: &str) -> Result<(), ManifestError> {
    if path.len() > 1024 || path.contains('\\') || path.contains('\0') {
        return invalid("path is malformed or too long");
    }

    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return invalid(
                "path contains an empty, current-directory, or parent-directory component",
            );
        }
    }

    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub openshell_cli: OpenShellCli,
    pub image: Image,
    pub resources: Resources,
    pub base_policy: PolicyArtifact,
    pub guest_adapter: GuestFile,
    pub guest_files: Vec<GuestFile>,
    pub host_substitutions: Vec<HostSubstitution>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_variants: Vec<PolicyVariant>,
    pub roles: Vec<RoleConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenShellCli {
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub registry: String,
    pub repository: String,
    pub index_digest: Digest,
    pub platform_digests: Vec<PlatformDigest>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub overlay_disk_mib: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlatformDigest {
    pub architecture: Architecture,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    Amd64,
    Arm64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyArtifact {
    pub source: RepoArtifact,
    pub semantic_hash: Digest,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyVariant {
    pub name: String,
    pub policy: PolicyArtifact,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuestFile {
    pub source: RepoArtifact,
    pub destination: GuestPath,
    pub hash: Digest,
    pub mode: FileMode,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    pub role: Role,
    pub physical_name_template: String,
    pub deletion_policy: DeletionPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyArtifact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_variant: Option<String>,
    pub providers: Vec<Provider>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Default,
    Test,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeletionPolicy {
    Never,
    TestRoleOnly,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub source: RepoArtifact,
    pub id: String,
    pub provider_name: String,
    pub provider_type: String,
    pub credential: String,
    pub import_global: bool,
    pub profile_hash: Digest,
    pub category: ProviderCategory,
    pub endpoints: Vec<ProviderEndpoint>,
    pub credentials: Vec<CredentialPlacement>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostSubstitution {
    pub placeholder: String,
    pub host_config_key: HostConfigKey,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostConfigKey {
    LlmHost,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderCategory {
    Inference,
    SourceControl,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderEndpoint {
    pub host: String,
    pub port: u16,
    pub protocol: EndpointProtocol,
    pub access: Option<EndpointAccess>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EndpointProtocol {
    Rest,
    Graphql,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointAccess {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialPlacement {
    pub env_vars: Vec<String>,
    pub auth_style: AuthStyle,
    pub header_name: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthStyle {
    Bearer,
    Header,
}

impl Manifest {
    pub fn load(repository_root: &Path) -> Result<Self, ManifestError> {
        let path = repository_root.join(MANIFEST_FILE_NAME);
        let text = read_regular_file(&path, MAX_MANIFEST_BYTES)?;
        let manifest = Self::parse(&text)?;
        manifest.validate(repository_root)?;
        Ok(manifest)
    }

    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        Ok(serde_yaml::from_str(text)?)
    }

    pub fn validate(&self, repository_root: &Path) -> Result<(), ManifestError> {
        self.validate_shared(repository_root)?;
        self.validate_roles(repository_root)
    }

    pub(crate) fn validate_single_role_profile(
        &self,
        repository_root: &Path,
        role: Role,
    ) -> Result<(), ManifestError> {
        self.validate_shared(repository_root)?;
        self.validate_single_role(repository_root, role)
    }

    fn validate_shared(&self, repository_root: &Path) -> Result<(), ManifestError> {
        if self.schema_version != 1 {
            return invalid(format!(
                "unsupported manifest schema version {}",
                self.schema_version
            ));
        }

        self.validate_strings()?;
        Self::validate_openshell_cli(&self.openshell_cli)?;
        Self::validate_image(&self.image)?;
        Self::validate_resources(&self.resources)?;
        self.validate_host_substitutions()?;
        Self::validate_policy_artifact(&self.base_policy, repository_root)?;

        let mut variant_names = Vec::new();
        for variant in &self.policy_variants {
            validate_policy_variant_name(&variant.name)?;
            if variant_names.contains(&variant.name) {
                return invalid(format!("duplicate policy variant '{}'", variant.name));
            }
            variant_names.push(variant.name.clone());
            Self::validate_policy_artifact(&variant.policy, repository_root)?;
        }

        Self::validate_guest_file(&self.guest_adapter, repository_root)?;
        let mut destinations = vec![self.guest_adapter.destination.as_ref()];
        for guest_file in &self.guest_files {
            Self::validate_guest_file(guest_file, repository_root)?;
            if destinations.contains(&guest_file.destination.as_ref()) {
                return invalid(format!(
                    "duplicate guest destination '{}'",
                    guest_file.destination.as_ref()
                ));
            }
            destinations.push(guest_file.destination.as_ref());
        }

        Ok(())
    }

    pub fn semantic_digest(&self) -> Result<Digest, ManifestError> {
        let value = serde_json::to_value(self)?;
        canonical_digest(&value)
    }

    pub(crate) fn all_guest_files(&self) -> Vec<GuestFile> {
        let mut guest_files = vec![self.guest_adapter.clone()];
        guest_files.extend(self.guest_files.iter().cloned());
        guest_files
    }

    pub fn image_reference(&self) -> String {
        image_reference(&self.image)
    }

    pub fn role_policy(&self, role: Role) -> Result<&PolicyArtifact, ManifestError> {
        let role_name = match role {
            Role::Default => "default",
            Role::Test => "test",
        };
        let role_config = self
            .roles
            .iter()
            .find(|role_config| role_config.role == role)
            .ok_or_else(|| ManifestError::Validation {
                message: format!("manifest is missing the '{role_name}' role"),
            })?;

        if let Some(policy) = &role_config.policy {
            return Ok(policy);
        }

        let variant_name =
            role_config
                .policy_variant
                .as_deref()
                .ok_or_else(|| ManifestError::Validation {
                    message: format!(
                        "role '{role_name}' must define either a policy or policy_variant"
                    ),
                })?;
        let variant = self
            .policy_variants
            .iter()
            .find(|variant| variant.name == variant_name)
            .ok_or_else(|| ManifestError::Validation {
                message: format!("unknown policy variant '{variant_name}'"),
            })?;

        Ok(&variant.policy)
    }

    fn validate_strings(&self) -> Result<(), ManifestError> {
        let value = serde_json::to_value(self)?;
        validate_json_strings(&value)
    }

    pub(crate) fn validate_image(image: &Image) -> Result<(), ManifestError> {
        if image.registry.contains("://")
            || image.registry.contains('@')
            || image.registry.is_empty()
        {
            return invalid("image registry must be a registry host, not a reference");
        }

        if image.repository.contains(':')
            || image.repository.contains('@')
            || image.repository.contains("..")
            || image.repository.is_empty()
        {
            return invalid("image repository must not contain a tag or digest");
        }

        let mut architectures = Vec::new();
        for platform in &image.platform_digests {
            if architectures.contains(&platform.architecture) {
                return invalid("duplicate image platform architecture");
            }
            architectures.push(platform.architecture);
        }

        if !architectures.contains(&Architecture::Amd64)
            || !architectures.contains(&Architecture::Arm64)
        {
            return invalid("image must pin both linux/amd64 and linux/arm64 platform digests");
        }

        Ok(())
    }

    pub(crate) fn validate_openshell_cli(
        openshell_cli: &OpenShellCli,
    ) -> Result<(), ManifestError> {
        if openshell_cli.version.is_empty()
            || openshell_cli.version.contains(':')
            || openshell_cli.version.contains(char::is_control)
        {
            return invalid("OpenShell CLI version must be a non-empty version without colons or control characters");
        }

        Ok(())
    }

    pub(crate) fn validate_resources(resources: &Resources) -> Result<(), ManifestError> {
        if resources.vcpus == 0 || resources.memory_mib == 0 || resources.overlay_disk_mib == 0 {
            return invalid("resource values must be positive");
        }

        Ok(())
    }

    fn validate_host_substitutions(&self) -> Result<(), ManifestError> {
        let placeholders = validate_host_substitutions(&self.host_substitutions)?;

        for role in &self.roles {
            for provider in &role.providers {
                for endpoint in &provider.endpoints {
                    validate_endpoint_substitution(endpoint, &placeholders)?;
                }
            }
        }

        Ok(())
    }

    pub(crate) fn validate_policy_artifact(
        policy: &PolicyArtifact,
        repository_root: &Path,
    ) -> Result<(), ManifestError> {
        let path = resolve_repository_file(repository_root, &policy.source)?;
        let actual_hash = policy_semantic_hash(&path)?;
        if actual_hash != policy.semantic_hash {
            return invalid(format!(
                "policy semantic hash mismatch for '{}': expected {}, computed {}",
                policy.source, policy.semantic_hash, actual_hash
            ));
        }

        Ok(())
    }

    pub(crate) fn validate_guest_file(
        guest_file: &GuestFile,
        repository_root: &Path,
    ) -> Result<(), ManifestError> {
        let path = resolve_repository_file(repository_root, &guest_file.source)?;
        let actual_hash = Digest::from_reader(fs::File::open(&path)?)?;
        if actual_hash != guest_file.hash {
            return invalid(format!(
                "guest file hash mismatch for '{}': expected {}, computed {}",
                guest_file.source, guest_file.hash, actual_hash
            ));
        }

        Ok(())
    }

    pub(crate) fn validate_single_role(
        &self,
        repository_root: &Path,
        role: Role,
    ) -> Result<(), ManifestError> {
        self.validate_role_entries(repository_root)?;
        if self.roles.len() != 1 || self.roles[0].role != role {
            return invalid(format!(
                "execution manifest must define only the {role:?} role"
            ));
        }
        Ok(())
    }

    fn validate_roles(&self, repository_root: &Path) -> Result<(), ManifestError> {
        self.validate_role_entries(repository_root)?;
        let roles = self.roles.iter().map(|role| role.role).collect::<Vec<_>>();
        if !roles.contains(&Role::Default) || !roles.contains(&Role::Test) {
            return invalid("manifest must define exactly the default and test roles");
        }

        let default_names = self
            .roles
            .iter()
            .filter(|role| role.role == Role::Default)
            .map(|role| role.physical_name_template.as_str())
            .collect::<Vec<_>>();
        let test_names = self
            .roles
            .iter()
            .filter(|role| role.role == Role::Test)
            .map(|role| role.physical_name_template.as_str())
            .collect::<Vec<_>>();
        if default_names == test_names {
            return invalid("default and test roles must use different physical names");
        }

        Ok(())
    }

    fn validate_role_entries(&self, repository_root: &Path) -> Result<(), ManifestError> {
        let mut roles = Vec::new();
        for role in &self.roles {
            if roles.contains(&role.role) {
                return invalid(format!("duplicate role '{}'", role.role_name()));
            }
            roles.push(role.role);

            let required_policy = match role.role {
                Role::Default => DeletionPolicy::Never,
                Role::Test => DeletionPolicy::TestRoleOnly,
            };
            if role.deletion_policy != required_policy {
                return invalid(format!(
                    "role '{}' has an invalid deletion policy",
                    role.role_name()
                ));
            }

            if role.physical_name_template.is_empty() {
                return invalid(format!(
                    "role '{}' has an empty physical name",
                    role.role_name()
                ));
            }
            if role.physical_name_template.contains('/')
                || role.physical_name_template.contains('\\')
                || role.physical_name_template.contains('\0')
                || role.physical_name_template.trim() != role.physical_name_template
            {
                return invalid(format!(
                    "role '{}' has an invalid physical name",
                    role.role_name()
                ));
            }

            match (&role.policy, &role.policy_variant) {
                (Some(_), Some(_)) => {
                    return invalid(format!(
                        "role '{}' defines both a policy and policy_variant",
                        role.role_name()
                    ));
                }
                (Some(policy), None) => Self::validate_policy_artifact(policy, repository_root)?,
                (None, Some(variant_name)) => {
                    if !self
                        .policy_variants
                        .iter()
                        .any(|variant| variant.name == *variant_name)
                    {
                        return invalid(format!(
                            "role '{}' references unknown policy variant '{variant_name}'",
                            role.role_name()
                        ));
                    }
                }
                (None, None) => {
                    return invalid(format!(
                        "role '{}' must define either a policy or policy_variant",
                        role.role_name()
                    ));
                }
            }

            self.role_policy(role.role)?;

            let mut provider_ids = Vec::new();
            let mut provider_names = Vec::new();
            for provider in &role.providers {
                if provider_ids.contains(&provider.id) {
                    return invalid(format!(
                        "duplicate provider '{}' in role '{}'",
                        provider.id,
                        role.role_name()
                    ));
                }
                provider_ids.push(provider.id.clone());
                if provider.provider_name.is_empty()
                    || provider.provider_name.contains('/')
                    || provider.provider_name.contains('\\')
                    || provider.provider_name.contains('\0')
                    || provider.provider_name.trim() != provider.provider_name
                {
                    return invalid(format!(
                        "provider '{}' in role '{}' has an invalid provider name",
                        provider.id,
                        role.role_name()
                    ));
                }
                if provider_names.contains(&provider.provider_name) {
                    return invalid(format!(
                        "duplicate provider name '{}' in role '{}'",
                        provider.provider_name,
                        role.role_name()
                    ));
                }
                provider_names.push(provider.provider_name.clone());
                if provider.provider_type.is_empty() || provider.credential.is_empty() {
                    return invalid(format!(
                        "provider '{}' in role '{}' must define a type and credential",
                        provider.id,
                        role.role_name()
                    ));
                }
                Self::validate_provider(provider, repository_root)?;
            }
        }

        Ok(())
    }

    pub(crate) fn validate_provider(
        provider: &Provider,
        repository_root: &Path,
    ) -> Result<(), ManifestError> {
        let path = resolve_repository_file(repository_root, &provider.source)?;
        let actual_hash = Digest::from_reader(fs::File::open(&path)?)?;
        if actual_hash != provider.profile_hash {
            return invalid(format!(
                "provider profile hash mismatch for '{}': expected {}, computed {}",
                provider.source, provider.profile_hash, actual_hash
            ));
        }

        let profile: ProviderFile = serde_yaml::from_reader(fs::File::open(&path)?)?;
        if profile.id != provider.id {
            return invalid(format!(
                "provider ID mismatch for '{}': expected '{}', found '{}'",
                provider.source, provider.id, profile.id
            ));
        }
        if profile.id != provider.provider_type {
            return invalid(format!(
                "provider type mismatch for '{}': expected '{}', found '{}'",
                provider.source, profile.id, provider.provider_type
            ));
        }
        if profile.category != provider.category {
            return invalid(format!(
                "provider category mismatch for '{}': expected {:?}, found {:?}",
                provider.source, provider.category, profile.category
            ));
        }
        let endpoints_match = profile.endpoints.len() == provider.endpoints.len()
            && profile
                .endpoints
                .iter()
                .zip(&provider.endpoints)
                .all(|(actual, expected)| {
                    actual.host == expected.host
                        && actual.port == expected.port
                        && actual.protocol == expected.protocol
                        && actual.access == expected.access
                });
        if !endpoints_match {
            return invalid(format!(
                "provider endpoint mismatch for '{}'",
                provider.source
            ));
        }
        let credentials_match =
            profile.credentials.len() == provider.credentials.len()
                && profile.credentials.iter().zip(&provider.credentials).all(
                    |(actual, expected)| {
                        actual.env_vars == expected.env_vars
                            && actual.auth_style == expected.auth_style
                            && actual.header_name == expected.header_name
                    },
                );
        if !credentials_match {
            return invalid(format!(
                "provider credential placement mismatch for '{}'",
                provider.source
            ));
        }

        Ok(())
    }
}

impl RoleConfig {
    fn role_name(&self) -> &'static str {
        match self.role {
            Role::Default => "default",
            Role::Test => "test",
        }
    }
}

#[derive(Debug, Deserialize)]
struct ProviderFile {
    id: String,
    category: ProviderCategory,
    credentials: Vec<ProviderCredentialFile>,
    endpoints: Vec<ProviderEndpointFile>,
}

#[derive(Debug, Deserialize)]
struct ProviderCredentialFile {
    env_vars: Vec<String>,
    auth_style: AuthStyle,
    header_name: String,
}

#[derive(Debug, Deserialize)]
struct ProviderEndpointFile {
    host: String,
    port: u16,
    protocol: EndpointProtocol,
    access: Option<EndpointAccess>,
}

pub fn policy_semantic_hash(path: &Path) -> Result<Digest, ManifestError> {
    let text = fs::read_to_string(path)?;
    policy_semantic_hash_text(&text)
}

fn validate_policy_variant_name(name: &str) -> Result<(), ManifestError> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return invalid("policy variant name must be 1-128 lowercase name characters");
    }

    Ok(())
}

pub fn policy_semantic_hash_text(text: &str) -> Result<Digest, ManifestError> {
    let value: serde_yaml::Value = serde_yaml::from_str(text)?;
    let canonical_value = yaml_value_to_json(value)?;
    let canonical_bytes = serde_json::to_vec(&canonical_value)?;
    Ok(Digest::from_sha256_bytes(&canonical_bytes))
}

pub(crate) fn policy_semantic_hash_for_artifact(
    repository_root: &Path,
    policy: &PolicyArtifact,
) -> Result<Digest, ManifestError> {
    let expected_path = policy.source.as_ref().trim_start_matches("repo://");
    let expected_text = fs::read_to_string(repository_root.join(expected_path))?;
    policy_semantic_hash_text(&expected_text)
}

pub(crate) fn read_regular_file(path: &Path, max_bytes: u64) -> Result<String, ManifestError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return invalid("manifest must be a regular file, not a symlink");
    }
    if metadata.len() > max_bytes {
        return invalid(format!(
            "manifest is {} bytes; maximum is {max_bytes}",
            metadata.len()
        ));
    }

    Ok(fs::read_to_string(path)?)
}

pub(crate) fn canonical_digest(value: &serde_json::Value) -> Result<Digest, ManifestError> {
    let canonical = serde_json::to_vec(value)?;
    Ok(Digest::from_sha256_bytes(&canonical))
}

pub(crate) fn image_reference(image: &Image) -> String {
    format!(
        "{}/{}@{}",
        image.registry, image.repository, image.index_digest
    )
}

pub(crate) fn validate_host_substitutions(
    substitutions: &[HostSubstitution],
) -> Result<BTreeSet<String>, ManifestError> {
    let mut placeholders = BTreeSet::new();
    let mut keys = Vec::new();
    for substitution in substitutions {
        let inner_end = substitution.placeholder.len().saturating_sub(1);
        if !(substitution.placeholder.starts_with('<')
            && substitution.placeholder.ends_with('>')
            && inner_end > 1
            && substitution.placeholder[1..inner_end]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
        {
            return invalid("host substitution placeholder must be <kebab-case-name>");
        }
        if !placeholders.insert(substitution.placeholder.clone()) {
            return invalid(format!(
                "duplicate host substitution placeholder '{}'",
                substitution.placeholder
            ));
        }
        if keys.contains(&substitution.host_config_key) {
            return invalid("duplicate host substitution configuration key");
        }
        keys.push(substitution.host_config_key);
    }

    Ok(placeholders)
}

pub(crate) fn validate_endpoint_substitution(
    endpoint: &ProviderEndpoint,
    placeholders: &BTreeSet<String>,
) -> Result<(), ManifestError> {
    let declared = placeholders.contains(&endpoint.host);
    if (endpoint.host.starts_with('<') || endpoint.host.ends_with('>')) && !declared {
        return invalid(format!(
            "provider endpoint '{}' uses an undeclared host substitution",
            endpoint.host
        ));
    }
    if !declared && (endpoint.host.contains('<') || endpoint.host.contains('>')) {
        return invalid("provider endpoint contains malformed substitution syntax");
    }

    Ok(())
}

fn yaml_value_to_json(value: serde_yaml::Value) -> Result<serde_json::Value, ManifestError> {
    match value {
        serde_yaml::Value::Null => Ok(serde_json::Value::Null),
        serde_yaml::Value::Bool(value) => Ok(serde_json::Value::Bool(value)),
        serde_yaml::Value::Number(value) => {
            if let Some(number) = value.as_u64().map(serde_json::Value::from) {
                Ok(number)
            } else if let Some(number) = value.as_i64().map(serde_json::Value::from) {
                Ok(number)
            } else if let Some(number) = value
                .as_f64()
                .and_then(serde_json::Number::from_f64)
                .map(serde_json::Value::from)
            {
                Ok(number)
            } else {
                invalid("policy contains a number that cannot be represented canonically")
            }
        }
        serde_yaml::Value::String(value) => Ok(serde_json::Value::String(value)),
        serde_yaml::Value::Sequence(values) => Ok(serde_json::Value::Array(
            values
                .into_iter()
                .map(yaml_value_to_json)
                .collect::<Result<_, _>>()?,
        )),
        serde_yaml::Value::Mapping(mapping) => {
            let mut output = serde_json::Map::new();
            for (key, value) in mapping {
                let serde_yaml::Value::String(key) = key else {
                    return invalid("policy mapping keys must be strings");
                };
                output.insert(key, yaml_value_to_json(value)?);
            }
            Ok(serde_json::Value::Object(output))
        }
        serde_yaml::Value::Tagged(_) => invalid("policy contains an unsupported YAML tag"),
    }
}

pub(crate) fn validate_json_strings(value: &serde_json::Value) -> Result<(), ManifestError> {
    validate_json_strings_with_policy(value, MAX_STRING_BYTES, is_secret_shaped)
}

pub(crate) fn validate_tier1_json_strings(value: &serde_json::Value) -> Result<(), ManifestError> {
    validate_json_strings_with_policy(value, MAX_STRING_BYTES, |text| {
        text.starts_with("ghp_")
            || text.starts_with("github_pat_")
            || text.starts_with("sk-")
            || text.to_ascii_lowercase().contains("bearer ")
    })
}

fn validate_json_strings_with_policy(
    value: &serde_json::Value,
    max_string_bytes: usize,
    is_secret: fn(&str) -> bool,
) -> Result<(), ManifestError> {
    match value {
        serde_json::Value::String(text) => {
            if text.len() > max_string_bytes {
                return invalid(format!("string exceeds {max_string_bytes} bytes"));
            }
            if is_secret(text) {
                return invalid("manifest contains a secret-shaped value");
            }
            Ok(())
        }
        serde_json::Value::Array(values) => values.iter().try_for_each(validate_json_strings),
        serde_json::Value::Object(values) => values.values().try_for_each(validate_json_strings),
        _ => Ok(()),
    }
}

fn is_secret_shaped(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();

    if (lower.contains("-----begin") && lower.contains("private key-----"))
        || lower.starts_with("sk-")
        || lower.starts_with("ghp_")
        || lower.starts_with("gho_")
        || lower.starts_with("github_pat_")
        || lower.starts_with("xoxb-")
        || lower.starts_with("akia")
        || lower.contains("bearer ")
    {
        return true;
    }

    lower.split(&['\n', '\r']).any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let key = key.trim().to_ascii_lowercase();
        !value.trim().is_empty()
            && (key.ends_with("token")
                || key.ends_with("api_key")
                || key.ends_with("secret")
                || key.ends_with("password"))
    })
}

fn resolve_repository_file(
    repository_root: &Path,
    artifact: &RepoArtifact,
) -> Result<PathBuf, ManifestError> {
    let relative_path = artifact.repository_path()?;
    let mut current_path = repository_root.to_path_buf();

    for component in relative_path.split('/') {
        current_path.push(component);
        let metadata = fs::symlink_metadata(&current_path)?;
        if metadata.file_type().is_symlink() {
            return invalid(format!(
                "repository artifact '{}' traverses a symlink",
                artifact
            ));
        }
    }

    if !current_path.is_file() {
        return invalid(format!(
            "repository artifact '{}' is not a regular file",
            artifact
        ));
    }

    Ok(current_path)
}
