use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::manifest::{
    Digest, GuestFile, HostSubstitution, Image, ManifestError, OpenShellCli, PolicyArtifact,
    Provider, Resources,
};

pub const CATALOG_SCHEMA_VERSION: u32 = 3;
const MANIFEST_FILE_NAME: &str = "ods.lock.yaml";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_STRING_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error("invalid catalog: {message}")]
    Validation { message: String },
    #[error("git failed: {message}")]
    Git { message: String },
}

impl From<crate::checkout::CheckoutError> for CatalogError {
    fn from(error: crate::checkout::CheckoutError) -> Self {
        match error {
            crate::checkout::CheckoutError::Io(error) => Self::Io(error),
            crate::checkout::CheckoutError::Validation { message } => Self::Validation { message },
            crate::checkout::CheckoutError::Git { message } => Self::Git { message },
        }
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, CatalogError> {
    Err(CatalogError::Validation {
        message: message.into(),
    })
}

fn template_manifest_error(error: ManifestError) -> CatalogError {
    match error {
        ManifestError::Validation { message } => CatalogError::Validation { message },
        error => CatalogError::Manifest(error),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogManifest {
    pub schema_version: u32,
    pub sandbox_templates: Vec<SandboxTemplate>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxTemplate {
    pub name: String,
    pub gateway_name_prefix: String,
    pub deletion_policy: DeletionPolicy,
    pub openshell_cli: OpenShellCli,
    pub image: Image,
    pub resources: Resources,
    pub base_policy: PolicyArtifact,
    pub guest_adapter: GuestFile,
    pub guest_files: Vec<GuestFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_environment: Option<GuestFile>,
    pub host_substitutions: Vec<HostSubstitution>,
    pub policy: PolicyArtifact,
    pub providers: Vec<Provider>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeletionPolicy {
    Managed,
}

impl CatalogManifest {
    pub fn load(repository_root: &Path) -> Result<Self, CatalogError> {
        let path = repository_root.join(MANIFEST_FILE_NAME);
        let text = crate::manifest::read_regular_file(&path, MAX_MANIFEST_BYTES)
            .map_err(template_manifest_error)?;
        let manifest = Self::parse(&text)?;
        manifest.validate(repository_root)?;
        Ok(manifest)
    }

    pub fn parse(text: &str) -> Result<Self, CatalogError> {
        Ok(serde_yaml::from_str(text)?)
    }

    pub fn validate(&self, repository_root: &Path) -> Result<(), CatalogError> {
        self.validate_shape()?;
        if self.sandbox_templates.is_empty() {
            return invalid("catalog must define at least one sandbox template");
        }

        let mut names = BTreeSet::new();
        for template in &self.sandbox_templates {
            if !names.insert(template.name.as_str()) {
                return invalid(format!("duplicate sandbox template '{}'", template.name));
            }
            template.validate_shape()?;
            validate_template(template, repository_root)?;
        }

        Ok(())
    }

    fn validate_shape(&self) -> Result<(), CatalogError> {
        if self.schema_version != CATALOG_SCHEMA_VERSION {
            return invalid(format!(
                "unsupported catalog schema version {}",
                self.schema_version
            ));
        }
        let value = serde_json::to_value(self)?;
        crate::manifest::validate_json_strings(&value).map_err(template_manifest_error)?;
        Ok(())
    }

    pub fn template(&self, name: &str) -> Result<&SandboxTemplate, CatalogError> {
        let mut matches = self
            .sandbox_templates
            .iter()
            .filter(|template| template.name == name);
        let Some(template) = matches.next() else {
            return invalid(format!("unknown sandbox template '{name}'"));
        };
        if matches.next().is_some() {
            return invalid(format!("sandbox template '{name}' is ambiguous"));
        }
        Ok(template)
    }

    pub fn template_digest(&self, name: &str) -> Result<Digest, CatalogError> {
        let template = self.template(name)?;
        let value = serde_json::to_value(template)?;
        Ok(crate::manifest::canonical_digest(&value)?)
    }

    pub fn catalog_digest(&self) -> Result<Digest, CatalogError> {
        let value = serde_json::to_value(self)?;
        Ok(crate::manifest::canonical_digest(&value)?)
    }
}

impl SandboxTemplate {
    fn validate_shape(&self) -> Result<(), CatalogError> {
        validate_identifier(&self.name, "template name")?;
        validate_identifier(&self.gateway_name_prefix, "gateway name prefix")?;
        if self.gateway_name_prefix.len() + 1 + crate::status::GATEWAY_NAME_MIN_SUFFIX_BYTES
            > crate::status::OPENSHELL_NAME_MAX_BYTES
        {
            return invalid(format!(
                "template gateway name prefix '{}' leaves no room for a unique suffix within OpenShell's {}-character limit",
                self.gateway_name_prefix,
                crate::status::OPENSHELL_NAME_MAX_BYTES
            ));
        }
        Ok(())
    }
}

fn validate_template(
    template: &SandboxTemplate,
    repository_root: &Path,
) -> Result<(), CatalogError> {
    crate::manifest::validate_openshell_cli(&template.openshell_cli)
        .map_err(template_manifest_error)?;
    crate::manifest::validate_image(&template.image).map_err(template_manifest_error)?;
    crate::manifest::validate_resources(&template.resources).map_err(template_manifest_error)?;
    crate::manifest::validate_policy_artifact(&template.base_policy, repository_root)
        .map_err(template_manifest_error)?;
    crate::manifest::validate_policy_artifact(&template.policy, repository_root)
        .map_err(template_manifest_error)?;

    let placeholders = crate::manifest::validate_host_substitutions(&template.host_substitutions)
        .map_err(template_manifest_error)?;

    crate::manifest::validate_guest_file(&template.guest_adapter, repository_root)
        .map_err(template_manifest_error)?;
    let mut destinations = BTreeSet::new();
    destinations.insert(template.guest_adapter.destination.as_ref());
    for guest_file in &template.guest_files {
        crate::manifest::validate_guest_file(guest_file, repository_root)
            .map_err(template_manifest_error)?;
        if !destinations.insert(guest_file.destination.as_ref()) {
            return invalid(format!(
                "duplicate guest destination '{}' in template '{}'",
                guest_file.destination.as_ref(),
                template.name
            ));
        }
    }

    if let Some(artifact) = &template.guest_environment {
        crate::manifest::validate_guest_file(artifact, repository_root)
            .map_err(template_manifest_error)?;
        if !destinations.insert(artifact.destination.as_ref()) {
            return invalid(format!(
                "duplicate guest destination '{}' in template '{}'",
                artifact.destination.as_ref(),
                template.name
            ));
        }
        let source = artifact.source.as_ref().trim_start_matches("repo://");
        let text = crate::manifest::read_regular_file(
            &repository_root.join(source),
            MAX_STRING_BYTES as u64,
        )
        .map_err(template_manifest_error)?;
        crate::manifest::validate_substitution_placeholders(
            artifact.source.as_ref(),
            &text,
            &placeholders,
        )
        .map_err(template_manifest_error)?;
    }

    let mut provider_ids = BTreeSet::new();
    let mut provider_names = BTreeSet::new();
    for provider in &template.providers {
        if !provider_ids.insert(provider.id.as_str()) {
            return invalid(format!(
                "duplicate provider '{}' in template '{}'",
                provider.id, template.name
            ));
        }
        if !provider_names.insert(provider.provider_name.as_str()) {
            return invalid(format!(
                "duplicate provider name '{}' in template '{}'",
                provider.provider_name, template.name
            ));
        }
        if provider.provider_name.is_empty()
            || provider.provider_name.contains('/')
            || provider.provider_name.contains('\\')
            || provider.provider_name.contains('\0')
            || provider.provider_name.trim() != provider.provider_name
        {
            return invalid(format!(
                "provider '{}' in template '{}' has an invalid provider name",
                provider.id, template.name
            ));
        }
        if provider.provider_type.is_empty() || provider.credential.is_empty() {
            return invalid(format!(
                "provider '{}' in template '{}' must define a type and credential",
                provider.id, template.name
            ));
        }
        for endpoint in &provider.endpoints {
            crate::manifest::validate_endpoint_substitution(endpoint, &placeholders)
                .map_err(template_manifest_error)?;
        }
        crate::manifest::validate_provider(provider, repository_root)
            .map_err(template_manifest_error)?;
    }

    Ok(())
}

fn validate_identifier(value: &str, label: &str) -> Result<(), CatalogError> {
    if value.is_empty()
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.trim() != value
        || value.len() > MAX_STRING_BYTES
    {
        return invalid(format!("sandbox template has an invalid {label}"));
    }
    Ok(())
}

const CATALOG_STORE_SCHEMA_VERSION: u8 = 1;
const REGISTRY_FILE_NAME: &str = "catalogs.yaml";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogStore {
    schema_version: u8,
    catalogs: BTreeMap<String, CatalogRecord>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CatalogRecord {
    source: String,
    #[serde(rename = "ref")]
    git_ref: String,
    commit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    catalog_digest: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledCatalog {
    alias: String,
    root: PathBuf,
    record: Option<CatalogRecord>,
    catalog_digest: Digest,
}

impl CatalogRecord {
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

    pub fn catalog_digest(&self) -> &Digest {
        &self.catalog_digest
    }

    fn validate(&self) -> Result<(), CatalogError> {
        crate::checkout::validate_https_source(&self.source)?;
        crate::checkout::validate_git_ref(&self.git_ref)?;
        crate::checkout::validate_commit(&self.commit)?;
        if let Some(path) = &self.path {
            crate::checkout::validate_relative_path(path, "catalog path")?;
        }
        Ok(())
    }
}

impl InstalledCatalog {
    pub fn alias(&self) -> &str {
        &self.alias
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn record(&self) -> Option<&CatalogRecord> {
        self.record.as_ref()
    }

    pub fn catalog_digest(&self) -> &Digest {
        &self.catalog_digest
    }
}

impl CatalogStore {
    pub fn load(home: &Path) -> Result<Self, CatalogError> {
        let config_directory = home.join(".config/ods");
        if !config_directory.exists() {
            return Ok(Self::default());
        }
        crate::checkout::require_directory_mode(&config_directory, 0o700, "ods config directory")?;

        let store_path = config_directory.join(REGISTRY_FILE_NAME);
        if !store_path.exists() {
            return Ok(Self::default());
        }
        crate::checkout::require_regular_file_mode(&store_path, 0o600, REGISTRY_FILE_NAME)?;
        let store: Self = serde_yaml::from_str(&fs::read_to_string(store_path)?)?;
        store.validate(home)?;
        Ok(store)
    }

    pub fn records(&self) -> impl Iterator<Item = (&String, &CatalogRecord)> {
        self.catalogs.iter()
    }

    pub fn resolve(&self, home: &Path, alias: &str) -> Result<InstalledCatalog, CatalogError> {
        let record = self
            .catalogs
            .get(alias)
            .ok_or_else(|| CatalogError::Validation {
                message: format!("catalog '{alias}' is not installed"),
            })?;
        let root = catalog_root_path(home, &record.catalog_digest);
        let manifest = load_catalog_manifest(&root)?;
        if manifest.catalog_digest()? != record.catalog_digest {
            return invalid(format!(
                "installed catalog '{alias}' does not match its recorded catalog digest"
            ));
        }

        Ok(InstalledCatalog {
            alias: alias.to_string(),
            root,
            record: Some(record.clone()),
            catalog_digest: record.catalog_digest.clone(),
        })
    }

    fn save(&self, home: &Path) -> Result<(), CatalogError> {
        let config_directory = home.join(".config/ods");
        crate::checkout::ensure_directory_mode(&config_directory, 0o700, "ods config directory")?;
        let store_path = config_directory.join(REGISTRY_FILE_NAME);
        if store_path.exists() {
            crate::checkout::require_regular_file_mode(&store_path, 0o600, REGISTRY_FILE_NAME)?;
        }

        let text = serde_yaml::to_string(self)?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".ods-catalogs-")
            .suffix(".tmp")
            .permissions(PermissionsExt::from_mode(0o600))
            .tempfile_in(&config_directory)?;
        temporary.write_all(text.as_bytes())?;
        temporary.flush()?;
        temporary
            .persist(&store_path)
            .map_err(|error| CatalogError::Io(error.error))?;

        Ok(())
    }

    fn validate(&self, home: &Path) -> Result<(), CatalogError> {
        if self.schema_version != CATALOG_STORE_SCHEMA_VERSION {
            return invalid(format!(
                "unsupported catalogs.yaml schema version {}",
                self.schema_version
            ));
        }

        for (alias, record) in &self.catalogs {
            crate::checkout::validate_alias(alias, "catalog alias")?;
            record.validate()?;
            let catalog = self.resolve(home, alias)?;
            if catalog.record.as_ref() != Some(record) {
                return invalid(format!(
                    "catalog '{alias}' has inconsistent stored metadata"
                ));
            }
        }

        Ok(())
    }
}

impl Default for CatalogStore {
    fn default() -> Self {
        Self {
            schema_version: CATALOG_STORE_SCHEMA_VERSION,
            catalogs: BTreeMap::new(),
        }
    }
}

fn is_commit_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn clone_at_ref(source: &str, git_ref: &str, checkout: &Path) -> Result<(), CatalogError> {
    if is_commit_sha(git_ref) {
        // `git clone --branch` cannot resolve a raw commit; fetch it detached instead.
        crate::checkout::run_git(&["init", "--quiet", &checkout.to_string_lossy()])?;
        crate::checkout::run_git(&[
            "-C",
            &checkout.to_string_lossy(),
            "remote",
            "add",
            "origin",
            source,
        ])?;
        crate::checkout::run_git(&[
            "-C",
            &checkout.to_string_lossy(),
            "fetch",
            "--quiet",
            "--depth",
            "1",
            "origin",
            git_ref,
        ])?;
        crate::checkout::run_git(&[
            "-C",
            &checkout.to_string_lossy(),
            "checkout",
            "--quiet",
            "--detach",
            "FETCH_HEAD",
        ])?;
        return Ok(());
    }

    crate::checkout::run_git(&[
        "clone",
        "--quiet",
        "--branch",
        git_ref,
        "--single-branch",
        source,
        &checkout.to_string_lossy(),
    ])?;
    Ok(())
}

pub fn install(
    home: &Path,
    source: &str,
    git_ref: &str,
    catalog_path: Option<&str>,
    alias: &str,
) -> Result<InstalledCatalog, CatalogError> {
    crate::checkout::validate_https_source(source)?;
    crate::checkout::validate_git_ref(git_ref)?;
    if let Some(path) = catalog_path {
        crate::checkout::validate_relative_path(path, "catalog path")?;
    }
    crate::checkout::validate_alias(alias, "catalog alias")?;

    let checkout_parent = tempfile::tempdir()?;
    let checkout = checkout_parent.path().join("checkout");
    clone_at_ref(source, git_ref, &checkout)?;
    let commit =
        crate::checkout::run_git(&["-C", &checkout.to_string_lossy(), "rev-parse", "HEAD"])?;
    crate::checkout::validate_commit(&commit)?;

    install_from_checkout(
        home,
        &checkout,
        source,
        git_ref,
        &commit,
        catalog_path,
        alias,
    )
}

pub fn install_from_checkout(
    home: &Path,
    checkout: &Path,
    source: &str,
    git_ref: &str,
    commit: &str,
    catalog_path: Option<&str>,
    alias: &str,
) -> Result<InstalledCatalog, CatalogError> {
    crate::checkout::validate_https_source(source)?;
    crate::checkout::validate_git_ref(git_ref)?;
    crate::checkout::validate_commit(commit)?;
    if let Some(path) = catalog_path {
        crate::checkout::validate_relative_path(path, "catalog path")?;
    }
    crate::checkout::validate_alias(alias, "catalog alias")?;

    let mut store = CatalogStore::load(home)?;
    let catalog_root = crate::checkout::checkout_root(checkout, catalog_path, "catalog path")?;
    let manifest = load_catalog_manifest(&catalog_root)?;
    let catalog_digest = manifest.catalog_digest()?;
    let destination = catalog_root_path(home, &catalog_digest);
    let catalogs_directory = home.join(".local/share/ods/catalogs");
    crate::checkout::ensure_directory_mode(&catalogs_directory, 0o700, "ODS catalogs directory")?;

    if destination.exists() {
        let existing = load_catalog_manifest(&destination)?;
        if existing.catalog_digest()? != catalog_digest {
            return invalid("catalog digest collision in the installed catalog directory");
        }
    } else {
        let staging = tempfile::tempdir_in(&catalogs_directory)?;
        let staged_catalog = staging.path().join("catalog");
        crate::checkout::copy_checkout(&catalog_root, &staged_catalog, "catalog")?;
        fs::rename(&staged_catalog, &destination)?;
    }

    store.catalogs.insert(
        alias.to_string(),
        CatalogRecord {
            source: source.to_string(),
            git_ref: git_ref.to_string(),
            commit: commit.to_string(),
            path: catalog_path.map(str::to_string),
            catalog_digest,
        },
    );
    store.validate(home)?;
    store.save(home)?;
    store.resolve(home, alias)
}

/// Load the digest-addressed installed catalog for `digest` from
/// `~/.local/share/ods/catalogs/<catalog_digest>/` and verify it against the recorded
/// catalog digest. Used by the sandbox lifecycle to re-resolve the exact installed
/// content a state record pins; the alias is never consulted.
pub fn load_installed(
    home: &Path,
    digest: &Digest,
) -> Result<(PathBuf, CatalogManifest), CatalogError> {
    let root = catalog_root_path(home, digest);
    let manifest = load_catalog_manifest(&root)?;
    if manifest.catalog_digest()? != *digest {
        return invalid("the installed catalog does not match the recorded catalog digest");
    }
    Ok((root, manifest))
}

pub fn validate_catalog_path(path: &Path) -> Result<(CatalogManifest, Digest), CatalogError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid("catalog path must be a directory, not a symlink");
    }
    let manifest = load_catalog_manifest(path)?;
    let digest = manifest.catalog_digest()?;
    Ok((manifest, digest))
}

fn load_catalog_manifest(root: &Path) -> Result<CatalogManifest, CatalogError> {
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return invalid("installed catalog root must be a directory, not a symlink");
    }
    CatalogManifest::load(root)
}

fn catalog_root_path(home: &Path, digest: &Digest) -> PathBuf {
    home.join(".local/share/ods/catalogs").join(digest.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_sha_detection_is_strict() {
        assert!(is_commit_sha(&"a".repeat(40)));
        assert!(is_commit_sha(&"0123456789abcdef".repeat(4)));
        assert!(!is_commit_sha(&"A".repeat(40)));
        assert!(!is_commit_sha(&"a".repeat(39)));
        assert!(!is_commit_sha(&"a".repeat(41)));
        assert!(!is_commit_sha("main"));
        assert!(!is_commit_sha("v1.0.0"));
        assert!(!is_commit_sha(&format!("{}g", "a".repeat(39))));
    }

    use std::fs;

    use sha2::{Digest as Sha256Digest, Sha256};

    const BASE_POLICY: &str = "version: 1\nfilesystem:\n  include_workdir: true\n";
    const ALPHA_POLICY: &str = "version: 1\nname: alpha\n";
    const BETA_POLICY: &str = "version: 1\nname: beta\n";
    const ADAPTER: &str = "print(\"adapter\")\n";
    const ALPHA_MISE: &str = "[tools]\nalpha = \"1.0.0\"\n";
    const BETA_MISE: &str = "[tools]\nbeta = \"1.0.0\"\n";
    const LLM_ENV: &str = "export LLM_BASE_URL=http://<llm-host>:8000\n";

    fn sha256_file(path: &Path) -> String {
        let bytes = fs::read(path).expect("read fixture file");
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    fn fixture_repository() -> tempfile::TempDir {
        let repository = tempfile::tempdir().expect("temporary repository");
        let root = repository.path();
        fs::create_dir_all(root.join("policies")).expect("policy directory");
        fs::create_dir_all(root.join("guest")).expect("guest directory");
        fs::create_dir_all(root.join("providers")).expect("provider directory");
        fs::write(root.join("policies/base.yaml"), BASE_POLICY).expect("base policy");
        fs::write(root.join("policies/alpha.yaml"), ALPHA_POLICY).expect("alpha policy");
        fs::write(root.join("policies/beta.yaml"), BETA_POLICY).expect("beta policy");
        fs::write(root.join("policies/beta2.yaml"), BETA_POLICY).expect("beta2 policy");
        fs::write(root.join("guest/adapter.py"), ADAPTER).expect("adapter");
        fs::write(root.join("guest/alpha-mise.toml"), ALPHA_MISE).expect("alpha mise");
        fs::write(root.join("guest/beta-mise.toml"), BETA_MISE).expect("beta mise");
        fs::write(root.join("guest/llm.env"), LLM_ENV).expect("llm env");
        fs::write(
            root.join("providers/github.profile.yaml"),
            provider_profile(
                "github",
                "source_control",
                &[("api.github.com", "443", "rest", Some("read-only"))],
                &[("GITHUB_TOKEN, GH_TOKEN", "bearer", "authorization")],
            ),
        )
        .expect("github provider");
        fs::write(
            root.join("providers/llm-selfhosted.profile.yaml"),
            provider_profile(
                "llm-selfhosted",
                "inference",
                &[("<llm-host>", "443", "rest", Some("read-write"))],
                &[("LLM_API_KEY", "bearer", "Authorization")],
            ),
        )
        .expect("llm provider");
        repository
    }

    fn provider_profile(
        id: &str,
        category: &str,
        endpoints: &[(&str, &str, &str, Option<&str>)],
        credentials: &[(&str, &str, &str)],
    ) -> String {
        let endpoints = endpoints
            .iter()
            .map(|(host, port, protocol, access)| {
                let access = access
                    .map(|access| format!("    access: {access}\n"))
                    .unwrap_or_default();
                format!("  - host: {host}\n    port: {port}\n    protocol: {protocol}\n{access}")
            })
            .collect::<Vec<_>>()
            .join("");
        let credentials = credentials
            .iter()
            .map(|(env_var, auth_style, header_name)| {
                format!(
                    "  - env_vars: [{env_var}]\n    auth_style: {auth_style}\n    header_name: {header_name}\n"
                )
            })
            .collect::<Vec<_>>()
            .join("");
        format!(
            "id: {id}\ncategory: {category}\ncredentials:\n{credentials}endpoints:\n{endpoints}"
        )
    }

    fn catalog_yaml(root: &Path) -> String {
        let base_hash = crate::manifest::policy_semantic_hash(&root.join("policies/base.yaml"))
            .expect("base policy hash");
        let alpha_hash = crate::manifest::policy_semantic_hash(&root.join("policies/alpha.yaml"))
            .expect("alpha policy hash");
        let beta_hash = crate::manifest::policy_semantic_hash(&root.join("policies/beta.yaml"))
            .expect("beta policy hash");
        let adapter_hash = sha256_file(&root.join("guest/adapter.py"));
        let alpha_mise_hash = sha256_file(&root.join("guest/alpha-mise.toml"));
        let beta_mise_hash = sha256_file(&root.join("guest/beta-mise.toml"));
        let llm_env_hash = sha256_file(&root.join("guest/llm.env"));
        let github_hash = sha256_file(&root.join("providers/github.profile.yaml"));
        let llm_hash = sha256_file(&root.join("providers/llm-selfhosted.profile.yaml"));

        format!(
            r#"schema_version: 3
sandbox_templates:
  - name: alpha
    gateway_name_prefix: ods-alpha
    deletion_policy: managed
    openshell_cli:
      version: "0.1.11"
    image:
      registry: ghcr.io
      repository: example/dev-base
      index_digest: sha256:{index_alpha}
      platform_digests:
        - architecture: amd64
          digest: sha256:{amd64_alpha}
        - architecture: arm64
          digest: sha256:{arm64_alpha}
    resources:
      vcpus: 4
      memory_mib: 8192
      overlay_disk_mib: 65536
    base_policy:
      source: repo://policies/base.yaml
      semantic_hash: {base_hash}
    guest_adapter:
      source: repo://guest/adapter.py
      destination: /sandbox/.local/bin/llm-scrubd.py
      hash: {adapter_hash}
      mode: "0755"
    guest_files:
      - source: repo://guest/alpha-mise.toml
        destination: /sandbox/.config/mise/config.toml
        hash: {alpha_mise_hash}
        mode: "0644"
    host_substitutions:
      - placeholder: <llm-host>
        host_config_key: llm_host
    policy:
      source: repo://policies/alpha.yaml
      semantic_hash: {alpha_hash}
    providers:
      - source: repo://providers/github.profile.yaml
        id: github
        provider_name: github
        provider_type: github
        credential: GITHUB_TOKEN
        import_global: true
        profile_hash: {github_hash}
        category: source_control
        endpoints:
          - host: api.github.com
            port: 443
            protocol: rest
            access: read-only
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
  - name: beta
    gateway_name_prefix: ods-beta
    deletion_policy: managed
    openshell_cli:
      version: "0.2.0"
    image:
      registry: ghcr.io
      repository: example/other-base
      index_digest: sha256:{index_beta}
      platform_digests:
        - architecture: amd64
          digest: sha256:{amd64_beta}
        - architecture: arm64
          digest: sha256:{arm64_beta}
    resources:
      vcpus: 8
      memory_mib: 16384
      overlay_disk_mib: 131072
    base_policy:
      source: repo://policies/base.yaml
      semantic_hash: {base_hash}
    guest_adapter:
      source: repo://guest/adapter.py
      destination: /sandbox/.local/bin/llm-scrubd.py
      hash: {adapter_hash}
      mode: "0755"
    guest_files:
      - source: repo://guest/beta-mise.toml
        destination: /sandbox/.config/mise/config.toml
        hash: {beta_mise_hash}
        mode: "0644"
    guest_environment:
      source: repo://guest/llm.env
      destination: /sandbox/.llm.env
      hash: {llm_env_hash}
      mode: "0600"
    host_substitutions:
      - placeholder: <llm-host>
        host_config_key: llm_host
    policy:
      source: repo://policies/beta.yaml
      semantic_hash: {beta_hash}
    providers:
      - source: repo://providers/llm-selfhosted.profile.yaml
        id: llm-selfhosted
        provider_name: llm
        provider_type: llm-selfhosted
        credential: LLM_API_KEY
        import_global: false
        profile_hash: {llm_hash}
        category: inference
        endpoints:
          - host: <llm-host>
            port: 443
            protocol: rest
            access: read-write
        credentials:
          - env_vars: [LLM_API_KEY]
            auth_style: bearer
            header_name: Authorization
"#,
            index_alpha = "a".repeat(64),
            amd64_alpha = "b".repeat(64),
            arm64_alpha = "c".repeat(64),
            index_beta = "d".repeat(64),
            amd64_beta = "e".repeat(64),
            arm64_beta = "f".repeat(64),
            llm_env_hash = llm_env_hash,
        )
    }

    fn valid_catalog() -> (tempfile::TempDir, String) {
        let repository = fixture_repository();
        let text = catalog_yaml(repository.path());
        (repository, text)
    }

    fn validation_error(text: &str, repository_root: &Path) -> String {
        let manifest = CatalogManifest::parse(text).expect("catalog parses");
        manifest
            .validate(repository_root)
            .expect_err("catalog must be rejected")
            .to_string()
    }

    #[test]
    fn valid_two_template_catalog_parses_and_validates() {
        let (repository, text) = valid_catalog();

        let manifest = CatalogManifest::load(repository.path());
        assert!(manifest.is_err(), "manifest file is not written yet");

        let manifest = CatalogManifest::parse(&text).expect("synthetic catalog parses");
        manifest
            .validate(repository.path())
            .expect("synthetic catalog validates");
        assert_eq!(manifest.schema_version, 3);
        assert_eq!(manifest.sandbox_templates.len(), 2);

        let alpha = manifest.template("alpha").expect("alpha template");
        let beta = manifest.template("beta").expect("beta template");
        assert_eq!(alpha.openshell_cli.version, "0.1.11");
        assert_eq!(beta.openshell_cli.version, "0.2.0");
        assert_ne!(alpha.image.index_digest, beta.image.index_digest);
        assert_ne!(alpha.resources, beta.resources);

        let alpha_digest = manifest.template_digest("alpha").expect("alpha digest");
        let beta_digest = manifest.template_digest("beta").expect("beta digest");
        assert_ne!(alpha_digest, beta_digest);

        let catalog_digest = manifest.catalog_digest().expect("catalog digest");
        assert_eq!(
            catalog_digest,
            manifest.catalog_digest().expect("catalog digest is stable")
        );
    }

    #[test]
    fn load_reads_and_validates_the_catalog_manifest() {
        let (repository, text) = valid_catalog();
        fs::write(repository.path().join(MANIFEST_FILE_NAME), &text).expect("write manifest");

        let manifest = CatalogManifest::load(repository.path()).expect("catalog loads");

        assert_eq!(manifest.sandbox_templates.len(), 2);
    }

    #[test]
    fn catalog_digest_covers_the_whole_semantic_manifest() {
        let (repository, text) = valid_catalog();
        let manifest = CatalogManifest::parse(&text).expect("catalog parses");
        let baseline = manifest.catalog_digest().expect("baseline digest");

        let edited = text.replace("vcpus: 8", "vcpus: 16");
        let edited = CatalogManifest::parse(&edited).expect("edited catalog parses");

        assert_ne!(
            baseline,
            edited.catalog_digest().expect("edited catalog digest")
        );
        let _keep = repository;
    }

    #[test]
    fn unrelated_template_edits_leave_the_selected_template_digest_unchanged() {
        let (repository, text) = valid_catalog();
        let baseline = CatalogManifest::parse(&text).expect("catalog parses");
        let alpha_digest = baseline.template_digest("alpha").expect("alpha digest");

        let edits = [
            ("index_digest", "d".repeat(64), "9".repeat(64)),
            ("vcpus", "vcpus: 8".to_string(), "vcpus: 16".to_string()),
            (
                "cli_version",
                r#"version: "0.2.0""#.to_string(),
                r#"version: "0.3.0""#.to_string(),
            ),
            (
                "beta_policy",
                "repo://policies/beta.yaml".to_string(),
                "repo://policies/beta2.yaml".to_string(),
            ),
            (
                "provider_credential",
                "credential: LLM_API_KEY".to_string(),
                "credential: LLM_TOKEN".to_string(),
            ),
        ];

        for (label, from, to) in edits {
            let edited_text = text.replace(&from, &to);
            assert_ne!(edited_text, text, "edit {label} must match fixture content");
            let edited = CatalogManifest::parse(&edited_text).expect("edited catalog parses");
            edited
                .validate(repository.path())
                .unwrap_or_else(|error| panic!("edited catalog ({label}) validates: {error}"));
            assert_eq!(
                alpha_digest,
                edited.template_digest("alpha").expect("alpha digest"),
                "edit {label} must not change the alpha template digest"
            );
        }
    }

    #[test]
    fn editing_the_selected_template_changes_its_digest() {
        let (repository, text) = valid_catalog();
        let baseline = CatalogManifest::parse(&text).expect("catalog parses");
        let beta_digest = baseline.template_digest("beta").expect("beta digest");

        let edited = text.replace("vcpus: 4", "vcpus: 6");
        let edited = CatalogManifest::parse(&edited).expect("edited catalog parses");
        edited
            .validate(repository.path())
            .expect("edited catalog validates");

        assert_ne!(
            baseline.template_digest("alpha").expect("alpha digest"),
            edited.template_digest("alpha").expect("alpha digest"),
        );
        assert_eq!(
            beta_digest,
            edited.template_digest("beta").expect("beta digest")
        );
    }

    #[test]
    fn unknown_template_digest_fails_closed() {
        let (_repository, text) = valid_catalog();
        let manifest = CatalogManifest::parse(&text).expect("catalog parses");

        let error = manifest
            .template_digest("missing")
            .expect_err("unknown template must fail");

        assert!(
            error
                .to_string()
                .contains("unknown sandbox template 'missing'"),
            "{error}"
        );
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let (repository, text) = valid_catalog();
        let edited = text.replace("schema_version: 3", "schema_version: 2");

        let error = validation_error(&edited, repository.path());

        assert!(
            error.contains("unsupported catalog schema version 2"),
            "{error}"
        );
    }

    #[test]
    fn shared_root_fields_and_policy_variants_are_rejected() {
        let (repository, text) = valid_catalog();

        for injected in [
            "image:\n  registry: ghcr.io\n  repository: example/shared\n  index_digest: sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\n  platform_digests: []\n",
            "policy_variants:\n  - name: shared\n    policy:\n      source: repo://policies/alpha.yaml\n      semantic_hash: sha256:0000000000000000000000000000000000000000000000000000000000000000\n",
            "openshell_cli:\n  version: \"0.1.11\"\n",
        ] {
            let edited = format!("{text}{injected}");
            let error = CatalogManifest::parse(&edited)
                .expect_err("root-level shared fields must be rejected")
                .to_string();
            assert!(error.contains("unknown field"), "{error}");
        }
        let _keep = repository;
    }

    #[test]
    fn duplicate_template_names_are_rejected() {
        let (repository, text) = valid_catalog();
        let edited = text.replace("name: beta\n", "name: alpha\n");

        let error = validation_error(&edited, repository.path());

        assert!(
            error.contains("duplicate sandbox template 'alpha'"),
            "{error}"
        );
    }

    #[test]
    fn duplicate_provider_ids_within_a_template_are_rejected() {
        let (repository, text) = valid_catalog();
        let anchor = "            header_name: authorization\n  - name: beta\n";
        assert!(text.contains(anchor));
        let duplicate = "            header_name: authorization\n      - source: repo://providers/github.profile.yaml\n        id: github\n        provider_name: github-copy\n        provider_type: github\n        credential: GITHUB_TOKEN\n        import_global: true\n        profile_hash: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n        category: source_control\n        endpoints:\n          - host: api.github.com\n            port: 443\n            protocol: rest\n            access: read-only\n        credentials:\n          - env_vars: [GITHUB_TOKEN, GH_TOKEN]\n            auth_style: bearer\n            header_name: authorization\n  - name: beta\n";
        let edited = text.replace(anchor, duplicate);
        assert_ne!(edited, text);

        let error = validation_error(&edited, repository.path());

        assert!(
            error.contains("duplicate provider 'github' in template 'alpha'"),
            "{error}"
        );
    }

    #[test]
    fn invalid_provider_name_is_rejected() {
        let (repository, text) = valid_catalog();

        for (label, from, to) in [
            ("empty", "provider_name: llm\n", "provider_name: \"\"\n"),
            (
                "padded",
                "provider_name: llm\n",
                "provider_name: \" llm\"\n",
            ),
            ("slash", "provider_name: llm\n", "provider_name: a/b\n"),
            (
                "backslash",
                "provider_name: llm\n",
                "provider_name: a\\\\b\n",
            ),
        ] {
            let edited = text.replace(from, to);
            assert_ne!(edited, text, "edit {label} must match fixture content");

            let error = validation_error(&edited, repository.path());

            assert!(
                error.contains("has an invalid provider name"),
                "edit {label}: {error}"
            );
        }
    }

    #[test]
    fn duplicate_guest_destination_between_adapter_and_files_is_rejected() {
        let (repository, text) = valid_catalog();
        let edited = text.replace(
            "repo://guest/alpha-mise.toml\n        destination: /sandbox/.config/mise/config.toml",
            "repo://guest/alpha-mise.toml\n        destination: /sandbox/.local/bin/llm-scrubd.py",
        );
        assert_ne!(edited, text);

        let error = validation_error(&edited, repository.path());

        assert!(
            error.contains("duplicate guest destination '/sandbox/.local/bin/llm-scrubd.py' in template 'alpha'"),
            "{error}"
        );
    }

    #[test]
    fn empty_template_list_is_rejected() {
        let (repository, _text) = valid_catalog();
        let text = "schema_version: 3\nsandbox_templates: []\n";

        let error = validation_error(text, repository.path());

        assert!(error.contains("at least one sandbox template"), "{error}");
    }

    #[test]
    fn policy_semantic_hash_mismatch_is_rejected() {
        let (repository, text) = valid_catalog();
        let edited = text.replace(
            &crate::manifest::policy_semantic_hash(&repository.path().join("policies/alpha.yaml"))
                .expect("alpha policy hash")
                .to_string(),
            &format!("sha256:{}", "0".repeat(64)),
        );

        let error = validation_error(&edited, repository.path());

        assert!(error.contains("policy semantic hash mismatch"), "{error}");
    }

    #[test]
    fn guest_file_hash_mismatch_is_rejected() {
        let (repository, text) = valid_catalog();
        let actual = sha256_file(&repository.path().join("guest/alpha-mise.toml"));
        let edited = text.replace(&actual, &format!("sha256:{}", "1".repeat(64)));

        let error = validation_error(&edited, repository.path());

        assert!(error.contains("guest file hash mismatch"), "{error}");
    }

    #[test]
    fn symlinked_repository_artifact_is_rejected() {
        let (repository, text) = valid_catalog();
        let link = repository.path().join("guest/linked-mise.toml");
        std::os::unix::fs::symlink(repository.path().join("guest/alpha-mise.toml"), &link)
            .expect("symlink");
        let edited = text.replace(
            "repo://guest/alpha-mise.toml",
            "repo://guest/linked-mise.toml",
        );

        let error = validation_error(&edited, repository.path());

        assert!(error.contains("traverses a symlink"), "{error}");
    }

    #[test]
    fn gateway_name_prefix_that_leaves_no_suffix_room_is_rejected() {
        let (repository, text) = valid_catalog();
        for prefix in ["ods-alphabeta", "ods-beta-toolong"] {
            let edited = text.replace(
                "gateway_name_prefix: ods-beta",
                &format!("gateway_name_prefix: {prefix}"),
            );
            assert_ne!(
                edited, text,
                "fixture must contain the beta template prefix"
            );

            let error = validation_error(&edited, repository.path());

            assert!(
                error.contains("leaves no room for a unique suffix"),
                "{prefix}: {error}"
            );
        }
    }

    #[test]
    fn gateway_name_prefix_at_the_suffix_boundary_is_accepted() {
        let (repository, text) = valid_catalog();
        let edited = text.replace(
            "gateway_name_prefix: ods-beta",
            "gateway_name_prefix: ods-alphabet",
        );
        let manifest = CatalogManifest::parse(&edited).expect("catalog parses");
        manifest
            .validate(repository.path())
            .expect("a 12-byte prefix leaves exactly the minimum suffix room");
    }

    #[test]
    fn secret_shaped_values_are_rejected() {
        let (repository, text) = valid_catalog();
        let edited = text.replace(r#"version: "0.1.11""#, "version: ghp_example_token");

        let error = validation_error(&edited, repository.path());

        assert!(error.contains("secret-shaped value"), "{error}");
    }

    #[test]
    fn guest_environment_artifact_is_accepted() {
        let (repository, text) = valid_catalog();

        let manifest = CatalogManifest::parse(&text).expect("catalog parses");
        manifest
            .validate(repository.path())
            .expect("catalog with guest environment validates");
        let beta = manifest.template("beta").expect("beta template");
        let artifact = beta
            .guest_environment
            .as_ref()
            .expect("beta declares a guest environment artifact");
        assert_eq!(artifact.source.as_ref(), "repo://guest/llm.env");
        assert_eq!(artifact.destination.as_ref(), "/sandbox/.llm.env");
        assert_eq!(artifact.mode.as_ref(), "0600");
    }

    #[test]
    fn guest_environment_with_undeclared_placeholder_is_rejected() {
        let (repository, text) = valid_catalog();
        let artifact = repository.path().join("guest/llm.env");
        let original = sha256_file(&artifact);
        fs::write(&artifact, "export LLM_BASE_URL=http://<extra-host>:8000\n")
            .expect("overwrite artifact");
        let replacement = sha256_file(&artifact);
        let edited = text.replace(&original, &replacement);
        assert_ne!(edited, text, "fixture must contain the artifact hash");

        let error = validation_error(&edited, repository.path());

        assert!(
            error.contains("undeclared host substitution '<extra-host>'"),
            "{error}"
        );
    }

    #[test]
    fn guest_environment_with_mistyped_placeholder_is_rejected() {
        for mistyped in ["<llm_host>", "<LLM_HOST>", "<llm.host>", "<llm-host-typo>"] {
            let (repository, text) = valid_catalog();
            let artifact = repository.path().join("guest/llm.env");
            let original = sha256_file(&artifact);
            fs::write(
                &artifact,
                format!("export LLM_BASE_URL=http://{mistyped}:8000\n"),
            )
            .expect("overwrite artifact");
            let replacement = sha256_file(&artifact);
            let edited = text.replace(&original, &replacement);

            let error = validation_error(&edited, repository.path());

            assert!(
                error.contains(&format!("undeclared host substitution '{mistyped}'")),
                "{error}"
            );
        }
    }

    #[test]
    fn guest_environment_shell_syntax_is_accepted() {
        let (repository, text) = valid_catalog();
        let artifact = repository.path().join("guest/llm.env");
        let original = sha256_file(&artifact);
        fs::write(
            &artifact,
            "export LLM_BASE_URL=http://<llm-host>:8000\nexport REDIRECT=a < b > c # a < b > c\nexport EMPTY=<>\nexport SPACED=< >\n",
        )
        .expect("overwrite artifact");
        let replacement = sha256_file(&artifact);
        let edited = text.replace(&original, &replacement);

        let manifest = CatalogManifest::parse(&edited).expect("catalog parses");
        manifest
            .validate(repository.path())
            .expect("shell syntax in the artifact is allowed");
    }

    #[test]
    fn guest_environment_hash_mismatch_is_rejected() {
        let (repository, text) = valid_catalog();
        let artifact = repository.path().join("guest/llm.env");
        fs::write(&artifact, "export LLM_BASE_URL=https://<llm-host>\n")
            .expect("overwrite artifact");

        let error = validation_error(&text, repository.path());

        assert!(error.contains("guest file hash mismatch"), "{error}");
    }
}
