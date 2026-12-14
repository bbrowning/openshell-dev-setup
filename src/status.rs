use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
};

use serde::{de::DeserializeOwned, Deserialize};

use crate::{
    host_state::{HostStateError, HostStateStore, ProviderIdentity},
    manifest::{Digest, Manifest, ManifestError, Role},
    plan::{self, HostConfig},
};

#[derive(Debug, thiserror::Error)]
pub enum StatusError {
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error("OpenShell command failed: {message}")]
    OpenShell { message: String },
    #[error("invalid status input: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, StatusError> {
    Err(StatusError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewaySandbox {
    pub id: String,
    pub name: String,
    pub image_digest: Option<Digest>,
    pub attached_providers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayProvider {
    pub id: String,
    pub name: String,
    pub provider_type: String,
    pub identity: Option<ProviderIdentity>,
}

pub trait OpenShellAdapter {
    fn cli_version(&self) -> Result<String, StatusError>;
    fn gateway_reachable(&self) -> Result<bool, StatusError>;
    fn list_sandboxes(&self) -> Result<Vec<GatewaySandbox>, StatusError>;
    fn list_providers(&self) -> Result<Vec<GatewayProvider>, StatusError>;
}

#[derive(Clone, Debug)]
pub struct MockOpenShell {
    cli_version: String,
    gateway_reachable: bool,
    sandboxes: Vec<GatewaySandbox>,
    providers: Vec<GatewayProvider>,
}

impl MockOpenShell {
    pub fn pre_ods_repository(
        repository_root: &Path,
        manifest: &Manifest,
        host_config: &HostConfig,
    ) -> Result<Self, StatusError> {
        let providers = manifest
            .roles
            .iter()
            .find(|role| role.role == Role::Default)
            .ok_or_else(|| StatusError::Validation {
                message: "manifest is missing the default role".to_string(),
            })?
            .providers
            .iter()
            .map(|provider| {
                plan::rendered_provider_identity(repository_root, manifest, provider, host_config)
                    .map(|identity| GatewayProvider {
                        id: provider.id.clone(),
                        name: provider.provider_name.clone(),
                        provider_type: provider.provider_type.clone(),
                        identity: Some(identity),
                    })
                    .map_err(StatusError::Plan)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            cli_version: manifest.openshell_cli.version.clone(),
            gateway_reachable: true,
            sandboxes: vec![GatewaySandbox {
                id: "pre-ods-tier1".to_string(),
                name: "tier1".to_string(),
                image_digest: Some(manifest.image.index_digest.clone()),
                attached_providers: Vec::new(),
            }],
            providers,
        })
    }

    pub fn with_cli_version(mut self, cli_version: impl Into<String>) -> Self {
        self.cli_version = cli_version.into();
        self
    }

    pub fn with_gateway_reachable(mut self, reachable: bool) -> Self {
        self.gateway_reachable = reachable;
        self
    }

    pub fn with_sandboxes(mut self, sandboxes: Vec<GatewaySandbox>) -> Self {
        self.sandboxes = sandboxes;
        self
    }

    pub fn with_providers(mut self, providers: Vec<GatewayProvider>) -> Self {
        self.providers = providers;
        self
    }
}

impl OpenShellAdapter for MockOpenShell {
    fn cli_version(&self) -> Result<String, StatusError> {
        Ok(self.cli_version.clone())
    }

    fn gateway_reachable(&self) -> Result<bool, StatusError> {
        Ok(self.gateway_reachable)
    }

    fn list_sandboxes(&self) -> Result<Vec<GatewaySandbox>, StatusError> {
        Ok(self.sandboxes.clone())
    }

    fn list_providers(&self) -> Result<Vec<GatewayProvider>, StatusError> {
        Ok(self.providers.clone())
    }
}

#[derive(Clone, Debug)]
pub struct RealOpenShell {
    executable: String,
}

impl RealOpenShell {
    pub fn new(executable: impl Into<String>) -> Self {
        Self {
            executable: executable.into(),
        }
    }

    fn run(&self, args: &[String]) -> Result<String, StatusError> {
        let output = Command::new(&self.executable)
            .args(args)
            .output()
            .map_err(|error| StatusError::OpenShell {
                message: format!("failed to start '{}': {error}", self.executable),
            })?;

        if !output.status.success() {
            return Err(StatusError::OpenShell {
                message: format!("'{} {}' failed", self.executable, args.join(" ")),
            });
        }

        String::from_utf8(output.stdout).map_err(|_| StatusError::OpenShell {
            message: format!(
                "'{} {}' returned non-UTF-8 output",
                self.executable,
                args.join(" ")
            ),
        })
    }

    fn read_page<T: DeserializeOwned>(
        &self,
        base_args: &[&str],
        page_token: &str,
    ) -> Result<T, StatusError> {
        let mut args = base_args
            .iter()
            .map(|arg| arg.to_string())
            .collect::<Vec<_>>();
        if !page_token.is_empty() {
            args.push("--page-token".to_string());
            args.push(page_token.to_string());
        }
        args.extend(
            ["--workspace", "default", "--color", "never"]
                .iter()
                .map(|arg| arg.to_string()),
        );

        let output = self.run(&args)?;
        serde_json::from_str(&output).map_err(|error| StatusError::OpenShell {
            message: format!(
                "'{} {}' returned invalid JSON: {error}",
                self.executable,
                args.join(" ")
            ),
        })
    }

    fn read_pages<Item, T, F>(
        &self,
        base_args: &[&str],
        mut into_items: F,
    ) -> Result<Vec<Item>, StatusError>
    where
        T: DeserializeOwned,
        F: FnMut(T) -> (Vec<Item>, String),
    {
        let mut items = Vec::new();
        let mut page_token = String::new();
        let mut seen_page_tokens = BTreeSet::new();

        for _ in 0..100 {
            let response = self.read_page::<T>(base_args, &page_token)?;
            let (page_items, next_page_token) = into_items(response);
            items.extend(page_items);

            if next_page_token.is_empty() {
                return Ok(items);
            }
            if !seen_page_tokens.insert(next_page_token.clone()) {
                return invalid("OpenShell pagination repeated a page token");
            }
            page_token = next_page_token;
        }

        invalid("OpenShell pagination exceeded 100 pages")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxPage {
    sandboxes: Vec<SandboxJson>,
    next_page_token: String,
}

#[derive(Deserialize)]
struct SandboxJson {
    id: String,
    name: String,
    workspace: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderPage {
    providers: Vec<ProviderJson>,
    next_page_token: String,
}

#[derive(Deserialize)]
struct ProviderJson {
    id: String,
    name: String,
    r#type: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachedProviderPage {
    providers: Vec<AttachedProviderJson>,
    next_page_token: String,
}

#[derive(Deserialize)]
struct AttachedProviderJson {
    name: String,
}

#[derive(Deserialize)]
struct GatewayStatusJson {
    status: String,
}

impl OpenShellAdapter for RealOpenShell {
    fn cli_version(&self) -> Result<String, StatusError> {
        let args = vec!["--version".to_string()];
        let output = self.run(&args)?;
        let version =
            output
                .trim()
                .strip_prefix("openshell ")
                .ok_or_else(|| StatusError::OpenShell {
                    message: format!(
                        "'{} --version' returned an unexpected version format",
                        self.executable
                    ),
                })?;

        Ok(version.to_string())
    }

    fn gateway_reachable(&self) -> Result<bool, StatusError> {
        let status: GatewayStatusJson = self.read_page(&["status", "-o", "json"], "")?;
        Ok(status.status == "connected")
    }

    fn list_sandboxes(&self) -> Result<Vec<GatewaySandbox>, StatusError> {
        let parsed_sandboxes = self.read_pages::<SandboxJson, SandboxPage, _>(
            &["sandbox", "list", "-o", "json", "--page-size", "100"],
            |page: SandboxPage| {
                let next_page_token = page.next_page_token;
                (page.sandboxes, next_page_token)
            },
        )?;
        let mut sandboxes = Vec::new();
        let mut sandbox_ids = BTreeSet::new();
        let mut sandbox_names = BTreeSet::new();

        for sandbox in parsed_sandboxes {
            if sandbox.workspace != "default" {
                return invalid("OpenShell returned a sandbox outside workspace 'default'");
            }
            if !sandbox_ids.insert(sandbox.id.clone()) {
                return invalid("OpenShell returned a duplicate sandbox ID");
            }
            if !sandbox_names.insert(sandbox.name.clone()) {
                return invalid("OpenShell returned a duplicate sandbox name");
            }

            let attached_providers = {
                let name = sandbox.name.as_str();
                let base_args = [
                    "sandbox",
                    "provider",
                    "list",
                    "-o",
                    "json",
                    "--page-size",
                    "100",
                    name,
                ];
                self.read_pages::<String, AttachedProviderPage, _>(&base_args, |page| {
                    let next_page_token = page.next_page_token;
                    (
                        page.providers
                            .into_iter()
                            .map(|provider| provider.name)
                            .collect(),
                        next_page_token,
                    )
                })?
            };
            sandboxes.push(GatewaySandbox {
                id: sandbox.id,
                name: sandbox.name,
                image_digest: None,
                attached_providers,
            });
        }

        Ok(sandboxes)
    }

    fn list_providers(&self) -> Result<Vec<GatewayProvider>, StatusError> {
        let providers = self.read_pages::<GatewayProvider, ProviderPage, _>(
            &["provider", "list", "-o", "json", "--page-size", "100"],
            |page: ProviderPage| {
                let next_page_token = page.next_page_token;
                (
                    page.providers
                        .into_iter()
                        .map(|provider| GatewayProvider {
                            id: provider.id,
                            name: provider.name,
                            provider_type: provider.r#type,
                            identity: None,
                        })
                        .collect(),
                    next_page_token,
                )
            },
        )?;
        let mut provider_names = BTreeSet::new();
        for provider in &providers {
            if !provider_names.insert(provider.name.clone()) {
                return invalid("OpenShell returned a duplicate provider name");
            }
        }

        Ok(providers)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxClassification {
    Foreign,
    Default,
    Test,
}

impl SandboxClassification {
    fn label(&self) -> &'static str {
        match self {
            Self::Foreign => "foreign",
            Self::Default => "managed/default",
            Self::Test => "managed/test",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderStatus {
    pub id: String,
    pub present: bool,
    pub identity: ProviderIdentityStatus,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderIdentityStatus {
    Verified,
    Limited,
    Mismatch,
    Missing,
}

impl ProviderIdentityStatus {
    fn is_ok(&self) -> bool {
        matches!(self, Self::Verified | Self::Limited)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxStatus {
    pub id: String,
    pub name: String,
    pub image_digest: Option<Digest>,
    pub classification: SandboxClassification,
    pub attached_providers: Vec<String>,
    pub checks: Vec<StatusCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReport {
    pub cli_version: String,
    pub expected_cli_version: String,
    pub gateway_reachable: bool,
    pub manifest_digest: Digest,
    pub host_state_present: bool,
    pub providers: Vec<ProviderStatus>,
    pub sandboxes: Vec<SandboxStatus>,
    pub checks: Vec<StatusCheck>,
    pub ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpectedProvider {
    id: String,
    name: String,
    provider_type: String,
    identity: ProviderIdentity,
}

pub fn run(
    repository_root: &Path,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
) -> Result<StatusReport, StatusError> {
    let manifest = Manifest::load(repository_root)?;
    let host_config = HostConfig::load(home)?;
    run_with_manifest(repository_root, &manifest, &host_config, home, adapter)
}

pub fn run_with_manifest(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    adapter: &dyn OpenShellAdapter,
) -> Result<StatusReport, StatusError> {
    manifest.validate(repository_root)?;

    let mut checks = Vec::new();
    let actual_cli_version = adapter.cli_version()?;
    let cli_ok = actual_cli_version == manifest.openshell_cli.version;
    checks.push(StatusCheck {
        name: "openshell-cli-version".to_string(),
        ok: cli_ok,
        detail: format!(
            "expected {}, found {}",
            manifest.openshell_cli.version, actual_cli_version
        ),
    });

    let gateway_reachable = adapter.gateway_reachable()?;
    checks.push(StatusCheck {
        name: "gateway-reachable".to_string(),
        ok: gateway_reachable,
        detail: if gateway_reachable {
            "reachable".to_string()
        } else {
            "unreachable".to_string()
        },
    });

    let gateway_sandboxes = adapter.list_sandboxes()?;
    let gateway_providers = adapter.list_providers()?;
    let host_state = HostStateStore::for_home(home).read()?;
    let host_state_present = host_state.is_some();
    let manifest_digest = manifest.semantic_digest()?;

    let mut expected_providers = BTreeMap::new();
    for role in &manifest.roles {
        for provider in &role.providers {
            let identity =
                plan::rendered_provider_identity(repository_root, manifest, provider, host_config)?;
            let expected = ExpectedProvider {
                id: provider.id.clone(),
                name: provider.provider_name.clone(),
                provider_type: provider.provider_type.clone(),
                identity,
            };
            if expected_providers
                .insert(provider.id.clone(), expected.clone())
                .is_some_and(|existing| existing != expected)
            {
                return invalid(format!(
                    "manifest defines conflicting identities for provider '{}'",
                    provider.id
                ));
            }
        }
    }

    let mut provider_statuses = Vec::new();
    for (provider_id, expected) in &expected_providers {
        let actual = gateway_providers
            .iter()
            .find(|provider| provider.name == expected.name);
        let (present, identity, detail) = match actual {
            None => (
                false,
                ProviderIdentityStatus::Missing,
                "provider profile is missing".to_string(),
            ),
            Some(actual) => {
                let identity = match &actual.identity {
                    Some(actual_identity) => {
                        if actual.id == expected.id && *actual_identity == expected.identity {
                            ProviderIdentityStatus::Verified
                        } else {
                            ProviderIdentityStatus::Mismatch
                        }
                    }
                    None => {
                        if actual.provider_type == expected.provider_type {
                            ProviderIdentityStatus::Limited
                        } else {
                            ProviderIdentityStatus::Mismatch
                        }
                    }
                };
                let detail = match identity {
                    ProviderIdentityStatus::Verified => "profile identity verified".to_string(),
                    ProviderIdentityStatus::Limited => {
                        "provider name and type match; OpenShell JSON does not expose endpoint/config identity".to_string()
                    }
                    ProviderIdentityStatus::Mismatch => {
                        "same-name provider has a different profile identity".to_string()
                    }
                    ProviderIdentityStatus::Missing => "provider profile is missing".to_string(),
                };
                (true, identity, detail)
            }
        };

        provider_statuses.push(ProviderStatus {
            id: provider_id.clone(),
            present,
            identity,
            detail,
        });
    }

    let mut sandbox_statuses = Vec::new();
    if let Some(host_state) = &host_state {
        for role_state in &host_state.roles {
            let present = gateway_sandboxes
                .iter()
                .any(|sandbox| sandbox.id == role_state.instance_id);
            if !present {
                checks.push(StatusCheck {
                    name: format!("role-{}-sandbox-present", role_state.role_name()),
                    ok: false,
                    detail: format!(
                        "instance '{}' is recorded but absent from the gateway",
                        role_state.instance_id
                    ),
                });
            }
        }
    }

    for sandbox in &gateway_sandboxes {
        let matching_role = host_state.as_ref().and_then(|state| {
            state
                .roles
                .iter()
                .find(|role_state| role_state.instance_id == sandbox.id)
        });
        let classification = match matching_role.map(|role_state| role_state.role) {
            Some(Role::Default) => SandboxClassification::Default,
            Some(Role::Test) => SandboxClassification::Test,
            None => SandboxClassification::Foreign,
        };

        let mut sandbox_checks = Vec::new();
        if let Some(role_state) = matching_role {
            let role_config = manifest
                .roles
                .iter()
                .find(|role_config| role_config.role == role_state.role)
                .ok_or_else(|| StatusError::Validation {
                    message: format!("manifest is missing role '{:?}'", role_state.role),
                })?;

            sandbox_checks.push(StatusCheck {
                name: "physical-name".to_string(),
                ok: sandbox.name == role_config.physical_name_template,
                detail: format!(
                    "expected {}, found {}",
                    role_config.physical_name_template, sandbox.name
                ),
            });
            match &sandbox.image_digest {
                Some(actual_digest) => sandbox_checks.push(StatusCheck {
                    name: "image-digest".to_string(),
                    ok: *actual_digest == manifest.image.index_digest,
                    detail: format!(
                        "expected {}, found {}",
                        manifest.image.index_digest, actual_digest
                    ),
                }),
                None => sandbox_checks.push(StatusCheck {
                    name: "image-digest".to_string(),
                    ok: false,
                    detail: "image digest is not exposed by the OpenShell CLI".to_string(),
                }),
            }
            sandbox_checks.push(StatusCheck {
                name: "manifest-digest".to_string(),
                ok: role_state.manifest_digest == manifest_digest,
                detail: format!(
                    "host state {}, manifest {}",
                    role_state.manifest_digest, manifest_digest
                ),
            });

            let expected_provider_identities = role_config
                .providers
                .iter()
                .map(|provider| {
                    Ok((
                        provider.id.clone(),
                        plan::rendered_provider_identity(
                            repository_root,
                            manifest,
                            provider,
                            host_config,
                        )?,
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, StatusError>>()?;
            let actual_provider_identities = role_state
                .provider_identities
                .iter()
                .map(|provider| (provider.id.clone(), provider.clone()))
                .collect::<BTreeMap<_, _>>();
            let host_provider_ok = actual_provider_identities == expected_provider_identities;
            sandbox_checks.push(StatusCheck {
                name: "host-state-provider-identities".to_string(),
                ok: host_provider_ok,
                detail: if host_provider_ok {
                    "provider identities match the manifest".to_string()
                } else {
                    "host-state provider identities differ from the manifest".to_string()
                },
            });

            let expected_names = role_config
                .providers
                .iter()
                .map(|provider| provider.provider_name.as_str())
                .collect::<BTreeSet<_>>();
            let actual_names = sandbox
                .attached_providers
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>();
            let attachments_ok = expected_names == actual_names;
            sandbox_checks.push(StatusCheck {
                name: "attached-providers".to_string(),
                ok: attachments_ok,
                detail: if attachments_ok {
                    "attached provider set matches the role".to_string()
                } else {
                    let missing = expected_names
                        .difference(&actual_names)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    let extra = actual_names
                        .difference(&expected_names)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("missing: [{missing}]; extra: [{extra}]")
                },
            });
        }

        sandbox_statuses.push(SandboxStatus {
            id: sandbox.id.clone(),
            name: sandbox.name.clone(),
            image_digest: sandbox.image_digest.clone(),
            classification,
            attached_providers: sandbox.attached_providers.clone(),
            checks: sandbox_checks,
        });
    }

    let ok = checks.iter().all(StatusCheck::is_ok)
        && provider_statuses
            .iter()
            .all(|provider| provider.present && provider.identity.is_ok())
        && sandbox_statuses
            .iter()
            .flat_map(|sandbox| sandbox.checks.iter())
            .all(StatusCheck::is_ok);

    Ok(StatusReport {
        cli_version: actual_cli_version,
        expected_cli_version: manifest.openshell_cli.version.clone(),
        gateway_reachable,
        manifest_digest,
        host_state_present,
        providers: provider_statuses,
        sandboxes: sandbox_statuses,
        checks,
        ok,
    })
}

impl StatusCheck {
    fn is_ok(&self) -> bool {
        self.ok
    }
}

impl StatusReport {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods status\n");
        output.push_str(&format!(
            "OpenShell CLI: {} (expected {}) [{}]\n",
            self.cli_version,
            self.expected_cli_version,
            if self.cli_version == self.expected_cli_version {
                "ok"
            } else {
                "failed"
            }
        ));
        output.push_str(&format!(
            "Gateway: {}\n",
            if self.gateway_reachable {
                "reachable"
            } else {
                "unreachable"
            }
        ));
        output.push_str(&format!("Manifest digest: {}\n", self.manifest_digest));
        output.push_str(&format!(
            "Host state: {}\n",
            if self.host_state_present {
                "present"
            } else {
                "absent"
            }
        ));
        output.push_str("Providers:\n");
        for provider in &self.providers {
            output.push_str(&format!(
                "- {} [{}] {}\n",
                provider.id,
                if provider.present && provider.identity.is_ok() {
                    "ok"
                } else {
                    "failed"
                },
                provider.detail
            ));
        }
        output.push_str("Sandboxes:\n");
        for sandbox in &self.sandboxes {
            output.push_str(&format!(
                "- {} [{}] {} (image {})\n",
                sandbox.name,
                sandbox.id,
                sandbox.classification.label(),
                sandbox
                    .image_digest
                    .as_ref()
                    .map(Digest::to_string)
                    .unwrap_or_else(|| "unavailable".to_string())
            ));
            if !sandbox.attached_providers.is_empty() {
                output.push_str(&format!(
                    "  attached providers: {}\n",
                    sandbox.attached_providers.join(", ")
                ));
            }
            for check in &sandbox.checks {
                output.push_str(&format!(
                    "  {}: [{}] {}\n",
                    check.name,
                    if check.ok { "ok" } else { "failed" },
                    check.detail
                ));
            }
        }
        output.push_str("Checks:\n");
        for check in &self.checks {
            output.push_str(&format!(
                "- {}: [{}] {}\n",
                check.name,
                if check.ok { "ok" } else { "failed" },
                check.detail
            ));
        }
        output.push_str(if self.ok {
            "Status: ok\n"
        } else {
            "Status: failed\n"
        });
        output
    }
}
