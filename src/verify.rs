use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::Path,
};

use serde::Deserialize;

use crate::{
    host_state::{HostStateError, Provenance, RoleState, Timestamp, TransactionPhase},
    journal::{JournalStore, ResumePoint},
    manifest::{self, GuestFile, GuestPath, Manifest, ManifestError, Provider, Role},
    occupancy::{self, Occupancy},
    plan::{self, HostConfig, Plan, PlanCommand},
    status::{
        self, ImageIdentityStatus, OpenShellAdapter, ProviderIdentityStatus, SandboxClassification,
    },
};

#[derive(Debug, thiserror::Error)]
pub enum VerificationError {
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    Status(#[from] status::StatusError),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Journal(#[from] crate::journal::JournalError),
    #[error(transparent)]
    Occupancy(#[from] occupancy::OccupancyError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    #[error("invalid verification input: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, VerificationError> {
    Err(VerificationError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationStatus {
    Healthy,
    Drifted,
    Incomplete,
    Unauditable,
}

impl VerificationStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Drifted => "drifted",
            Self::Incomplete => "incomplete",
            Self::Unauditable => "unauditable",
        }
    }
}

impl fmt::Display for VerificationStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Incomplete,
    Drift,
    Advisory,
    Unauditable,
}

impl CheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Incomplete => "incomplete",
            Self::Drift => "drift",
            Self::Advisory => "advisory",
            Self::Unauditable => "unauditable",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckCategory {
    State,
    Image,
    BasePolicy,
    EffectivePolicy,
    Provider,
    GuestFile,
    Adapter,
    Tool,
}

impl CheckCategory {
    fn label(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Image => "image",
            Self::BasePolicy => "base-policy",
            Self::EffectivePolicy => "effective-policy",
            Self::Provider => "provider",
            Self::GuestFile => "guest-file",
            Self::Adapter => "adapter",
            Self::Tool => "tool",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationCheck {
    pub category: CheckCategory,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestFileCheck {
    pub path: String,
    pub expected_hash: String,
    pub actual_hash: Option<String>,
    pub expected_mode: String,
    pub actual_mode: Option<String>,
    pub is_adapter: bool,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCheck {
    pub name: String,
    pub expected: String,
    pub actual: Option<String>,
    pub installed: bool,
    pub active: bool,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    pub status: VerificationStatus,
    pub role: Role,
    pub instance_id: Option<String>,
    pub plan_hash: Option<String>,
    pub checks: Vec<VerificationCheck>,
    pub guest_files: Vec<GuestFileCheck>,
    pub tools: Vec<ToolCheck>,
    pub effective_policy_hash: Option<String>,
}

impl VerificationReport {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 verify\n");
        output.push_str(&format!("Status: {}\n", self.status));
        output.push_str(&format!("Next action: {}\n", self.next_action()));
        if let Some(instance_id) = &self.instance_id {
            output.push_str(&format!("Instance ID: {instance_id}\n"));
        }
        if let Some(plan_hash) = &self.plan_hash {
            output.push_str(&format!("Plan hash: {plan_hash}\n"));
        }
        if let Some(policy_hash) = &self.effective_policy_hash {
            output.push_str(&format!("Effective policy hash: {policy_hash}\n"));
        }
        output.push_str("\nDetail:\n");
        output.push_str(&self.detail());

        output
    }

    pub fn detail(&self) -> String {
        let mut output = String::new();
        output.push_str("Checks:\n");
        for check in &self.checks {
            output.push_str(&format!(
                "- [{}] {} {}: {}\n",
                check.status.label(),
                check.category.label(),
                check.name,
                check.detail
            ));
        }
        output.push_str("Guest files:\n");
        for file in &self.guest_files {
            output.push_str(&format!(
                "- [{}] {} [{}]\n  expected hash {}; found {}\n  expected mode {}; found {}\n",
                file.status.label(),
                file.path,
                if file.is_adapter {
                    "adapter"
                } else {
                    "guest-file"
                },
                file.expected_hash,
                file.actual_hash.as_deref().unwrap_or("unavailable"),
                file.expected_mode,
                file.actual_mode.as_deref().unwrap_or("unavailable")
            ));
        }
        output.push_str("Tools:\n");
        for tool in &self.tools {
            output.push_str(&format!(
                "- [{}] {} expected {}; installed {}; active {}; found {}\n",
                tool.status.label(),
                tool.name,
                tool.expected,
                tool.installed,
                tool.active,
                tool.actual.as_deref().unwrap_or("unavailable")
            ));
        }

        output
    }

    fn next_action(&self) -> String {
        match self.status {
            VerificationStatus::Healthy => "No action required.".to_string(),
            VerificationStatus::Drifted => format!(
                "Run \"ods t1 reconcile --role {}\"; reconciliation fails closed on immutable drift.",
                role_name(self.role)
            ),
            VerificationStatus::Incomplete => format!(
                "Run \"ods t1 resume --role {role}\", then \"ods t1 verify --role {role}\"; if no transaction exists, run \"ods t1 create --role {role}\".",
                role = role_name(self.role)
            ),
            VerificationStatus::Unauditable => {
                "Do not reconcile, adopt, or mutate the instance; investigate the exact instance and ODS state.".to_string()
            }
        }
    }
}

pub fn run(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    home: &Path,
    role: Role,
    adapter: &dyn OpenShellAdapter,
) -> Result<VerificationReport, VerificationError> {
    let rendered_plan = plan::render(repository_root, manifest, role, host_config)?;
    let store = JournalStore::for_home_and_role(home, role);
    let transaction = store.begin_transaction()?;
    let host_state = transaction.read_host_state()?;
    let journal = transaction.read_journal()?;

    let Some(state) = host_state.as_ref() else {
        return Ok(incomplete_report(role, None, None, "host state is absent"));
    };
    state.validate()?;
    let Some(role_state) = state
        .roles
        .iter()
        .find(|state_role| state_role.role == role)
    else {
        return Ok(incomplete_report(
            role,
            None,
            None,
            format!("{} role is absent from host state", role_name(role)),
        ));
    };

    let mut checks = Vec::new();
    if role_state.provenance != Provenance::OdsCreated {
        checks.push(unauditable_check(
            CheckCategory::State,
            "provenance",
            format!("{} role is not ods-created", role_name(role)),
        ));
    }
    if role_state.transaction_phase != TransactionPhase::Verifying
        && role_state.transaction_phase != TransactionPhase::Complete
    {
        checks.push(incomplete_check(
            CheckCategory::State,
            "transaction-phase",
            format!(
                "expected Verifying or Complete, found {:?}",
                role_state.transaction_phase
            ),
        ));
    }
    if role_state.manifest_digest != rendered_plan.manifest_digest {
        checks.push(drift_check(
            CheckCategory::State,
            "manifest-digest",
            "host state does not match the reviewed manifest",
        ));
    }
    if role_state.plan_hash.as_ref() != Some(&rendered_plan.plan_hash) {
        checks.push(drift_check(
            CheckCategory::State,
            "plan-hash",
            "host state does not match the reviewed plan",
        ));
    }

    let Some(journal) = journal else {
        return Ok(finish_incomplete_or_unauditable(
            role_state,
            &rendered_plan,
            checks,
            vec![incomplete_check(
                CheckCategory::State,
                "creation-journal",
                "creation journal is absent",
            )],
        ));
    };

    if let Err(error) = journal.validate_against_plan(&rendered_plan) {
        checks.push(unauditable_check(
            CheckCategory::State,
            "creation-journal",
            error.to_string(),
        ));
    }
    if journal.instance_id.as_deref() != Some(role_state.instance_id.as_str()) {
        checks.push(unauditable_check(
            CheckCategory::State,
            "instance-id",
            "host state and journal record different instance IDs",
        ));
    }
    match journal.resume_point(&rendered_plan) {
        Ok(ResumePoint::Verify) => checks.push(ok_check(
            CheckCategory::State,
            "creation-journal",
            "all creation commands are complete",
        )),
        Ok(ResumePoint::Command { command_index, .. }) => checks.push(incomplete_check(
            CheckCategory::State,
            "creation-journal",
            format!("creation command {command_index} is incomplete"),
        )),
        Err(error) => checks.push(unauditable_check(
            CheckCategory::State,
            "creation-journal",
            error.to_string(),
        )),
    }

    let planned_name = physical_name(&rendered_plan)?;
    let sandboxes = adapter.list_sandboxes()?;
    let preflight = occupancy::check(role, planned_name, Some(state), &sandboxes)?;
    let exact_instance = preflight.classification == Occupancy::managed(role)
        && preflight.selected_instance_id.as_deref() == Some(role_state.instance_id.as_str());
    if !exact_instance {
        checks.push(unauditable_check(
            CheckCategory::State,
            "occupancy",
            format!(
                "journal instance is not the exact managed sandbox; found {}",
                preflight.classification
            ),
        ));
    }

    if checks.iter().any(|check| check.status != CheckStatus::Ok) {
        return Ok(finish_incomplete_or_unauditable(
            role_state,
            &rendered_plan,
            checks,
            Vec::new(),
        ));
    }

    let status_report =
        match status::run_with_manifest(repository_root, manifest, host_config, home, adapter) {
            Ok(report) => report,
            Err(error) => {
                checks.push(unauditable_check(
                    CheckCategory::Image,
                    "status-preflight",
                    error.to_string(),
                ));
                return Ok(finish_unauditable(role_state, &rendered_plan, checks));
            }
        };
    let Some(sandbox) = status_report
        .sandboxes
        .iter()
        .find(|sandbox| sandbox.id == role_state.instance_id)
    else {
        checks.push(unauditable_check(
            CheckCategory::Image,
            "gateway-sandbox",
            "status report does not contain the exact managed sandbox",
        ));
        return Ok(finish_unauditable(role_state, &rendered_plan, checks));
    };
    if sandbox.classification != sandbox_classification(role) {
        checks.push(unauditable_check(
            CheckCategory::State,
            "gateway-classification",
            "gateway sandbox is not classified as managed",
        ));
    }

    let image_ok = sandbox.image_identity == ImageIdentityStatus::Verified;
    checks.push(VerificationCheck {
        category: CheckCategory::Image,
        name: "vm-image-identity".to_string(),
        status: if image_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Drift
        },
        detail: if image_ok {
            "host-side image reference and VM identity match the pinned manifest".to_string()
        } else {
            format!("host-side image identity is {:?}", sandbox.image_identity)
        },
    });

    let role_config = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == role)
        .ok_or_else(|| VerificationError::Validation {
            message: format!("manifest is missing the {} role", role_name(role)),
        })?;
    let expected_provider_names = provider_names(&role_config.providers);
    let actual_provider_names = sandbox
        .attached_providers
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let provider_profiles_ok = status_report
        .providers
        .iter()
        .all(|provider| provider.identity == ProviderIdentityStatus::Verified);
    let providers_ok = provider_profiles_ok
        && expected_provider_names
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            == actual_provider_names;
    checks.push(VerificationCheck {
        category: CheckCategory::Provider,
        name: "provider-identity-and-attachment".to_string(),
        status: if providers_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Drift
        },
        detail: if providers_ok {
            "provider profiles and attachments match the role".to_string()
        } else {
            "provider profile identity or attachment set differs from the role".to_string()
        },
    });

    let expected_policy = manifest.role_policy(role)?;
    let expected_base_path = expected_policy
        .source
        .as_ref()
        .trim_start_matches("repo://");
    let expected_base_text = fs::read_to_string(repository_root.join(expected_base_path))?;
    let expected_base_hash = manifest::policy_semantic_hash_text(&expected_base_text)?;
    let expected_base_names = network_policy_names(&expected_base_text)?;

    let base_policy = match adapter.read_base_policy(planned_name) {
        Ok(policy) => policy,
        Err(error) => {
            checks.push(unauditable_check(
                CheckCategory::BasePolicy,
                "base-policy",
                error.to_string(),
            ));
            return Ok(finish_unauditable(role_state, &rendered_plan, checks));
        }
    };
    let actual_base_hash = manifest::policy_semantic_hash_text(&base_policy)?;
    let base_policy_ok = actual_base_hash == expected_base_hash;
    checks.push(VerificationCheck {
        category: CheckCategory::BasePolicy,
        name: "semantic-hash".to_string(),
        status: if base_policy_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Drift
        },
        detail: format!("expected {expected_base_hash}, found {actual_base_hash}"),
    });

    let effective_policy = match adapter.read_effective_policy(planned_name) {
        Ok(policy) => policy,
        Err(error) => {
            checks.push(unauditable_check(
                CheckCategory::EffectivePolicy,
                "effective-policy",
                error.to_string(),
            ));
            return Ok(finish_unauditable(role_state, &rendered_plan, checks));
        }
    };
    let effective_policy_hash = manifest::policy_semantic_hash_text(&effective_policy)?;
    let actual_policy_names = network_policy_names(&effective_policy)?;
    let expected_provider_policy_keys = expected_provider_policy_keys(manifest, role)?;
    let expected_effective_names = expected_provider_policy_keys
        .iter()
        .cloned()
        .chain(expected_base_names.iter().cloned())
        .collect::<BTreeSet<_>>();
    let missing_policy_names = expected_effective_names
        .difference(&actual_policy_names)
        .cloned()
        .collect::<Vec<_>>();
    let extra_policy_names = actual_policy_names
        .difference(&expected_effective_names)
        .cloned()
        .collect::<Vec<_>>();
    let effective_policy_ok = missing_policy_names.is_empty() && extra_policy_names.is_empty();
    checks.push(VerificationCheck {
        category: CheckCategory::EffectivePolicy,
        name: "policy-layers".to_string(),
        status: if effective_policy_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Drift
        },
        detail: if effective_policy_ok {
            format!("semantic hash {effective_policy_hash}")
        } else {
            format!(
                "missing: [{}]; unknown extra: [{}]",
                missing_policy_names.join(", "),
                extra_policy_names.join(", ")
            )
        },
    });

    let guest_files = verify_guest_files(adapter, planned_name, manifest, &mut checks);
    let tools = verify_tools(adapter, planned_name, manifest, &mut checks)?;

    let mut next_state = state.clone();
    let status = derive_status(
        &checks,
        &guest_files,
        &tools,
        status_report.ok && base_policy_ok && effective_policy_ok,
    );
    if status == VerificationStatus::Healthy
        && role_state.transaction_phase == TransactionPhase::Verifying
    {
        let role_state = next_state
            .roles
            .iter_mut()
            .find(|role_state| role_state.role == role)
            .ok_or_else(|| VerificationError::Validation {
                message: format!("{} role disappeared from host state", role_name(role)),
            })?;
        role_state.transaction_phase = TransactionPhase::Complete;
        role_state.updated_at = Timestamp::now()?;
        next_state.validate()?;
        transaction.write_host_state(&next_state)?;
    }

    Ok(VerificationReport {
        status,
        role,
        instance_id: Some(role_state.instance_id.clone()),
        plan_hash: Some(rendered_plan.plan_hash.to_string()),
        checks,
        guest_files,
        tools,
        effective_policy_hash: Some(effective_policy_hash.to_string()),
    })
}

fn verify_guest_files(
    adapter: &dyn OpenShellAdapter,
    sandbox_name: &str,
    manifest: &Manifest,
    checks: &mut Vec<VerificationCheck>,
) -> Vec<GuestFileCheck> {
    let mut results = Vec::new();
    for probe in probe_guest_files(adapter, sandbox_name, manifest) {
        let file = probe.file;
        let hash = probe.hash;
        let mode = probe.mode;
        let is_adapter = probe.is_adapter;

        let status = match (&hash, &mode) {
            (Ok(actual_hash), Ok(actual_mode)) => {
                if *actual_hash == file.hash.to_string()
                    && *actual_mode
                        == u32::from_str_radix(file.mode.as_ref(), 8)
                            .expect("manifest file mode is valid octal")
                {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Drift
                }
            }
            _ => CheckStatus::Unauditable,
        };
        let detail = match status {
            CheckStatus::Ok => "hash and mode match the manifest".to_string(),
            CheckStatus::Drift => "hash or mode differs from the manifest".to_string(),
            _ => "guest file hash or mode is unavailable or malformed".to_string(),
        };

        results.push(GuestFileCheck {
            path: file.destination.as_ref().to_string(),
            expected_hash: file.hash.to_string(),
            actual_hash: hash.ok(),
            expected_mode: file.mode.as_ref().to_string(),
            actual_mode: mode.map(|mode| format!("{mode:o}")).ok(),
            is_adapter,
            status,
            detail,
        });
    }

    let adapter_result = results
        .iter()
        .find(|result| result.is_adapter)
        .expect("manifest contains a guest adapter");
    checks.push(VerificationCheck {
        category: CheckCategory::Adapter,
        name: manifest.guest_adapter.destination.as_ref().to_string(),
        status: adapter_result.status,
        detail: adapter_result.detail.clone(),
    });

    results
}

fn verify_tools(
    adapter: &dyn OpenShellAdapter,
    sandbox_name: &str,
    manifest: &Manifest,
    checks: &mut Vec<VerificationCheck>,
) -> Result<Vec<ToolCheck>, VerificationError> {
    let config = read_mise_config(manifest)?;
    let mut results = Vec::new();

    let actual_tools = match read_mise_tools(adapter, sandbox_name)? {
        Ok(tools) => tools,
        Err(error) => {
            checks.push(unauditable_check(
                CheckCategory::Tool,
                "mise-json",
                error.to_string(),
            ));
            return Ok(results);
        }
    };

    for (name, expected) in &config.tools {
        let Some(entries) = actual_tools.get(name) else {
            results.push(ToolCheck {
                name: name.clone(),
                expected: expected.clone(),
                actual: None,
                installed: false,
                active: false,
                status: CheckStatus::Drift,
                detail: "tool is missing".to_string(),
            });
            continue;
        };

        let actual = select_requested_tool(entries, expected);
        let (status, actual_version, installed, active, detail) = match actual {
            Some(tool) => {
                let ok = tool.installed && tool.active;
                let detail = if ok {
                    format!("installed exact version {}", tool.version)
                } else {
                    format!(
                        "expected requested version {expected}; found requested {}, installed {}, active {}",
                        tool.requested_version.as_deref().unwrap_or("none"),
                        tool.installed,
                        tool.active
                    )
                };
                (
                    if ok { CheckStatus::Ok } else { CheckStatus::Drift },
                    Some(tool.version.clone()),
                    tool.installed,
                    tool.active,
                    detail,
                )
            }
            None => (
                CheckStatus::Drift,
                None,
                false,
                false,
                format!(
                    "expected requested version {expected}; mise reports no entry with that requested version"
                ),
            ),
        };
        results.push(ToolCheck {
            name: name.clone(),
            expected: expected.clone(),
            actual: actual_version,
            installed,
            active,
            status,
            detail,
        });
    }

    Ok(results)
}

pub(crate) fn read_mise_config(manifest: &Manifest) -> Result<MiseConfig, VerificationError> {
    let config_path = manifest
        .guest_files
        .iter()
        .find(|file| file.destination.as_ref() == "/sandbox/.config/mise/config.toml")
        .ok_or_else(|| VerificationError::Validation {
            message: "manifest is missing the pinned mise configuration".to_string(),
        })?;
    let config_text = fs::read_to_string(
        manifest
            .guest_files
            .iter()
            .find(|file| file.destination == config_path.destination)
            .expect("mise configuration")
            .source
            .as_ref()
            .trim_start_matches("repo://"),
    )?;
    Ok(toml::from_str(&config_text)?)
}

pub(crate) fn read_mise_tools(
    adapter: &dyn OpenShellAdapter,
    sandbox_name: &str,
) -> Result<Result<BTreeMap<String, Vec<MiseTool>>, VerificationError>, VerificationError> {
    let output = match adapter.read_tool_versions(sandbox_name) {
        Ok(output) => output,
        Err(error) => return Ok(Err(error.into())),
    };
    Ok(parse_mise_output(&output))
}

#[derive(Deserialize)]
pub(crate) struct MiseConfig {
    pub(crate) tools: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(crate) struct MiseTool {
    pub(crate) version: String,
    pub(crate) requested_version: Option<String>,
    pub(crate) installed: bool,
    pub(crate) active: bool,
}

pub(crate) fn parse_mise_output(
    output: &str,
) -> Result<BTreeMap<String, Vec<MiseTool>>, VerificationError> {
    let value: serde_json::Value = serde_json::from_str(output)?;
    let Some(object) = value.as_object() else {
        return invalid("mise JSON output must be an object");
    };
    let mut tools = BTreeMap::new();
    for (name, entries) in object {
        let Some(entries) = entries.as_array() else {
            return invalid(format!("mise tool '{name}' must have an array of entries"));
        };
        if entries.is_empty() {
            return invalid(format!("mise tool '{name}' has no entries"));
        }
        let parsed = entries
            .iter()
            .map(|entry| serde_json::from_value(entry.clone()))
            .collect::<Result<Vec<MiseTool>, _>>()?;
        tools.insert(name.clone(), parsed);
    }

    Ok(tools)
}

pub(crate) fn select_requested_tool<'a>(
    entries: &'a [MiseTool],
    expected: &str,
) -> Option<&'a MiseTool> {
    entries
        .iter()
        .find(|entry| {
            entry.requested_version.as_deref() == Some(expected) && entry.installed && entry.active
        })
        .or_else(|| {
            entries
                .iter()
                .find(|entry| entry.requested_version.as_deref() == Some(expected))
        })
}

pub(crate) fn parse_sha256_output(
    output: &str,
    path: &GuestPath,
) -> Result<String, crate::status::StatusError> {
    let output = output.trim_end();
    let Some((hash, actual_path)) = output.split_once("  ") else {
        return Err(crate::status::StatusError::Validation {
            message: "sha256sum output is malformed".to_string(),
        });
    };
    let hash = hash.strip_prefix("sha256:").unwrap_or(hash);
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(crate::status::StatusError::Validation {
            message: "sha256sum output has an invalid digest".to_string(),
        });
    }
    if actual_path != path.as_ref() {
        return Err(crate::status::StatusError::Validation {
            message: "sha256sum output names a different path".to_string(),
        });
    }

    Ok(format!("sha256:{hash}"))
}

pub(crate) fn parse_mode_output(output: &str) -> Result<u32, crate::status::StatusError> {
    let output = output.trim_end();
    if output.is_empty() || !output.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(crate::status::StatusError::Validation {
            message: "guest file mode output is malformed".to_string(),
        });
    }
    let mode =
        u32::from_str_radix(output, 8).map_err(|_| crate::status::StatusError::Validation {
            message: "guest file mode is not an octal number".to_string(),
        })?;
    if mode > 0o7777 {
        return Err(crate::status::StatusError::Validation {
            message: "guest file mode is outside the permitted range".to_string(),
        });
    }

    Ok(mode)
}

pub(crate) fn network_policy_names(policy: &str) -> Result<BTreeSet<String>, VerificationError> {
    let value: serde_yaml::Value =
        serde_yaml::from_str(policy).map_err(|error| VerificationError::Validation {
            message: format!("policy is invalid YAML: {error}"),
        })?;
    let Some(policies) = value.get("network_policies") else {
        return invalid("policy has no network_policies array");
    };
    let mut names = BTreeSet::new();
    match policies {
        serde_yaml::Value::Sequence(policies) => {
            for policy in policies {
                let Some(name) = policy.get("name").and_then(serde_yaml::Value::as_str) else {
                    return invalid("every network policy must have a string name");
                };
                if !names.insert(name.to_string()) {
                    return invalid(format!("policy contains duplicate layer '{name}'"));
                }
            }
        }
        serde_yaml::Value::Mapping(policies) => {
            for (key, policy) in policies {
                let Some(key) = key.as_str() else {
                    return invalid("every network policy key must be a string");
                };
                if !names.insert(key.to_string()) {
                    return invalid(format!("policy contains duplicate layer '{key}'"));
                }
                if let Some(name) = policy.get("name").and_then(serde_yaml::Value::as_str) {
                    if name != key && !names.insert(name.to_string()) {
                        return invalid(format!("policy contains duplicate layer '{name}'"));
                    }
                }
            }
        }
        _ => return invalid("policy network_policies must be an array or mapping"),
    }

    Ok(names)
}

pub(crate) fn provider_names(providers: &[Provider]) -> BTreeSet<String> {
    providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect()
}

fn expected_provider_policy_keys(
    manifest: &Manifest,
    role: Role,
) -> Result<BTreeSet<String>, VerificationError> {
    let role_config = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == role)
        .ok_or_else(|| VerificationError::Validation {
            message: format!("manifest is missing the {} role", role_name(role)),
        })?;
    Ok(provider_names(&role_config.providers)
        .into_iter()
        .map(|provider_name| provider_policy_key(&provider_name))
        .collect())
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Default => "default",
        Role::Test => "test",
    }
}

fn sandbox_classification(role: Role) -> SandboxClassification {
    match role {
        Role::Default => SandboxClassification::Default,
        Role::Test => SandboxClassification::Test,
    }
}

pub(crate) fn provider_policy_key(provider_name: &str) -> String {
    let sanitized = provider_name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '_' {
                character.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('_')
        .to_string();

    if sanitized.is_empty() {
        "_provider_unnamed".to_string()
    } else {
        format!("_provider_{sanitized}")
    }
}

pub(crate) struct GuestFileProbe {
    pub(crate) file: GuestFile,
    pub(crate) hash: Result<String, crate::status::StatusError>,
    pub(crate) mode: Result<u32, crate::status::StatusError>,
    pub(crate) is_adapter: bool,
}

pub(crate) fn probe_guest_files(
    adapter: &dyn OpenShellAdapter,
    sandbox_name: &str,
    manifest: &Manifest,
) -> Vec<GuestFileProbe> {
    let all_files = manifest.all_guest_files();

    all_files
        .into_iter()
        .map(|file| {
            let is_adapter = file.source == manifest.guest_adapter.source;
            let hash = adapter
                .read_guest_file_hash(sandbox_name, &file.destination)
                .and_then(|output| parse_sha256_output(&output, &file.destination));
            let mode = adapter
                .read_guest_file_mode(sandbox_name, &file.destination)
                .and_then(|output| parse_mode_output(&output));
            GuestFileProbe {
                file,
                hash,
                mode,
                is_adapter,
            }
        })
        .collect()
}

fn physical_name(rendered_plan: &Plan) -> Result<&str, VerificationError> {
    rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .ok_or_else(|| VerificationError::Validation {
            message: "plan has no sandbox-create command".to_string(),
        })
}

fn ok_check(
    category: CheckCategory,
    name: impl Into<String>,
    detail: impl Into<String>,
) -> VerificationCheck {
    VerificationCheck {
        category,
        name: name.into(),
        status: CheckStatus::Ok,
        detail: detail.into(),
    }
}

fn drift_check(
    category: CheckCategory,
    name: impl Into<String>,
    detail: impl Into<String>,
) -> VerificationCheck {
    VerificationCheck {
        category,
        name: name.into(),
        status: CheckStatus::Drift,
        detail: detail.into(),
    }
}

fn incomplete_check(
    category: CheckCategory,
    name: impl Into<String>,
    detail: impl Into<String>,
) -> VerificationCheck {
    VerificationCheck {
        category,
        name: name.into(),
        status: CheckStatus::Incomplete,
        detail: detail.into(),
    }
}

fn unauditable_check(
    category: CheckCategory,
    name: impl Into<String>,
    detail: impl Into<String>,
) -> VerificationCheck {
    VerificationCheck {
        category,
        name: name.into(),
        status: CheckStatus::Unauditable,
        detail: detail.into(),
    }
}

fn incomplete_report(
    role: Role,
    instance_id: Option<String>,
    plan_hash: Option<String>,
    detail: impl Into<String>,
) -> VerificationReport {
    VerificationReport {
        status: VerificationStatus::Incomplete,
        role,
        instance_id,
        plan_hash,
        checks: vec![incomplete_check(
            CheckCategory::State,
            "verification",
            detail,
        )],
        guest_files: Vec::new(),
        tools: Vec::new(),
        effective_policy_hash: None,
    }
}

fn finish_incomplete_or_unauditable(
    role_state: &RoleState,
    rendered_plan: &Plan,
    mut checks: Vec<VerificationCheck>,
    mut additional_checks: Vec<VerificationCheck>,
) -> VerificationReport {
    checks.append(&mut additional_checks);
    let status = if checks
        .iter()
        .any(|check| check.status == CheckStatus::Unauditable)
    {
        VerificationStatus::Unauditable
    } else {
        VerificationStatus::Incomplete
    };

    VerificationReport {
        status,
        role: role_state.role,
        instance_id: Some(role_state.instance_id.clone()),
        plan_hash: Some(rendered_plan.plan_hash.to_string()),
        checks,
        guest_files: Vec::new(),
        tools: Vec::new(),
        effective_policy_hash: None,
    }
}

fn finish_unauditable(
    role_state: &RoleState,
    rendered_plan: &Plan,
    checks: Vec<VerificationCheck>,
) -> VerificationReport {
    VerificationReport {
        status: VerificationStatus::Unauditable,
        role: role_state.role,
        instance_id: Some(role_state.instance_id.clone()),
        plan_hash: Some(rendered_plan.plan_hash.to_string()),
        checks,
        guest_files: Vec::new(),
        tools: Vec::new(),
        effective_policy_hash: None,
    }
}

fn derive_status(
    checks: &[VerificationCheck],
    guest_files: &[GuestFileCheck],
    tools: &[ToolCheck],
    security_metadata_ok: bool,
) -> VerificationStatus {
    if checks
        .iter()
        .any(|check| check.status == CheckStatus::Unauditable)
        || guest_files
            .iter()
            .any(|file| file.status == CheckStatus::Unauditable)
        || tools
            .iter()
            .any(|tool| tool.status == CheckStatus::Unauditable)
    {
        return VerificationStatus::Unauditable;
    }
    if checks
        .iter()
        .any(|check| check.status == CheckStatus::Incomplete)
        || guest_files
            .iter()
            .any(|file| file.status == CheckStatus::Incomplete)
        || tools
            .iter()
            .any(|tool| tool.status == CheckStatus::Incomplete)
    {
        return VerificationStatus::Incomplete;
    }
    if !security_metadata_ok
        || checks
            .iter()
            .any(|check| check.status == CheckStatus::Drift)
        || guest_files
            .iter()
            .any(|file| file.status == CheckStatus::Drift)
        || tools.iter().any(|tool| tool.status == CheckStatus::Drift)
    {
        return VerificationStatus::Drifted;
    }

    VerificationStatus::Healthy
}
