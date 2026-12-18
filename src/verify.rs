use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde::Deserialize;

use crate::{
    manifest::{GuestFile, GuestPath, ManifestError, Provider},
    plan,
    status::{self, OpenShellAdapter},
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

pub(crate) fn read_mise_config(
    template: &crate::catalog::SandboxTemplate,
    repository_root: &Path,
) -> Result<MiseConfig, VerificationError> {
    let config_path = template
        .guest_files
        .iter()
        .find(|file| file.destination.as_ref() == "/sandbox/.config/mise/config.toml")
        .ok_or_else(|| VerificationError::Validation {
            message: "manifest is missing the pinned mise configuration".to_string(),
        })?;
    let source = config_path.source.as_ref().trim_start_matches("repo://");
    let path = repository_root.join(source);
    let config_text = fs::read_to_string(&path).map_err(|error| VerificationError::Validation {
        message: format!(
            "failed to read the pinned mise configuration at {}: {error}",
            path.display()
        ),
    })?;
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
}

pub(crate) fn probe_guest_files(
    adapter: &dyn OpenShellAdapter,
    sandbox_name: &str,
    template: &crate::catalog::SandboxTemplate,
) -> Vec<GuestFileProbe> {
    let all_files =
        crate::manifest::all_guest_files(&template.guest_adapter, &template.guest_files);

    all_files
        .into_iter()
        .map(|file| {
            let hash = adapter
                .read_guest_file_hash(sandbox_name, &file.destination)
                .and_then(|output| parse_sha256_output(&output, &file.destination));
            let mode = adapter
                .read_guest_file_mode(sandbox_name, &file.destination)
                .and_then(|output| parse_mode_output(&output));
            GuestFileProbe { file, hash, mode }
        })
        .collect()
}
