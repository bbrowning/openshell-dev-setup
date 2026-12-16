use std::{
    fs,
    path::{Component, Path, PathBuf},
};

use crate::host_state::ProviderIdentity;
use crate::manifest::{
    Digest, FileMode, GuestPath, HostConfigKey, Manifest, ManifestError, PolicyArtifact,
    RepoArtifact, Resources, Role,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid plan input: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, PlanError> {
    Err(PlanError::Validation {
        message: message.into(),
    })
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub llm_host: String,
    pub vm: VmHostConfig,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmHostConfig {
    pub state_dir: PathBuf,
    pub image_account: String,
}

impl HostConfig {
    pub fn new(llm_host: impl Into<String>) -> Result<Self, PlanError> {
        Self::with_vm(
            llm_host,
            PathBuf::from("/opt/homebrew/var/openshell/vm-driver"),
            "image-account",
        )
    }

    pub fn with_vm(
        llm_host: impl Into<String>,
        state_dir: PathBuf,
        image_account: impl Into<String>,
    ) -> Result<Self, PlanError> {
        let llm_host = llm_host.into();
        let image_account = image_account.into();
        validate_hostname(&llm_host)?;
        validate_vm_state_dir(&state_dir)?;
        validate_vm_image_account(&image_account)?;
        Ok(Self {
            llm_host,
            vm: VmHostConfig {
                state_dir,
                image_account,
            },
        })
    }

    pub fn load(home: &Path) -> Result<Self, PlanError> {
        let config_directory = home.join(".config/ods");
        let directory_metadata = fs::symlink_metadata(&config_directory)?;
        if !directory_metadata.is_dir() {
            return invalid("ods host configuration path is not a directory");
        }
        if permission_mode(&config_directory)? != 0o700 {
            return invalid("ods host configuration directory must use mode 0700");
        }

        let config_path = config_directory.join("config.yaml");
        let metadata = fs::symlink_metadata(&config_path)?;
        if !metadata.is_file() {
            return invalid("ods host configuration must be a regular file");
        }
        if permission_mode(&config_path)? != 0o600 {
            return invalid("ods host configuration must use mode 0600");
        }

        let config: HostConfig = serde_yaml::from_str(&fs::read_to_string(config_path)?)?;
        validate_hostname(&config.llm_host)?;
        validate_vm_state_dir(&config.vm.state_dir)?;
        validate_vm_image_account(&config.vm.image_account)?;
        Ok(config)
    }

    pub(crate) fn value(&self, key: HostConfigKey) -> &str {
        match key {
            HostConfigKey::LlmHost => &self.llm_host,
        }
    }
}

fn validate_hostname(value: &str) -> Result<(), PlanError> {
    if value.is_empty()
        || value.len() > 253
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-'))
    {
        return invalid("LLM host must be a lowercase DNS hostname");
    }

    for label in value.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || label.bytes().any(|byte| byte.is_ascii_uppercase())
        {
            return invalid("LLM host must be a lowercase DNS hostname");
        }
    }

    Ok(())
}

fn validate_vm_state_dir(value: &Path) -> Result<(), PlanError> {
    if !value.is_absolute()
        || value == Path::new("/")
        || value
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        || value.to_string_lossy().contains('\0')
    {
        return invalid("VM state directory must be an absolute, normalized path");
    }

    Ok(())
}

fn validate_vm_image_account(value: &str) -> Result<(), PlanError> {
    if value != "image-account" {
        return invalid("VM image account must be 'image-account'");
    }

    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub schema_version: u32,
    pub role: Role,
    pub manifest_digest: Digest,
    pub image_reference: String,
    pub policy_variant: Option<String>,
    pub policy: PolicyArtifact,
    pub resources: Resources,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReconciliationPlan {
    pub schema_version: u32,
    pub role: Role,
    pub manifest_digest: Digest,
    pub creation_plan_hash: Digest,
    pub instance_id: String,
    pub physical_name: String,
    pub policy_variant: String,
    pub policy: PolicyArtifact,
    pub commands: Vec<PlanCommand>,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestFileReconciliation {
    pub source: RepoArtifact,
    pub destination: GuestPath,
    pub mode: FileMode,
    pub needs_upload: bool,
    pub needs_mode: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum PlanCommand {
    RenderProviderProfile {
        source: RepoArtifact,
        destination: String,
        rendered_hash: Digest,
    },
    RenderGuestEnvironment {
        destination: GuestPath,
        rendered_hash: Digest,
    },
    ProfileLint {
        profile: String,
        profile_hash: Digest,
    },
    ProfileImport {
        profile: String,
        profile_hash: Digest,
        global: bool,
    },
    ProviderCreate {
        name: String,
        provider_type: String,
        credential: String,
    },
    SandboxCreate {
        name: String,
        policy: String,
        policy_hash: Digest,
        image_reference: String,
    },
    SetSandboxPolicy {
        sandbox: String,
        policy: String,
        policy_hash: Digest,
    },
    MakeDirectories {
        sandbox: String,
        guest_paths: Vec<GuestPath>,
    },
    UploadGuestFile {
        sandbox: String,
        source: RepoArtifact,
        destination: GuestPath,
    },
    UploadRenderedFile {
        sandbox: String,
        source: String,
        destination: GuestPath,
    },
    SetGuestFileMode {
        sandbox: String,
        path: GuestPath,
        mode: FileMode,
    },
    InstallPinnedTools {
        sandbox: String,
    },
    AttachProvider {
        sandbox: String,
        name: String,
    },
    SandboxSync {
        instance_id: String,
        name: String,
        providers: Vec<String>,
    },
    SandboxStop {
        instance_id: String,
        name: String,
        providers: Vec<String>,
    },
    SandboxDelete {
        instance_id: String,
        name: String,
        providers: Vec<String>,
    },
}

impl PlanCommand {
    pub fn argv(&self) -> Option<Vec<String>> {
        match self {
            Self::RenderProviderProfile { .. } | Self::RenderGuestEnvironment { .. } => None,
            Self::ProfileLint { profile, .. } => Some(vec![
                "openshell".to_string(),
                "profile".to_string(),
                "lint".to_string(),
                "-f".to_string(),
                profile.clone(),
            ]),
            Self::ProfileImport {
                profile, global, ..
            } => {
                let mut argv = vec![
                    "openshell".to_string(),
                    "profile".to_string(),
                    "import".to_string(),
                    "-f".to_string(),
                    profile.clone(),
                ];
                if *global {
                    argv.push("--global".to_string());
                }
                Some(argv)
            }
            Self::ProviderCreate {
                name,
                provider_type,
                credential,
            } => Some(vec![
                "openshell".to_string(),
                "provider".to_string(),
                "create".to_string(),
                "--name".to_string(),
                name.clone(),
                "--type".to_string(),
                provider_type.clone(),
                "--credential".to_string(),
                credential.clone(),
            ]),
            Self::SandboxCreate {
                name,
                policy,
                image_reference,
                ..
            } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "create".to_string(),
                "-o".to_string(),
                "json".to_string(),
                "--name".to_string(),
                name.clone(),
                "--detach".to_string(),
                "--policy".to_string(),
                policy.clone(),
                "--from".to_string(),
                image_reference.clone(),
            ]),
            Self::SetSandboxPolicy {
                sandbox, policy, ..
            } => Some(vec![
                "openshell".to_string(),
                "policy".to_string(),
                "set".to_string(),
                sandbox.clone(),
                "--policy".to_string(),
                policy.clone(),
                "--wait".to_string(),
            ]),
            Self::MakeDirectories {
                sandbox,
                guest_paths,
            } => {
                let mut argv = vec![
                    "openshell".to_string(),
                    "sandbox".to_string(),
                    "exec".to_string(),
                    "-n".to_string(),
                    sandbox.clone(),
                    "--".to_string(),
                    "mkdir".to_string(),
                    "-p".to_string(),
                ];
                argv.extend(guest_paths.iter().map(|path| path.as_ref().to_string()));
                Some(argv)
            }
            Self::UploadGuestFile {
                sandbox,
                source,
                destination,
            } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "upload".to_string(),
                sandbox.clone(),
                source.as_ref().trim_start_matches("repo://").to_string(),
                destination.as_ref().to_string(),
                "--no-git-ignore".to_string(),
            ]),
            Self::UploadRenderedFile {
                sandbox,
                source,
                destination,
            } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "upload".to_string(),
                sandbox.clone(),
                source.clone(),
                destination.as_ref().to_string(),
                "--no-git-ignore".to_string(),
            ]),
            Self::SetGuestFileMode {
                sandbox,
                path,
                mode,
            } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "exec".to_string(),
                "-n".to_string(),
                sandbox.clone(),
                "--".to_string(),
                "chmod".to_string(),
                mode.as_ref().to_string(),
                path.as_ref().to_string(),
            ]),
            Self::InstallPinnedTools { sandbox } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "exec".to_string(),
                "-n".to_string(),
                sandbox.clone(),
                "--".to_string(),
                "/usr/local/bin/mise".to_string(),
                "install".to_string(),
            ]),
            Self::AttachProvider { sandbox, name } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "provider".to_string(),
                "attach".to_string(),
                sandbox.clone(),
                name.clone(),
                "--wait".to_string(),
            ]),
            Self::SandboxSync { name, .. } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "exec".to_string(),
                "-n".to_string(),
                name.clone(),
                "--".to_string(),
                "sync".to_string(),
            ]),
            Self::SandboxStop { name, .. } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "stop".to_string(),
                name.clone(),
            ]),
            Self::SandboxDelete { name, .. } => Some(vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "delete".to_string(),
                name.clone(),
            ]),
        }
    }
}

pub fn render(
    repository_root: &Path,
    manifest: &Manifest,
    role: Role,
    host_config: &HostConfig,
) -> Result<Plan, PlanError> {
    manifest.validate(repository_root)?;
    render_prevalidated(repository_root, manifest, role, host_config)
}

pub(crate) fn render_prevalidated(
    repository_root: &Path,
    manifest: &Manifest,
    role: Role,
    host_config: &HostConfig,
) -> Result<Plan, PlanError> {
    let role_config = manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == role)
        .ok_or_else(|| PlanError::Validation {
            message: format!("role '{role:?}' is not defined by the manifest"),
        })?;
    let sandbox_name = role_config.physical_name_template.clone();
    let policy_variant = role_config.policy_variant.clone();
    let policy = manifest.role_policy(role)?;
    let mut commands = Vec::new();

    for provider in &role_config.providers {
        let substitution = manifest.host_substitutions.iter().find(|substitution| {
            provider
                .endpoints
                .iter()
                .any(|endpoint| endpoint.host == substitution.placeholder)
        });
        let profile_path = provider
            .source
            .as_ref()
            .trim_start_matches("repo://")
            .to_string();
        let profile_path = if let Some(substitution) = substitution {
            let rendered_path = rendered_profile_path(&profile_path)?;
            let source_path = repository_root.join(&profile_path);
            let template = fs::read_to_string(&source_path)?;
            let rendered = template.replace(
                substitution.placeholder.as_str(),
                host_config.value(substitution.host_config_key),
            );
            commands.push(PlanCommand::RenderProviderProfile {
                source: provider.source.clone(),
                destination: rendered_path.clone(),
                rendered_hash: Digest::from_sha256_bytes(rendered.as_bytes()),
            });
            rendered_path
        } else {
            profile_path
        };

        commands.push(PlanCommand::ProfileLint {
            profile: profile_path.clone(),
            profile_hash: provider.profile_hash.clone(),
        });
        commands.push(PlanCommand::ProfileImport {
            profile: profile_path,
            profile_hash: provider.profile_hash.clone(),
            global: provider.import_global,
        });
        commands.push(PlanCommand::ProviderCreate {
            name: provider.provider_name.clone(),
            provider_type: provider.provider_type.clone(),
            credential: provider.credential.clone(),
        });
    }

    commands.push(PlanCommand::SandboxCreate {
        name: sandbox_name.clone(),
        policy: policy
            .source
            .as_ref()
            .trim_start_matches("repo://")
            .to_string(),
        policy_hash: policy.semantic_hash.clone(),
        image_reference: manifest.image_reference(),
    });

    let mut guest_files = vec![manifest.guest_adapter.clone()];
    guest_files.extend(manifest.guest_files.iter().cloned());
    let directories = guest_files
        .iter()
        .filter_map(|file| {
            PathBuf::from(file.destination.as_ref())
                .parent()
                .map(|path| path.to_string_lossy().to_string())
        })
        .filter(|path| path != "/sandbox")
        .collect::<std::collections::BTreeSet<_>>();
    commands.push(PlanCommand::MakeDirectories {
        sandbox: sandbox_name.clone(),
        guest_paths: directories
            .into_iter()
            .map(GuestPath::try_from)
            .collect::<Result<Vec<_>, _>>()?,
    });

    for file in &guest_files {
        commands.push(PlanCommand::UploadGuestFile {
            sandbox: sandbox_name.clone(),
            source: file.source.clone(),
            destination: file.destination.clone(),
        });
        commands.push(PlanCommand::SetGuestFileMode {
            sandbox: sandbox_name.clone(),
            path: file.destination.clone(),
            mode: file.mode.clone(),
        });
    }
    let rendered_environment = format!("export LLM_BASE_URL=https://{}\n", host_config.llm_host);
    let environment_destination = GuestPath::try_from("/sandbox/.llm.env".to_string())?;
    commands.push(PlanCommand::RenderGuestEnvironment {
        destination: environment_destination.clone(),
        rendered_hash: Digest::from_sha256_bytes(rendered_environment.as_bytes()),
    });
    commands.push(PlanCommand::UploadRenderedFile {
        sandbox: sandbox_name.clone(),
        source: ".llm.env".to_string(),
        destination: environment_destination.clone(),
    });
    commands.push(PlanCommand::SetGuestFileMode {
        sandbox: sandbox_name.clone(),
        path: environment_destination,
        mode: FileMode::try_from("0600".to_string())?,
    });
    commands.push(PlanCommand::InstallPinnedTools {
        sandbox: sandbox_name.clone(),
    });
    for provider in &role_config.providers {
        commands.push(PlanCommand::AttachProvider {
            sandbox: sandbox_name.clone(),
            name: provider.provider_name.clone(),
        });
    }

    let manifest_digest = manifest.semantic_digest()?;
    let plan_hash = canonical_plan_hash(
        &manifest_digest,
        role,
        manifest.image_reference(),
        policy_variant.as_deref(),
        policy,
        &manifest.resources,
        &commands,
    )?;

    Ok(Plan {
        schema_version: 1,
        role,
        manifest_digest,
        image_reference: manifest.image_reference(),
        policy_variant,
        policy: policy.clone(),
        resources: manifest.resources.clone(),
        commands,
        plan_hash,
    })
}

pub fn render_reconciliation(
    creation_plan: &Plan,
    instance_id: &str,
    policy_needs_reconciliation: bool,
    guest_files: Vec<GuestFileReconciliation>,
) -> Result<ReconciliationPlan, PlanError> {
    let policy_variant =
        creation_plan
            .policy_variant
            .as_deref()
            .ok_or_else(|| PlanError::Validation {
                message: "reconciliation requires a named policy variant".to_string(),
            })?;
    let physical_name = physical_name(creation_plan)?;
    let mut commands = Vec::new();

    if policy_needs_reconciliation {
        commands.push(PlanCommand::SetSandboxPolicy {
            sandbox: physical_name.to_string(),
            policy: creation_plan
                .policy
                .source
                .as_ref()
                .trim_start_matches("repo://")
                .to_string(),
            policy_hash: creation_plan.policy.semantic_hash.clone(),
        });
    }

    for guest_file in guest_files {
        if guest_file.needs_upload {
            commands.push(PlanCommand::UploadGuestFile {
                sandbox: physical_name.to_string(),
                source: guest_file.source,
                destination: guest_file.destination.clone(),
            });
        }
        if guest_file.needs_upload || guest_file.needs_mode {
            commands.push(PlanCommand::SetGuestFileMode {
                sandbox: physical_name.to_string(),
                path: guest_file.destination,
                mode: guest_file.mode,
            });
        }
    }

    let plan_hash =
        canonical_reconciliation_plan_hash(creation_plan, instance_id, physical_name, &commands)?;

    Ok(ReconciliationPlan {
        schema_version: 1,
        role: creation_plan.role,
        manifest_digest: creation_plan.manifest_digest.clone(),
        creation_plan_hash: creation_plan.plan_hash.clone(),
        instance_id: instance_id.to_string(),
        physical_name: physical_name.to_string(),
        policy_variant: policy_variant.to_string(),
        policy: creation_plan.policy.clone(),
        commands,
        plan_hash,
    })
}

pub(crate) fn rendered_provider_profile_text(
    repository_root: &Path,
    manifest: &Manifest,
    provider: &crate::manifest::Provider,
    host_config: &HostConfig,
) -> Result<String, PlanError> {
    let profile_path = provider.source.as_ref().trim_start_matches("repo://");
    let mut rendered = fs::read_to_string(repository_root.join(profile_path))?;
    for substitution in &manifest.host_substitutions {
        if provider
            .endpoints
            .iter()
            .any(|endpoint| endpoint.host == substitution.placeholder)
        {
            rendered = rendered.replace(
                substitution.placeholder.as_str(),
                host_config.value(substitution.host_config_key),
            );
        }
    }

    Ok(rendered)
}

pub fn rendered_provider_identity(
    repository_root: &Path,
    manifest: &Manifest,
    provider: &crate::manifest::Provider,
    host_config: &HostConfig,
) -> Result<ProviderIdentity, PlanError> {
    let applicable_substitutions = manifest
        .host_substitutions
        .iter()
        .filter(|substitution| {
            provider
                .endpoints
                .iter()
                .any(|endpoint| endpoint.host == substitution.placeholder)
        })
        .collect::<Vec<_>>();

    let profile_hash = if applicable_substitutions.is_empty() {
        provider.profile_hash.clone()
    } else {
        let profile_path = provider
            .source
            .as_ref()
            .trim_start_matches("repo://")
            .to_string();
        let mut rendered = fs::read_to_string(repository_root.join(profile_path))?;
        for substitution in applicable_substitutions {
            rendered = rendered.replace(
                substitution.placeholder.as_str(),
                host_config.value(substitution.host_config_key),
            );
        }
        Digest::from_sha256_bytes(rendered.as_bytes())
    };

    let endpoints = provider
        .endpoints
        .iter()
        .map(|endpoint| {
            let mut endpoint = endpoint.clone();
            for substitution in &manifest.host_substitutions {
                if endpoint.host == substitution.placeholder {
                    endpoint.host = host_config.value(substitution.host_config_key).to_string();
                }
            }
            endpoint
        })
        .collect();

    Ok(ProviderIdentity {
        id: provider.id.clone(),
        profile_hash,
        category: provider.category,
        endpoints,
        credentials: provider.credentials.clone(),
    })
}

pub(crate) fn rendered_provider_identities(
    repository_root: &Path,
    manifest: &Manifest,
    providers: &[crate::manifest::Provider],
    host_config: &HostConfig,
) -> Result<Vec<ProviderIdentity>, PlanError> {
    providers
        .iter()
        .map(|provider| {
            rendered_provider_identity(repository_root, manifest, provider, host_config)
        })
        .collect()
}

impl Plan {
    pub fn human_readable(&self) -> String {
        let mut output = String::new();
        output.push_str("ods tier1 plan\n");
        output.push_str(&format!("Role: {}\n", self.role_name()));
        output.push_str(&format!("Image: {}\n", self.image_reference));
        if let Some(policy_variant) = &self.policy_variant {
            output.push_str(&format!("Policy variant: {policy_variant}\n"));
        }
        output.push_str(&format!(
            "Resources: {} vCPU, {} MiB memory, {} MiB overlay disk\n",
            self.resources.vcpus, self.resources.memory_mib, self.resources.overlay_disk_mib
        ));
        output.push_str(&format!(
            "Policy: {} ({})\n",
            self.policy.source, self.policy.semantic_hash
        ));
        let providers = self
            .commands
            .iter()
            .filter_map(|command| match command {
                PlanCommand::AttachProvider { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(", ");
        output.push_str(&format!("Providers: {providers}\n"));
        let guest_file_count = self
            .commands
            .iter()
            .filter(|command| {
                matches!(
                    command,
                    PlanCommand::UploadGuestFile { .. } | PlanCommand::UploadRenderedFile { .. }
                )
            })
            .count();
        output.push_str(&format!("Guest files: {guest_file_count}\n"));
        output.push_str(&format!("Manifest digest: {}\n", self.manifest_digest));
        output.push_str(&format!("Plan hash: {}\n", self.plan_hash));
        output.push_str("Commands:\n");

        for (index, command) in self.commands.iter().enumerate() {
            match command {
                PlanCommand::RenderProviderProfile {
                    source,
                    destination,
                    rendered_hash,
                } => {
                    output.push_str(&format!(
                        "{}. render provider profile: {} -> {} [{}]\n",
                        index + 1,
                        source,
                        destination,
                        rendered_hash
                    ));
                }
                PlanCommand::RenderGuestEnvironment {
                    destination,
                    rendered_hash,
                } => {
                    output.push_str(&format!(
                        "{}. render guest environment: .llm.env -> {} [{}]\n",
                        index + 1,
                        destination.as_ref(),
                        rendered_hash
                    ));
                }
                PlanCommand::SandboxSync {
                    instance_id, name, ..
                } => output.push_str(&format!(
                    "{}. sync exact instance: {instance_id} ({name})\n",
                    index + 1
                )),
                PlanCommand::SandboxStop {
                    instance_id, name, ..
                } => output.push_str(&format!(
                    "{}. stop exact instance: {instance_id} ({name})\n",
                    index + 1
                )),
                PlanCommand::SandboxDelete {
                    instance_id, name, ..
                } => output.push_str(&format!(
                    "{}. delete exact instance: {instance_id} ({name})\n",
                    index + 1
                )),
                command => {
                    let argv = command
                        .argv()
                        .map(|argv| serde_json::to_string(&argv).expect("argv is serializable"));
                    if let Some(argv) = argv {
                        output.push_str(&format!("{}. argv: {}\n", index + 1, argv));
                    }
                }
            }
        }

        output
    }

    fn role_name(&self) -> &'static str {
        match self.role {
            Role::Default => "default",
            Role::Test => "test",
        }
    }
}

impl ReconciliationPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 reconcile plan\n");
        output.push_str(&format!("Role: {}\n", self.role_name()));
        output.push_str(&format!("Instance ID: {}\n", self.instance_id));
        output.push_str(&format!("Physical name: {}\n", self.physical_name));
        output.push_str(&format!("Policy variant: {}\n", self.policy_variant));
        output.push_str(&format!(
            "Policy: {} ({})\n",
            self.policy.source, self.policy.semantic_hash
        ));
        output.push_str(&format!("Manifest digest: {}\n", self.manifest_digest));
        output.push_str(&format!(
            "Creation plan hash: {}\n",
            self.creation_plan_hash
        ));
        output.push_str(&format!("Reconciliation plan hash: {}\n", self.plan_hash));
        output.push_str("Commands:\n");
        for (index, command) in self.commands.iter().enumerate() {
            let argv = command
                .argv()
                .map(|argv| serde_json::to_string(&argv).expect("argv is serializable"));
            if let Some(argv) = argv {
                output.push_str(&format!("{}. argv: {}\n", index + 1, argv));
            }
        }

        output
    }

    fn role_name(&self) -> &'static str {
        match self.role {
            Role::Default => "default",
            Role::Test => "test",
        }
    }
}

fn physical_name(plan: &Plan) -> Result<&str, PlanError> {
    plan.commands
        .iter()
        .find_map(|command| match command {
            PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .ok_or_else(|| PlanError::Validation {
            message: "creation plan has no sandbox-create command".to_string(),
        })
}

#[derive(Serialize)]
struct ReconciliationPlanHashInput<'a> {
    schema_version: u32,
    role: Role,
    manifest_digest: &'a Digest,
    creation_plan_hash: &'a Digest,
    instance_id: &'a str,
    physical_name: &'a str,
    policy_variant: &'a str,
    policy: &'a PolicyArtifact,
    commands: &'a [PlanCommand],
}

fn canonical_reconciliation_plan_hash(
    creation_plan: &Plan,
    instance_id: &str,
    physical_name: &str,
    commands: &[PlanCommand],
) -> Result<Digest, PlanError> {
    let policy_variant =
        creation_plan
            .policy_variant
            .as_deref()
            .ok_or_else(|| PlanError::Validation {
                message: "reconciliation requires a named policy variant".to_string(),
            })?;
    let input = ReconciliationPlanHashInput {
        schema_version: 1,
        role: creation_plan.role,
        manifest_digest: &creation_plan.manifest_digest,
        creation_plan_hash: &creation_plan.plan_hash,
        instance_id,
        physical_name,
        policy_variant,
        policy: &creation_plan.policy,
        commands,
    };
    let canonical = serde_json::to_vec(&input)?;
    Ok(Digest::from_sha256_bytes(&canonical))
}

#[derive(Serialize)]
struct PlanHashInput<'a> {
    schema_version: u32,
    role: Role,
    manifest_digest: &'a Digest,
    image_reference: &'a str,
    policy_variant: Option<&'a str>,
    policy: &'a PolicyArtifact,
    resources: &'a Resources,
    commands: &'a [PlanCommand],
}

fn canonical_plan_hash(
    manifest_digest: &Digest,
    role: Role,
    image_reference: String,
    policy_variant: Option<&str>,
    policy: &PolicyArtifact,
    resources: &Resources,
    commands: &[PlanCommand],
) -> Result<Digest, PlanError> {
    let input = PlanHashInput {
        schema_version: 1,
        role,
        manifest_digest,
        image_reference: &image_reference,
        policy_variant,
        policy,
        resources,
        commands,
    };
    let canonical = serde_json::to_vec(&input)?;
    Ok(Digest::from_sha256_bytes(&canonical))
}

fn rendered_profile_path(profile_path: &str) -> Result<String, PlanError> {
    let Some(path) = profile_path.strip_suffix(".profile.yaml") else {
        return invalid("substituted provider profile must use the .profile.yaml extension");
    };
    Ok(format!("{path}.profile.local.yaml"))
}

fn permission_mode(path: &Path) -> Result<u32, PlanError> {
    use std::os::unix::fs::PermissionsExt;

    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}
