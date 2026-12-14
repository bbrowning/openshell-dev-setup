use std::{fs, io::Write, path::Path};

use crate::{
    manifest::{Digest, Manifest},
    plan::{HostConfig, PlanCommand},
};

#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    #[error(transparent)]
    Plan(#[from] crate::plan::PlanError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid execution result: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, ExecutionError> {
    Err(ExecutionError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Copy, Debug)]
pub struct ExecutionContext<'a> {
    pub repository_root: &'a Path,
    pub manifest: &'a Manifest,
    pub host_config: &'a HostConfig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionOutcome {
    Completed,
    SandboxCreated { instance_id: String },
}

pub trait PlanExecutor {
    fn execute(
        &self,
        command: &PlanCommand,
        context: ExecutionContext<'_>,
    ) -> Result<ExecutionOutcome, ExecutionError>;
}

pub(crate) fn execute_internal_command(
    command: &PlanCommand,
    context: ExecutionContext<'_>,
) -> Result<ExecutionOutcome, ExecutionError> {
    match command {
        PlanCommand::RenderProviderProfile {
            source,
            destination,
            rendered_hash,
        } => {
            let provider = context
                .manifest
                .roles
                .iter()
                .flat_map(|role| role.providers.iter())
                .find(|provider| provider.source.as_str() == source.as_str())
                .ok_or_else(|| ExecutionError::Validation {
                    message: format!("plan provider source '{source}' is not in the manifest"),
                })?;
            let rendered = crate::plan::rendered_provider_profile_text(
                context.repository_root,
                context.manifest,
                provider,
                context.host_config,
            )?;
            write_rendered_file(
                &context.repository_root.join(destination),
                rendered.as_bytes(),
                rendered_hash,
            )?;
        }
        PlanCommand::RenderGuestEnvironment { rendered_hash, .. } => {
            let rendered = format!(
                "export LLM_BASE_URL=https://{}\n",
                context.host_config.llm_host
            );
            write_rendered_file(
                &context.repository_root.join(".llm.env"),
                rendered.as_bytes(),
                rendered_hash,
            )?;
        }
        command => {
            return invalid(format!(
                "internal execution cannot handle external command {command:?}"
            ));
        }
    }

    Ok(ExecutionOutcome::Completed)
}

fn write_rendered_file(
    destination: &Path,
    contents: &[u8],
    rendered_hash: &Digest,
) -> Result<(), ExecutionError> {
    if Digest::from_sha256_bytes(contents) != *rendered_hash {
        return invalid(format!(
            "rendered file '{}' does not match its plan hash",
            destination.display()
        ));
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut temporary = tempfile::Builder::new()
        .prefix(".ods-render-")
        .suffix(".tmp")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .tempfile_in(
            destination
                .parent()
                .ok_or_else(|| ExecutionError::Validation {
                    message: format!("rendered file '{}' has no parent", destination.display()),
                })?,
        )?;
    temporary.write_all(contents)?;
    temporary.flush()?;
    temporary
        .persist(destination)
        .map_err(|error| error.error)?;

    Ok(())
}
