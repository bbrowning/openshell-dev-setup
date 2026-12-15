use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path},
};

use crate::{
    host_state::{HostState, HostStateError, Provenance, RoleState, TransactionPhase},
    manifest::{Digest, GuestPath, Manifest, Role},
    occupancy, plan,
    status::{GatewaySandbox, GuestChecksum, GuestInventoryMetadata, OpenShellAdapter},
};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Manifest(#[from] crate::manifest::ManifestError),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    Status(#[from] crate::status::StatusError),
    #[error(transparent)]
    Occupancy(#[from] occupancy::OccupancyError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error("tier1 migration preflight is invalid: {message}")]
    Validation { message: String },
}

fn invalid<T>(message: impl Into<String>) -> Result<T, MigrationError> {
    Err(MigrationError::Validation {
        message: message.into(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationPreflightPlan {
    pub schema_version: u32,
    pub dry_run: bool,
    pub source_instance_id: String,
    pub source_name: String,
    pub target_instance_id: String,
    pub target_name: String,
    pub manifest_digest: Digest,
    pub creation_plan_hash: Option<Digest>,
    pub inventory: Vec<InventoryEntry>,
    pub excluded: Vec<ExcludedEntry>,
    pub collisions: Vec<MigrationCollision>,
    pub commands: Vec<plan::PlanCommand>,
    pub plan_hash: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryEntry {
    pub path: GuestPath,
    pub kind: InventoryKind,
    pub size: u64,
    pub mode: String,
    pub link_target: Option<String>,
    pub sha256: Option<Digest>,
    pub classification: ContentClassification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryKind {
    File,
    Symlink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentClassification {
    UserContent,
    Dotfile,
    ToolCache,
    GeneratedState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExcludedEntry {
    pub path: GuestPath,
    pub reason: ExclusionReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    CredentialShaped,
    ManifestManaged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigrationCollision {
    pub path: GuestPath,
    pub source: InventoryEntry,
    pub destination: InventoryEntry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InventoryPass {
    metadata: Vec<GuestInventoryMetadata>,
    checksums: Vec<GuestChecksum>,
    eligible_paths: Vec<GuestPath>,
}

pub fn preflight(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &plan::HostConfig,
    home: &Path,
    source_instance_id: &str,
    adapter: &dyn OpenShellAdapter,
) -> Result<MigrationPreflightPlan, MigrationError> {
    validate_instance_id(source_instance_id)?;
    let rendered_plan = plan::render(repository_root, manifest, Role::Default, host_config)?;
    let target_name = physical_name(&rendered_plan)?;
    let host_state = crate::host_state::HostStateStore::for_home(home)
        .read()?
        .ok_or_else(|| MigrationError::Validation {
            message: "managed default target is absent from ODS state".to_string(),
        })?;
    let target_state = validate_target_state(&host_state, manifest, &rendered_plan)?;
    let target_instance_id = target_state.instance_id.clone();

    let initial_sandboxes = adapter.list_sandbox_summaries()?;
    let source = require_exact_sandbox(&initial_sandboxes, source_instance_id)?;
    let target = require_exact_sandbox(&initial_sandboxes, &target_instance_id)?;
    ensure_target_occupancy(
        &host_state,
        &initial_sandboxes,
        &target,
        target_name,
        &target_instance_id,
    )?;
    ensure_foreign_source(&host_state, &source, &target_instance_id)?;

    let first_source_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
    let second_source_pass = read_inventory_pass(adapter, source_instance_id, &rendered_plan)?;
    if first_source_pass != second_source_pass {
        return invalid("foreign source inventory changed between the two required passes");
    }

    let first_target_pass = read_inventory_pass(adapter, &target_instance_id, &rendered_plan)?;
    let second_target_pass = read_inventory_pass(adapter, &target_instance_id, &rendered_plan)?;
    if first_target_pass != second_target_pass {
        return invalid("managed target inventory changed between the two required passes");
    }

    let final_sandboxes = adapter.list_sandbox_summaries()?;
    let final_source = require_exact_sandbox(&final_sandboxes, source_instance_id)?;
    let final_target = require_exact_sandbox(&final_sandboxes, &target_instance_id)?;
    if final_source != source || final_target != target {
        return invalid("gateway identity changed during migration preflight");
    }

    let inventory = inventory_entries(&second_source_pass, &rendered_plan)?;
    let excluded = excluded_entries(&second_source_pass, &rendered_plan)?;
    let destination_inventory = inventory_entries(&second_target_pass, &rendered_plan)?;
    let destination_by_path = destination_inventory
        .iter()
        .map(|entry| (entry.path.as_ref().to_string(), entry.clone()))
        .collect::<BTreeMap<_, _>>();
    let collisions = inventory
        .iter()
        .filter_map(|entry| {
            destination_by_path
                .get(entry.path.as_ref())
                .map(|destination| MigrationCollision {
                    path: entry.path.clone(),
                    source: entry.clone(),
                    destination: destination.clone(),
                })
        })
        .collect::<Vec<_>>();

    let plan_hash = canonical_plan_hash(PlanHashInput {
        schema_version: 1,
        dry_run: true,
        source_instance_id,
        source_name: &source.name,
        target_instance_id: &target_instance_id,
        target_name,
        manifest_digest: &rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.as_ref(),
        inventory: &inventory,
        excluded: &excluded,
        collisions: &collisions,
        commands: &[],
    });

    Ok(MigrationPreflightPlan {
        schema_version: 1,
        dry_run: true,
        source_instance_id: source_instance_id.to_string(),
        source_name: source.name.clone(),
        target_instance_id,
        target_name: target.name.clone(),
        manifest_digest: rendered_plan.manifest_digest,
        creation_plan_hash: target_state.plan_hash.clone(),
        inventory,
        excluded,
        collisions,
        commands: Vec::new(),
        plan_hash,
    })
}

impl MigrationPreflightPlan {
    pub fn human_readable(&self) -> String {
        let mut output = String::from("ods tier1 migration preflight plan\n");
        output.push_str("Mode: dry run; no mutation commands\n");
        output.push_str(&format!(
            "Source instance ID: {}\n",
            self.source_instance_id
        ));
        output.push_str(&format!("Source physical name: {}\n", self.source_name));
        output.push_str(&format!(
            "Target instance ID: {}\n",
            self.target_instance_id
        ));
        output.push_str(&format!("Target physical name: {}\n", self.target_name));
        output.push_str(&format!("Manifest digest: {}\n", self.manifest_digest));
        output.push_str(&format!(
            "Creation plan hash: {}\n",
            self.creation_plan_hash
                .as_ref()
                .map(Digest::to_string)
                .unwrap_or_else(|| "null".to_string())
        ));
        output.push_str(&format!("Inventory entries: {}\n", self.inventory.len()));
        output.push_str(&format!("Excluded entries: {}\n", self.excluded.len()));
        output.push_str(&format!("Collisions: {}\n", self.collisions.len()));
        output.push_str("Commands: 0\n");
        output.push_str(&format!("Preflight plan hash: {}\n", self.plan_hash));
        output.push_str("Inventory:\n");
        for entry in &self.inventory {
            let content = match entry.kind {
                InventoryKind::File => format!(
                    "sha256={}",
                    entry
                        .sha256
                        .as_ref()
                        .map(Digest::to_string)
                        .expect("file inventory entries have a digest")
                ),
                InventoryKind::Symlink => format!(
                    "target={}",
                    entry
                        .link_target
                        .as_deref()
                        .expect("symlink inventory entries have a target")
                ),
            };
            output.push_str(&format!(
                "  {}: type={}, size={}, mode={}, class={}, {content}\n",
                entry.path.as_ref(),
                serde_json::to_value(entry.kind).expect("kind is serializable"),
                entry.size,
                entry.mode,
                serde_json::to_value(entry.classification).expect("classification is serializable"),
            ));
        }
        output.push_str("Collisions:\n");
        for collision in &self.collisions {
            output.push_str(&format!("  {}\n", collision.path.as_ref()));
        }
        output.push_str(
            "Next action: Review this plan; migration execution is not implemented and this preflight does not mutate either sandbox.\n",
        );

        output
    }
}

fn validate_instance_id(value: &str) -> Result<(), MigrationError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return invalid("source instance ID must be an exact safe gateway identifier");
    }

    Ok(())
}

fn physical_name(rendered_plan: &plan::Plan) -> Result<&str, MigrationError> {
    rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            plan::PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .ok_or_else(|| MigrationError::Validation {
            message: "default creation plan has no sandbox-create command".to_string(),
        })
}

fn validate_target_state<'a>(
    host_state: &'a HostState,
    manifest: &Manifest,
    rendered_plan: &plan::Plan,
) -> Result<&'a RoleState, MigrationError> {
    host_state.validate()?;
    let target_state = host_state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Default)
        .ok_or_else(|| MigrationError::Validation {
            message: "ODS state is missing the managed default target".to_string(),
        })?;

    if target_state.manifest_digest != rendered_plan.manifest_digest {
        return invalid("managed default target does not match the selected manifest");
    }
    if target_state.resolved_image_digest != manifest.image.index_digest {
        return invalid("managed default target does not match the manifest image digest");
    }
    if target_state.transaction_phase != TransactionPhase::Complete {
        return invalid("managed default target is not complete");
    }
    match target_state.provenance {
        Provenance::OdsCreated => {
            if target_state.plan_hash.as_ref() != Some(&rendered_plan.plan_hash) {
                return invalid("managed default target does not match the creation plan hash");
            }
        }
        Provenance::AdoptedAsIs => {
            if target_state.plan_hash.is_some() {
                return invalid("adopted managed default target must not claim a creation plan");
            }
        }
    }

    Ok(target_state)
}

fn require_exact_sandbox(
    sandboxes: &[GatewaySandbox],
    instance_id: &str,
) -> Result<GatewaySandbox, MigrationError> {
    let matches = sandboxes
        .iter()
        .filter(|sandbox| sandbox.id == instance_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return invalid(format!(
            "gateway does not report exactly one sandbox with ID '{instance_id}'"
        ));
    }

    let sandbox = matches[0].clone();
    if sandbox.phase != "Ready" {
        return invalid(format!(
            "sandbox '{instance_id}' has unsupported phase '{}'",
            sandbox.phase
        ));
    }

    Ok(sandbox)
}

fn ensure_target_occupancy(
    host_state: &HostState,
    sandboxes: &[GatewaySandbox],
    target: &GatewaySandbox,
    target_name: &str,
    target_instance_id: &str,
) -> Result<(), MigrationError> {
    let preflight = occupancy::check(Role::Default, target_name, Some(host_state), sandboxes)?;
    if preflight.classification != occupancy::Occupancy::ManagedDefault
        || preflight.selected_instance_id.as_deref() != Some(target_instance_id)
    {
        return invalid(format!(
            "target '{target_instance_id}' is not the exact managed default; found {}",
            preflight.classification
        ));
    }
    if target.name != target_name {
        return invalid(format!(
            "target '{target_instance_id}' has unexpected physical name '{}'",
            target.name
        ));
    }

    Ok(())
}

fn ensure_foreign_source(
    host_state: &HostState,
    source: &GatewaySandbox,
    target_instance_id: &str,
) -> Result<(), MigrationError> {
    if source.id == target_instance_id {
        return invalid("source and target instance IDs must differ");
    }
    if host_state
        .roles
        .iter()
        .any(|role_state| role_state.instance_id == source.id)
    {
        return invalid(format!(
            "source '{}' is managed by ODS; foreign-to-managed preflight requires a foreign source",
            source.id
        ));
    }

    Ok(())
}

fn read_inventory_pass(
    adapter: &dyn OpenShellAdapter,
    instance_id: &str,
    rendered_plan: &plan::Plan,
) -> Result<InventoryPass, MigrationError> {
    let metadata = adapter.read_guest_inventory_metadata(instance_id)?;
    let metadata = validate_metadata(metadata)?;
    let eligible_paths = metadata
        .values()
        .filter(|entry| entry.file_type == 'f')
        .filter(|entry| exclusion_reason(&entry.path, rendered_plan).is_none())
        .map(|entry| GuestPath::try_from(entry.path.clone()))
        .collect::<Result<Vec<_>, _>>()?;

    let checksums = adapter.read_guest_file_checksums(instance_id, &eligible_paths)?;
    validate_checksums(&checksums, &eligible_paths)?;

    Ok(InventoryPass {
        metadata: metadata.into_values().collect(),
        checksums,
        eligible_paths,
    })
}

fn validate_metadata(
    metadata: Vec<GuestInventoryMetadata>,
) -> Result<BTreeMap<String, GuestInventoryMetadata>, MigrationError> {
    let mut by_path = BTreeMap::new();
    for entry in metadata {
        validate_inventory_path(&entry.path)?;
        if entry.mode > 0o7777 {
            return invalid(format!(
                "guest inventory mode is out of range: {}",
                entry.path
            ));
        }
        if entry.hard_link_count == 0 {
            return invalid(format!(
                "guest inventory has an invalid hard-link count: {}",
                entry.path
            ));
        }
        match entry.file_type {
            'f' => validate_non_symlink_target(&entry)?,
            'd' => validate_non_symlink_target(&entry)?,
            'l' => validate_symlink_target(&entry)?,
            'p' | 's' | 'b' | 'c' => {
                validate_non_symlink_target(&entry)?;
                return invalid(format!(
                    "guest inventory rejects a special file: {}",
                    entry.path
                ));
            }
            _ => {
                return invalid(format!(
                    "guest inventory contains an unsupported file type: {}",
                    entry.path
                ));
            }
        }
        if by_path.contains_key(&entry.path) {
            return invalid(format!(
                "guest inventory contains a duplicate path: {}",
                entry.path
            ));
        }
        by_path.insert(entry.path.clone(), entry);
    }

    let root = by_path
        .get("/sandbox")
        .ok_or_else(|| MigrationError::Validation {
            message: "guest inventory is missing the /sandbox root".to_string(),
        })?;
    if root.file_type != 'd' {
        return invalid("guest inventory root is not a directory");
    }
    for entry in by_path.values() {
        if entry.device_id != root.device_id {
            return invalid(format!(
                "guest inventory rejects a nested mount point: {}",
                entry.path
            ));
        }
    }

    Ok(by_path)
}

fn validate_non_symlink_target(entry: &GuestInventoryMetadata) -> Result<(), MigrationError> {
    if entry.link_target.is_empty() {
        Ok(())
    } else {
        invalid(format!(
            "guest inventory has a target for a non-symlink: {}",
            entry.path
        ))
    }
}

fn validate_symlink_target(entry: &GuestInventoryMetadata) -> Result<(), MigrationError> {
    let target = entry.link_target.as_str();
    if target.is_empty() {
        return invalid(format!(
            "guest inventory symlink has an empty target: {}",
            entry.path
        ));
    }
    if target.len() > 4096 || target.contains('\\') || target.chars().any(char::is_control) {
        return invalid(format!(
            "guest inventory symlink target is unsafe: {}",
            entry.path
        ));
    }
    if entry.size != target.len() as u64 {
        return invalid(format!(
            "guest inventory symlink size does not match its target: {}",
            entry.path
        ));
    }
    resolve_symlink_target(&entry.path, target)?;
    Ok(())
}

fn resolve_symlink_target(link_path: &str, target: &str) -> Result<String, MigrationError> {
    let mut components = if target.starts_with('/') {
        Vec::new()
    } else {
        let parent = link_path
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or("/");
        parent
            .split('/')
            .filter(|component| !component.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    for component in target.trim_start_matches('/').split('/') {
        match component {
            "" => {
                return invalid(format!(
                    "guest inventory symlink target is not normalized: {link_path}"
                ));
            }
            "." => {}
            ".." => {
                if components.pop().is_none() {
                    return invalid(format!(
                        "guest inventory symlink target escapes /sandbox: {link_path}"
                    ));
                }
            }
            component => components.push(component.to_string()),
        }
    }
    if components.first().map(String::as_str) != Some("sandbox") {
        return invalid(format!(
            "guest inventory symlink target is outside /sandbox: {link_path}"
        ));
    }
    Ok(format!("/{}", components.join("/")))
}

fn validate_inventory_path(value: &str) -> Result<(), MigrationError> {
    if value.len() > 4096
        || value.contains('\\')
        || value.contains('\0')
        || value.chars().any(char::is_control)
        || (value != "/sandbox" && !value.starts_with("/sandbox/"))
        || (value != "/sandbox" && (value.ends_with('/') || value.contains("//")))
    {
        return invalid(format!("guest inventory path is unsafe: {value}"));
    }

    let path = Path::new(value);
    let mut components = path.components();
    if components.next() != Some(Component::RootDir)
        || components.next() != Some(Component::Normal("sandbox".as_ref()))
    {
        return invalid(format!("guest inventory path is outside /sandbox: {value}"));
    }
    if components.any(|component| !matches!(component, Component::Normal(_))) {
        return invalid(format!("guest inventory path is not normalized: {value}"));
    }

    Ok(())
}

fn validate_checksums(
    checksums: &[GuestChecksum],
    expected: &[GuestPath],
) -> Result<(), MigrationError> {
    let expected_paths = expected
        .iter()
        .map(|path| path.as_ref())
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    for checksum in checksums {
        let path = GuestPath::try_from(checksum.path.clone())?;
        if !expected_paths.contains(path.as_ref()) {
            return invalid(format!(
                "guest checksum path was not requested: {}",
                checksum.path
            ));
        }
        if !seen.insert(checksum.path.clone()) {
            return invalid(format!(
                "guest checksum path is duplicated: {}",
                checksum.path
            ));
        }
    }
    if seen.len() != expected_paths.len() {
        return invalid("guest checksum output does not cover every requested file");
    }

    Ok(())
}

fn inventory_entries(
    pass: &InventoryPass,
    rendered_plan: &plan::Plan,
) -> Result<Vec<InventoryEntry>, MigrationError> {
    let checksums = pass
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), &checksum.sha256))
        .collect::<BTreeMap<_, _>>();
    let mut entries = Vec::new();
    for entry in &pass.metadata {
        if exclusion_reason(&entry.path, rendered_plan).is_some() {
            continue;
        }
        match entry.file_type {
            'f' => {
                let path = GuestPath::try_from(entry.path.clone())?;
                let Some(sha256) = checksums.get(entry.path.as_str()) else {
                    return invalid(format!("eligible file has no checksum: {}", entry.path));
                };
                entries.push(InventoryEntry {
                    path,
                    kind: InventoryKind::File,
                    size: entry.size,
                    mode: format!("{:04o}", entry.mode),
                    link_target: None,
                    sha256: Some((*sha256).clone()),
                    classification: classify_path(entry.path.as_str()),
                });
            }
            'l' => {
                let path = GuestPath::try_from(entry.path.clone())?;
                entries.push(InventoryEntry {
                    path,
                    kind: InventoryKind::Symlink,
                    size: entry.size,
                    mode: format!("{:04o}", entry.mode),
                    link_target: Some(entry.link_target.clone()),
                    sha256: None,
                    classification: classify_path(entry.path.as_str()),
                });
            }
            _ => {}
        }
    }

    entries.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));
    Ok(entries)
}

fn excluded_entries(
    pass: &InventoryPass,
    rendered_plan: &plan::Plan,
) -> Result<Vec<ExcludedEntry>, MigrationError> {
    let mut excluded = Vec::new();
    for entry in &pass.metadata {
        if entry.file_type != 'f' && entry.file_type != 'l' {
            continue;
        }
        if let Some(reason) = exclusion_reason(&entry.path, rendered_plan) {
            excluded.push(ExcludedEntry {
                path: GuestPath::try_from(entry.path.clone())?,
                reason,
            });
        }
    }
    excluded.sort_by(|left, right| left.path.as_ref().cmp(right.path.as_ref()));

    Ok(excluded)
}

fn exclusion_reason(path: &str, rendered_plan: &plan::Plan) -> Option<ExclusionReason> {
    if is_credential_shaped(path) {
        return Some(ExclusionReason::CredentialShaped);
    }

    let managed = rendered_plan
        .commands
        .iter()
        .filter_map(|command| match command {
            plan::PlanCommand::UploadGuestFile { destination, .. }
            | plan::PlanCommand::UploadRenderedFile { destination, .. } => {
                Some(destination.as_ref().to_string())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if managed.contains(path) {
        return Some(ExclusionReason::ManifestManaged);
    }

    None
}

fn is_credential_shaped(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or_default();
    let components = lower.split('/').collect::<Vec<_>>();
    let credential_directories = [
        ".ssh", ".gnupg", ".aws", ".azure", ".gcloud", ".docker", ".kube",
    ];
    if components
        .iter()
        .any(|component| credential_directories.contains(component))
    {
        return true;
    }

    let credential_file_names = [
        ".env",
        ".git-credentials",
        ".llm.env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "auth.json",
        "credentials",
        "credentials.json",
        "id_ecdsa",
        "id_ed25519",
        "id_rsa",
        "token.json",
        "token.txt",
    ];
    let credential_extensions = [".pem", ".key", ".p12", ".pfx", ".der", ".crt", ".cer"];
    if credential_file_names.contains(&file_name)
        || credential_extensions
            .iter()
            .any(|extension| file_name.ends_with(extension))
        || file_name.starts_with(".env.")
    {
        return true;
    }

    lower.split(&['/', '-', '_', '.', ' ']).any(|component| {
        matches!(
            component,
            "token"
                | "tokens"
                | "secret"
                | "secrets"
                | "credential"
                | "credentials"
                | "password"
                | "apikey"
                | "api_key"
        )
    })
}

fn classify_path(path: &str) -> ContentClassification {
    let tool_cache_prefixes = [
        "/sandbox/.cache/",
        "/sandbox/.local/share/mise/",
        "/sandbox/.local/share/claude/",
        "/sandbox/.codex/packages/",
        "/sandbox/.opencode/",
    ];
    let generated_state_prefixes = ["/sandbox/.local/state/", "/sandbox/.npm/_logs/"];
    let generated_state_names = [
        ".bash_history",
        ".lesshst",
        ".node_repl_history",
        ".python_history",
        ".viminfo",
        ".wget-hsts",
        ".zsh_history",
    ];
    let file_name = path.rsplit('/').next().unwrap_or_default();

    if tool_cache_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        ContentClassification::ToolCache
    } else if generated_state_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix))
        || generated_state_names.contains(&file_name)
    {
        ContentClassification::GeneratedState
    } else if path.strip_prefix("/sandbox/").is_some_and(|relative| {
        relative
            .split('/')
            .any(|component| component.starts_with('.'))
    }) {
        ContentClassification::Dotfile
    } else {
        ContentClassification::UserContent
    }
}

#[derive(Serialize)]
struct PlanHashInput<'a> {
    schema_version: u32,
    dry_run: bool,
    source_instance_id: &'a str,
    source_name: &'a str,
    target_instance_id: &'a str,
    target_name: &'a str,
    manifest_digest: &'a Digest,
    creation_plan_hash: Option<&'a Digest>,
    inventory: &'a [InventoryEntry],
    excluded: &'a [ExcludedEntry],
    collisions: &'a [MigrationCollision],
    commands: &'a [plan::PlanCommand],
}

fn canonical_plan_hash(input: PlanHashInput<'_>) -> Digest {
    let canonical = serde_json::to_vec(&input).expect("plan hash input is serializable");
    Digest::from_sha256_bytes(&canonical)
}
