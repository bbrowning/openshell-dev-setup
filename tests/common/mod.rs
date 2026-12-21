//! Shared test double for the OpenShell gateway used by `tests/sandbox_*.rs`.
//!
//! It models the gateway closely enough for backup, restore, and lifecycle
//! flows: exact-instance lookups fail closed, policies are served from the
//! catalog-rendered profile, and guest file uploads are recorded for hash
//! verification. It is not part of the production library.
// Each `tests/sandbox_*.rs` binary compiles this module separately and uses
// a subset of the mock's surface, so unused methods are expected.
#![allow(dead_code)]

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    rc::Rc,
};

use sha2::{Digest as Sha256Digest, Sha256};

use ods::{
    catalog::SandboxTemplate,
    execution::{
        execute_internal_command, ExecutionContext, ExecutionError, ExecutionOutcome, PlanExecutor,
    },
    plan::{HostConfig, PlanCommand},
    status::{
        rendered_provider_profile, write_inventory_metadata, GatewayProvider, GatewaySandbox,
        GuestChecksum, GuestInventory, GuestInventoryMetadata, OpenShellAdapter,
        ProviderProfileDescription, StatusError, VmImageIdentity, OPENSHELL_NAME_MAX_BYTES,
    },
};

use std::fs;
use std::io::Write;

use ods::manifest::GuestPath;

fn invalid<T>(message: impl Into<String>) -> Result<T, StatusError> {
    Err(StatusError::Validation {
        message: message.into(),
    })
}

fn is_safe_sandbox_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

#[derive(Clone, Debug)]
pub struct MockOpenShell {
    cli_version: String,
    gateway_reachable: bool,
    sandboxes: Rc<RefCell<Vec<GatewaySandbox>>>,
    providers: Vec<GatewayProvider>,
    provider_profiles: BTreeMap<String, ProviderProfileDescription>,
    vm_image_identities: BTreeMap<String, VmImageIdentity>,
    created_instance_id: String,
    created_sandbox: Rc<RefCell<Option<GatewaySandbox>>>,
    execution_log: Rc<RefCell<Vec<PlanCommand>>>,
    base_policy: Rc<RefCell<Option<String>>>,
    effective_policy: Rc<RefCell<Option<String>>>,
    guest_files: Rc<RefCell<BTreeMap<String, MockGuestFile>>>,
    guest_inventory_passes: Rc<RefCell<BTreeMap<String, VecDeque<GuestInventory>>>>,
    current_guest_inventory: Rc<RefCell<BTreeMap<String, GuestInventory>>>,
    guest_backup_streams: Rc<RefCell<BTreeMap<String, VecDeque<Vec<u8>>>>>,
    guest_uploads: Rc<RefCell<Vec<(String, String, Vec<u8>)>>>,
    guest_exec_calls: Rc<RefCell<Vec<(String, Vec<String>)>>>,
    df_available_kbytes: Rc<RefCell<u64>>,
    guest_sync_calls: Rc<RefCell<Vec<String>>>,
    stop_calls: Rc<RefCell<Vec<String>>>,
    start_calls: Rc<RefCell<Vec<String>>>,
    delete_calls: Rc<RefCell<Vec<String>>>,
    tool_versions: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MockGuestFile {
    hash: String,
    mode: String,
}

impl MockOpenShell {
    pub fn catalog_fixture(
        repository_root: &Path,
        template: &SandboxTemplate,
        host_config: &HostConfig,
    ) -> Result<Self, StatusError> {
        let providers = template
            .providers
            .iter()
            .map(|provider| GatewayProvider {
                id: provider.id.clone(),
                name: provider.provider_name.clone(),
                provider_type: provider.provider_type.clone(),
            })
            .collect::<Vec<_>>();
        let mut provider_profiles = BTreeMap::new();
        for provider in &template.providers {
            let profile =
                rendered_provider_profile(repository_root, template, provider, host_config)?;
            provider_profiles.insert(profile.id.clone(), profile);
        }

        Ok(Self {
            cli_version: template.openshell_cli.version.clone(),
            gateway_reachable: true,
            sandboxes: Rc::new(RefCell::new(vec![GatewaySandbox {
                id: "fixture-sandbox".to_string(),
                name: "sandbox".to_string(),
                phase: "Ready".to_string(),
                attached_providers: Vec::new(),
            }])),
            providers,
            provider_profiles,
            vm_image_identities: BTreeMap::new(),
            created_instance_id: "test-instance".to_string(),
            created_sandbox: Rc::new(RefCell::new(None)),
            execution_log: Rc::new(RefCell::new(Vec::new())),
            base_policy: Rc::new(RefCell::new(None)),
            effective_policy: Rc::new(RefCell::new(None)),
            guest_files: Rc::new(RefCell::new(BTreeMap::new())),
            guest_inventory_passes: Rc::new(RefCell::new(BTreeMap::new())),
            current_guest_inventory: Rc::new(RefCell::new(BTreeMap::new())),
            guest_backup_streams: Rc::new(RefCell::new(BTreeMap::new())),
            guest_uploads: Rc::new(RefCell::new(Vec::new())),
            guest_exec_calls: Rc::new(RefCell::new(Vec::new())),
            df_available_kbytes: Rc::new(RefCell::new(549_755_813_888)),
            guest_sync_calls: Rc::new(RefCell::new(Vec::new())),
            stop_calls: Rc::new(RefCell::new(Vec::new())),
            start_calls: Rc::new(RefCell::new(Vec::new())),
            delete_calls: Rc::new(RefCell::new(Vec::new())),
            tool_versions: None,
        })
    }

    pub fn with_sandboxes(self, sandboxes: Vec<GatewaySandbox>) -> Self {
        *self.sandboxes.borrow_mut() = sandboxes;
        self
    }

    pub fn with_vm_image_identity_for_sandbox(
        mut self,
        sandbox_id: impl Into<String>,
        identity: VmImageIdentity,
    ) -> Self {
        self.vm_image_identities.insert(sandbox_id.into(), identity);
        self
    }

    pub fn with_created_instance_id(mut self, instance_id: impl Into<String>) -> Self {
        self.created_instance_id = instance_id.into();
        self
    }

    pub fn executed_plan_commands(&self) -> Vec<PlanCommand> {
        self.execution_log.borrow().clone()
    }

    pub fn with_base_policy(self, policy: impl Into<String>) -> Self {
        *self.base_policy.borrow_mut() = Some(policy.into());
        self
    }

    pub fn with_effective_policy(self, policy: impl Into<String>) -> Self {
        *self.effective_policy.borrow_mut() = Some(policy.into());
        self
    }

    pub fn with_guest_file(
        self,
        path: impl Into<String>,
        hash: impl Into<String>,
        mode: impl Into<String>,
    ) -> Self {
        self.guest_files.borrow_mut().insert(
            path.into(),
            MockGuestFile {
                hash: hash.into(),
                mode: mode.into(),
            },
        );
        self
    }

    pub fn with_guest_inventories(
        self,
        instance_id: impl Into<String>,
        passes: Vec<GuestInventory>,
    ) -> Self {
        self.guest_inventory_passes
            .borrow_mut()
            .insert(instance_id.into(), passes.into());
        self
    }

    pub fn with_guest_backup_stream(self, instance_id: impl Into<String>, stream: Vec<u8>) -> Self {
        let key = instance_id.into();
        self.guest_backup_streams
            .borrow_mut()
            .entry(key)
            .or_default()
            .push_back(stream);
        self
    }

    pub fn guest_sync_calls(&self) -> Vec<String> {
        self.guest_sync_calls.borrow().clone()
    }

    pub fn stop_calls(&self) -> Vec<String> {
        self.stop_calls.borrow().clone()
    }

    pub fn start_calls(&self) -> Vec<String> {
        self.start_calls.borrow().clone()
    }

    pub fn delete_calls(&self) -> Vec<String> {
        self.delete_calls.borrow().clone()
    }

    pub fn guest_uploads(&self) -> Vec<(String, String, Vec<u8>)> {
        self.guest_uploads.borrow().clone()
    }

    pub fn guest_exec_calls(&self) -> Vec<(String, Vec<String>)> {
        self.guest_exec_calls.borrow().clone()
    }

    pub fn with_tool_versions(mut self, tool_versions: impl Into<String>) -> Self {
        self.tool_versions = Some(tool_versions.into());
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
        let mut sandboxes = self.sandboxes.borrow().clone();
        if let Some(created) = self.created_sandbox.borrow().as_ref() {
            if !sandboxes.iter().any(|sandbox| sandbox.id == created.id) {
                sandboxes.push(created.clone());
            }
        }
        Ok(sandboxes)
    }

    fn list_sandbox_summaries(&self) -> Result<Vec<GatewaySandbox>, StatusError> {
        let mut sandboxes = self.list_sandboxes()?;
        for sandbox in &mut sandboxes {
            sandbox.attached_providers.clear();
        }
        Ok(sandboxes)
    }

    fn list_providers(&self) -> Result<Vec<GatewayProvider>, StatusError> {
        Ok(self.providers.clone())
    }

    fn describe_provider_profile(
        &self,
        profile_id: &str,
    ) -> Result<ProviderProfileDescription, StatusError> {
        self.provider_profiles
            .get(profile_id)
            .cloned()
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell is missing profile '{profile_id}'"),
            })
    }

    fn read_vm_image_identity(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<VmImageIdentity>, StatusError> {
        Ok(self.vm_image_identities.get(sandbox_id).cloned())
    }

    fn read_base_policy(&self, sandbox_name: &str) -> Result<String, StatusError> {
        self.base_policy
            .borrow()
            .clone()
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no base policy for '{sandbox_name}'"),
            })
    }

    fn read_effective_policy(&self, sandbox_name: &str) -> Result<String, StatusError> {
        self.effective_policy
            .borrow()
            .clone()
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no effective policy for '{sandbox_name}'"),
            })
    }

    fn read_guest_file_hash(
        &self,
        sandbox_name: &str,
        path: &GuestPath,
    ) -> Result<String, StatusError> {
        self.guest_files
            .borrow()
            .get(path.as_ref())
            .map(|file| format!("{}  {}\n", file.hash, path.as_ref()))
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no guest file for '{sandbox_name}'"),
            })
    }

    fn read_guest_file_mode(
        &self,
        sandbox_name: &str,
        path: &GuestPath,
    ) -> Result<String, StatusError> {
        self.guest_files
            .borrow()
            .get(path.as_ref())
            .map(|file| format!("{}\n", file.mode))
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no guest file mode for '{sandbox_name}'"),
            })
    }

    fn read_guest_inventory_metadata(
        &self,
        instance_id: &str,
    ) -> Result<Vec<GuestInventoryMetadata>, StatusError> {
        let mut passes = self.guest_inventory_passes.borrow_mut();
        let inventory = passes
            .get_mut(instance_id)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no inventory pass for '{instance_id}'"),
            })?;
        self.current_guest_inventory
            .borrow_mut()
            .insert(instance_id.to_string(), inventory.clone());

        Ok(inventory.metadata)
    }

    fn read_guest_file_checksums(
        &self,
        instance_id: &str,
        paths: &[GuestPath],
        managed_exclusions: &[GuestPath],
    ) -> Result<Vec<GuestChecksum>, StatusError> {
        let _ = managed_exclusions;
        if paths.is_empty() {
            return Ok(Vec::new());
        }

        let inventories = self.current_guest_inventory.borrow();
        let inventory = inventories
            .get(instance_id)
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no current inventory for '{instance_id}'"),
            })?;
        paths
            .iter()
            .map(|path| {
                inventory
                    .checksums
                    .iter()
                    .find(|checksum| checksum.path == path.as_ref())
                    .cloned()
                    .ok_or_else(|| StatusError::Validation {
                        message: format!(
                            "mock OpenShell has no checksum for '{}' in '{instance_id}'",
                            path.as_ref()
                        ),
                    })
            })
            .collect()
    }

    fn stream_guest_inventory_metadata(
        &self,
        instance_id: &str,
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        let mut passes = self.guest_inventory_passes.borrow_mut();
        let inventory = passes
            .get_mut(instance_id)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no inventory pass for '{instance_id}'"),
            })?;
        self.current_guest_inventory
            .borrow_mut()
            .insert(instance_id.to_string(), inventory.clone());
        let mut metadata = inventory.metadata;
        metadata.sort_by(|left, right| left.path.cmp(&right.path));
        for entry in metadata {
            write_inventory_metadata(&entry, writer)?;
        }

        Ok(())
    }

    fn stream_guest_file_checksums(
        &self,
        instance_id: &str,
        _managed_exclusions: &[GuestPath],
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        let inventories = self.current_guest_inventory.borrow();
        let inventory = inventories
            .get(instance_id)
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no current inventory for '{instance_id}'"),
            })?;
        let mut checksums = inventory.checksums.clone();
        checksums.sort_by(|left, right| left.path.cmp(&right.path));
        for checksum in checksums {
            let digest = checksum
                .sha256
                .as_ref()
                .strip_prefix("sha256:")
                .unwrap_or_default();
            writer.write_all(format!("{digest}  {}\0", checksum.path).as_bytes())?;
        }

        Ok(())
    }

    fn sync_guest(&self, instance_id: &str) -> Result<(), StatusError> {
        self.guest_sync_calls
            .borrow_mut()
            .push(instance_id.to_string());
        Ok(())
    }

    fn stop_sandbox(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot stop an unsafe sandbox instance ID");
        }
        let mut sandboxes = self.sandboxes.borrow_mut();
        let matching = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        if !matches!(matching[0].phase.as_str(), "Ready" | "Error") {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                matching[0].phase
            ));
        }
        let sandbox = sandboxes
            .iter_mut()
            .find(|sandbox| sandbox.id == instance_id)
            .expect("matched sandbox is present");
        sandbox.phase = "Stopped".to_string();
        self.stop_calls.borrow_mut().push(instance_id.to_string());
        Ok(())
    }

    fn start_sandbox(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot start an unsafe sandbox instance ID");
        }
        let mut sandboxes = self.sandboxes.borrow_mut();
        let matching = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        if !matches!(matching[0].phase.as_str(), "Stopped" | "Error") {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                matching[0].phase
            ));
        }
        let sandbox = sandboxes
            .iter_mut()
            .find(|sandbox| sandbox.id == instance_id)
            .expect("matched sandbox is present");
        sandbox.phase = "Ready".to_string();
        self.start_calls.borrow_mut().push(instance_id.to_string());
        Ok(())
    }

    fn delete_sandbox(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot delete an unsafe sandbox instance ID");
        }
        let mut sandboxes = self.sandboxes.borrow_mut();
        let matching = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        if matching[0].phase != "Stopped" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                matching[0].phase
            ));
        }
        let index = sandboxes
            .iter()
            .position(|sandbox| sandbox.id == instance_id)
            .expect("matched sandbox is present");
        sandboxes.remove(index);
        self.delete_calls.borrow_mut().push(instance_id.to_string());
        Ok(())
    }

    fn stream_guest_backup(
        &self,
        instance_id: &str,
        managed_exclusions: &[GuestPath],
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        let _ = managed_exclusions;
        let mut streams = self.guest_backup_streams.borrow_mut();
        let stream = streams
            .get_mut(instance_id)
            .and_then(VecDeque::pop_front)
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no backup stream for '{instance_id}'"),
            })?;
        writer.write_all(&stream)?;

        Ok(())
    }

    fn upload_file(
        &self,
        instance_id: &str,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot upload to an unsafe sandbox instance ID");
        }
        let sandboxes = self.sandboxes.borrow();
        let matching: Vec<&GatewaySandbox> =
            sandboxes.iter().filter(|s| s.id == instance_id).collect();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        if matching[0].phase != "Ready" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                matching[0].phase
            ));
        }
        drop(sandboxes);
        let bytes = fs::read(local_path).map_err(StatusError::Io)?;
        self.guest_uploads.borrow_mut().push((
            instance_id.to_string(),
            remote_path.to_string(),
            bytes,
        ));

        Ok(())
    }

    fn exec_guest(&self, instance_id: &str, args: &[String]) -> Result<String, StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot exec an unsafe sandbox instance ID");
        }
        let sandboxes = self.sandboxes.borrow();
        let matching: Vec<&GatewaySandbox> =
            sandboxes.iter().filter(|s| s.id == instance_id).collect();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        if matching[0].phase != "Ready" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                matching[0].phase
            ));
        }
        drop(sandboxes);
        self.guest_exec_calls
            .borrow_mut()
            .push((instance_id.to_string(), args.to_vec()));
        match args {
            [command, path] if command == "/usr/bin/sha256sum" => {
                let uploads = self.guest_uploads.borrow();
                let record = uploads
                    .iter()
                    .rev()
                    .find(|(id, remote, _)| id == instance_id && remote == path);
                match record {
                    Some((_, _, bytes)) => Ok(format!("{:x}  {path}\n", Sha256::digest(bytes))),
                    None => Err(StatusError::OpenShell {
                        message: format!(
                            "'openshell sandbox exec' failed: sha256sum: {path}: No such file or directory"
                        ),
                    }),
                }
            }
            [df, ..] if df == "df" => Ok(format!("Avail\n{}\n", self.df_available_kbytes.borrow())),
            [rm, flag, _path] if rm == "/usr/bin/rm" && flag == "-f" => Ok(String::new()),
            [tar, ..] if tar == "/usr/bin/tar" => Ok(String::new()),
            _ => Ok(String::new()),
        }
    }

    fn read_tool_versions(&self, sandbox_name: &str) -> Result<String, StatusError> {
        self.tool_versions
            .clone()
            .ok_or_else(|| StatusError::Validation {
                message: format!("mock OpenShell has no tool state for '{sandbox_name}'"),
            })
    }
}

impl PlanExecutor for MockOpenShell {
    fn execute(
        &self,
        command: &PlanCommand,
        context: ExecutionContext<'_>,
    ) -> Result<ExecutionOutcome, ExecutionError> {
        self.execution_log.borrow_mut().push(command.clone());
        match command {
            PlanCommand::RenderProviderProfile { .. }
            | PlanCommand::RenderGuestEnvironment { .. } => {
                execute_internal_command(command, context)
            }
            PlanCommand::SandboxCreate { name, .. } => {
                if name.len() > OPENSHELL_NAME_MAX_BYTES {
                    return Err(ExecutionError::Validation {
                        message: format!(
                            "OpenShell command failed: sandbox name '{name}' exceeds maximum length ({} > {OPENSHELL_NAME_MAX_BYTES})",
                            name.len()
                        ),
                    });
                }
                *self.created_sandbox.borrow_mut() = Some(GatewaySandbox {
                    id: self.created_instance_id.clone(),
                    name: name.clone(),
                    phase: "Ready".to_string(),
                    attached_providers: Vec::new(),
                });
                Ok(ExecutionOutcome::SandboxCreated {
                    instance_id: self.created_instance_id.clone(),
                })
            }
            PlanCommand::AttachProvider { sandbox, name } => {
                let mut created_sandbox = self.created_sandbox.borrow_mut();
                if let Some(created) = created_sandbox.as_mut() {
                    if !created.attached_providers.contains(name) {
                        created.attached_providers.push(name.clone());
                    }
                }
                let mut sandboxes = self.sandboxes.borrow_mut();
                if let Some(sandbox) = sandboxes
                    .iter_mut()
                    .find(|candidate| candidate.name == *sandbox)
                {
                    if !sandbox.attached_providers.contains(name) {
                        sandbox.attached_providers.push(name.clone());
                    }
                }
                Ok(ExecutionOutcome::Completed)
            }
            PlanCommand::SetSandboxPolicy { policy, .. } => {
                let policy_text = std::fs::read_to_string(context.repository_root.join(policy))?;
                *self.base_policy.borrow_mut() = Some(policy_text);
                Ok(ExecutionOutcome::Completed)
            }
            PlanCommand::UploadGuestFile {
                source,
                destination,
                ..
            } => {
                let source_path = source.as_ref().trim_start_matches("repo://");
                let contents = std::fs::read(context.repository_root.join(source_path))?;
                let hash = format!("sha256:{:x}", Sha256::digest(&contents));
                let mut guest_files = self.guest_files.borrow_mut();
                let guest_file = guest_files
                    .entry(destination.as_ref().to_string())
                    .or_insert(MockGuestFile {
                        hash: hash.clone(),
                        mode: "0000".to_string(),
                    });
                guest_file.hash = hash;
                Ok(ExecutionOutcome::Completed)
            }
            PlanCommand::UploadRenderedFile {
                source,
                destination,
                ..
            } => {
                let contents = std::fs::read(context.repository_root.join(source))?;
                let hash = format!("sha256:{:x}", Sha256::digest(&contents));
                let mut guest_files = self.guest_files.borrow_mut();
                let guest_file = guest_files
                    .entry(destination.as_ref().to_string())
                    .or_insert(MockGuestFile {
                        hash: hash.clone(),
                        mode: "0000".to_string(),
                    });
                guest_file.hash = hash;
                Ok(ExecutionOutcome::Completed)
            }
            PlanCommand::SetGuestFileMode { path, mode, .. } => {
                let mut guest_files = self.guest_files.borrow_mut();
                let guest_file = guest_files.get_mut(path.as_ref()).ok_or_else(|| {
                    ExecutionError::Validation {
                        message: format!("mock guest file '{}' is absent", path.as_ref()),
                    }
                })?;
                guest_file.mode = mode.as_ref().to_string();
                Ok(ExecutionOutcome::Completed)
            }
            PlanCommand::SandboxSync {
                instance_id,
                name,
                providers,
            } => {
                let mut sandboxes = self.sandboxes.borrow_mut();
                let sandbox =
                    mock_exact_sandbox_mut(&mut sandboxes, instance_id, name, providers, "Ready")?;
                sandbox.phase = "Ready".to_string();
                Ok(ExecutionOutcome::Completed)
            }
            _ => Ok(ExecutionOutcome::Completed),
        }
    }
}

fn mock_exact_sandbox_mut<'a>(
    sandboxes: &'a mut [GatewaySandbox],
    instance_id: &str,
    name: &str,
    providers: &[String],
    phase: &str,
) -> Result<&'a mut GatewaySandbox, ExecutionError> {
    let Some(index) = sandboxes
        .iter()
        .position(|sandbox| sandbox.id == instance_id)
    else {
        return Err(mock_exact_sandbox_error(instance_id, "missing"));
    };
    let sandbox = &mut sandboxes[index];
    validate_mock_sandbox(sandbox, instance_id, name, providers, phase)?;

    Ok(sandbox)
}

fn validate_mock_sandbox(
    sandbox: &GatewaySandbox,
    instance_id: &str,
    name: &str,
    providers: &[String],
    phase: &str,
) -> Result<(), ExecutionError> {
    if sandbox.id != instance_id
        || sandbox.name != name
        || sandbox.phase != phase
        || sandbox
            .attached_providers
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            != providers
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>()
    {
        return Err(mock_exact_sandbox_error(
            instance_id,
            "gateway metadata changed",
        ));
    }

    Ok(())
}

fn mock_exact_sandbox_error(instance_id: &str, detail: &str) -> ExecutionError {
    ExecutionError::Validation {
        message: format!("exact sandbox '{instance_id}' is {detail}"),
    }
}
