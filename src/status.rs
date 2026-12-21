use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    path::Path,
    path::PathBuf,
    process::{Command, Stdio},
};

use serde::{de::DeserializeOwned, Deserialize};
use sha2::{Digest as Sha256Digest, Sha256};

use crate::{
    execution::{execute_internal_command, ExecutionContext, ExecutionOutcome, PlanExecutor},
    host_state::HostStateError,
    manifest::{Digest, GuestPath, ManifestError},
    plan::{self, HostConfig, PlanCommand, VmHostConfig},
};

const MAX_VM_IDENTITY_FILE_BYTES: u64 = 4096;
const MAX_INVENTORY_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_INVENTORY_ENTRIES: usize = 250_000;

#[derive(Debug, thiserror::Error)]
pub enum StatusError {
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Plan(#[from] plan::PlanError),
    #[error(transparent)]
    HostState(#[from] HostStateError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("OpenShell command failed: {message}")]
    OpenShell { message: String },
    #[error("invalid status input: {message}")]
    Validation { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_backup_script_dereferences_hard_linked_regular_files() {
        let root = tempfile::tempdir().expect("temporary guest root");
        fs::write(root.path().join("first.rlib"), b"hard-linked").expect("first file");
        fs::hard_link(
            root.path().join("first.rlib"),
            root.path().join("second.rlib"),
        )
        .expect("hard link");

        let script = guest_backup_script(&root.path().display().to_string(), &[]);
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("backup stream");
        assert!(output.status.success(), "{output:?}");

        let mut archive = tar::Archive::new(output.stdout.as_slice());
        let entry_types = archive
            .entries()
            .expect("archive entries")
            .map(|entry| entry.expect("archive entry").header().entry_type())
            .collect::<Vec<_>>();
        assert!(entry_types.contains(&tar::EntryType::Directory));
        assert_eq!(
            entry_types
                .iter()
                .filter(|entry_type| **entry_type == tar::EntryType::Regular)
                .count(),
            2
        );
        assert!(!entry_types.contains(&tar::EntryType::Link));
    }

    #[test]
    fn guest_backup_script_captures_credential_named_files_and_directories() {
        let root = tempfile::tempdir().expect("temporary guest root");
        let root_path = root.path().join("sandbox");
        fs::create_dir_all(root_path.join(".ssh")).expect("ssh directory");
        fs::create_dir_all(root_path.join("project")).expect("project directory");
        for (path, contents) in [
            ("normal.txt", "normal"),
            ("Tokenized.txt", "not exact token"),
            ("api_key_allocation_pins.rs", "source code"),
            ("my_api_key_notes.md", "notes"),
            ("token_tree.rs", "source code"),
            ("cloud_credentials.py", "source code"),
            ("added_tokens.json", "tokenizer metadata"),
            ("minimum_tokens.md", "documentation"),
            (".ssh/id_rsa", "secret"),
            (".env", "secret"),
            ("foo-token.txt", "secret"),
            ("certificate.pem", "secret"),
            ("UPPERCASE.PEM", "secret"),
            ("public.crt", "certificate"),
            ("public.cer", "certificate"),
            ("public.der", "certificate"),
            (".ENV.PRODUCTION", "secret"),
        ] {
            fs::write(root_path.join(path), contents).expect("test file");
        }

        let script = guest_backup_script(&root_path.display().to_string(), &[]);
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("backup stream");
        assert!(output.status.success(), "{output:?}");

        let mut archive = tar::Archive::new(output.stdout.as_slice());
        let paths = archive
            .entries()
            .expect("archive entries")
            .map(|entry| {
                let entry = entry.expect("archive entry");
                entry.path().expect("archive path").to_path_buf()
            })
            .collect::<BTreeSet<_>>();
        assert!(paths.contains(Path::new("./.ssh")));
        assert!(paths.contains(Path::new("./project")));
        assert!(paths.contains(Path::new("./normal.txt")));
        assert!(paths.contains(Path::new("./Tokenized.txt")));
        assert!(paths.contains(Path::new("./api_key_allocation_pins.rs")));
        assert!(paths.contains(Path::new("./my_api_key_notes.md")));
        assert!(paths.contains(Path::new("./token_tree.rs")));
        assert!(paths.contains(Path::new("./cloud_credentials.py")));
        assert!(paths.contains(Path::new("./added_tokens.json")));
        assert!(paths.contains(Path::new("./minimum_tokens.md")));
        assert!(paths.contains(Path::new("./foo-token.txt")));
        assert!(paths.contains(Path::new("./certificate.pem")));
        assert!(paths.contains(Path::new("./UPPERCASE.PEM")));
        assert!(paths.contains(Path::new("./public.crt")));
        assert!(paths.contains(Path::new("./public.cer")));
        assert!(paths.contains(Path::new("./public.der")));
        for captured in ["./.ssh/id_rsa", "./.env", "./.ENV.PRODUCTION"] {
            assert!(paths.contains(Path::new(captured)), "{captured} missing");
        }
    }

    #[test]
    fn guest_backup_script_preserves_the_excluded_path_regression_corpus() {
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        let corpus = Path::new(&home).join("src/openshell-dev-setup/excluded.jsonl");
        let contents = match fs::read_to_string(&corpus) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => panic!("read excluded-path regression corpus: {error}"),
        };
        let root = tempfile::tempdir().expect("temporary guest root");
        let root_path = root.path().join("sandbox");
        let mut expected_paths = Vec::new();
        for line in contents.lines() {
            let record: serde_json::Value =
                serde_json::from_str(line).expect("valid regression corpus record");
            let guest_path = record["path"].as_str().expect("regression path");
            let relative = guest_path
                .strip_prefix("/sandbox/")
                .expect("regression path is rooted at /sandbox");
            let path = root_path.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create regression parent");
            }
            fs::write(&path, b"regression corpus").expect("write regression file");
            expected_paths.push(format!("./{relative}"));
        }
        assert!(!expected_paths.is_empty());

        let script = guest_backup_script(&root_path.display().to_string(), &[]);
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("backup stream");
        assert!(output.status.success(), "{output:?}");

        let mut archive = tar::Archive::new(output.stdout.as_slice());
        let paths = archive
            .entries()
            .expect("archive entries")
            .map(|entry| {
                let entry = entry.expect("archive entry");
                entry.path().expect("archive path").to_path_buf()
            })
            .collect::<BTreeSet<_>>();
        for expected_path in expected_paths {
            assert!(paths.contains(Path::new(&expected_path)));
        }
    }

    #[test]
    fn parse_guest_checksums_canonicalizes_record_order() {
        let first = format!("{:x}", Sha256::digest(b"first"));
        let second = format!("{:x}", Sha256::digest(b"second"));
        let output = format!("{first}  /sandbox/z\0{second}  /sandbox/a\0");

        let checksums = parse_guest_checksums(&output).expect("parsed checksums");

        assert_eq!(checksums[0].path, "/sandbox/a");
        assert_eq!(checksums[1].path, "/sandbox/z");
    }

    #[test]
    fn guest_checksum_stream_captures_sensitive_and_excludes_managed_paths() {
        let root = tempfile::tempdir().expect("temporary guest root");
        let root_path = root.path().join("sandbox");
        fs::create_dir_all(root_path.join(".ssh")).expect("ssh directory");
        fs::write(root_path.join("normal.txt"), "normal").expect("normal file");
        fs::write(root_path.join("Tokenized.txt"), "not exact token").expect("non-token file");
        fs::write(root_path.join("api_key_allocation_pins.rs"), "source code")
            .expect("api-key-shaped source file");
        fs::write(root_path.join("token_tree.rs"), "source code").expect("token-tree source file");
        fs::write(root_path.join("cloud_credentials.py"), "source code")
            .expect("credential source file");
        fs::write(root_path.join("added_tokens.json"), "{}").expect("tokenizer metadata");
        fs::write(root_path.join(".ssh/id_rsa"), "secret").expect("ssh key");
        fs::write(root_path.join(".env"), "secret").expect("environment file");
        fs::write(root_path.join("foo-token.txt"), "secret").expect("token file");
        fs::write(root_path.join("certificate.pem"), "secret").expect("certificate");
        fs::write(root_path.join("UPPERCASE.PEM"), "secret").expect("uppercase certificate");
        fs::write(root_path.join(".ENV.PRODUCTION"), "secret").expect("environment variant");
        let managed_path = root_path.join("managed.txt");
        fs::write(&managed_path, "managed").expect("managed file");

        let script = guest_checksum_stream_script(
            &root_path.display().to_string(),
            &[managed_path.display().to_string()],
        );
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("checksum stream");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("checksum output");
        let checksums = parse_guest_checksums(&stdout).expect("parsed checksums");
        let paths = checksums
            .iter()
            .map(|checksum| checksum.path.clone())
            .collect::<BTreeSet<_>>();

        assert_eq!(
            paths,
            BTreeSet::from([
                root_path.join("Tokenized.txt").display().to_string(),
                root_path.join("normal.txt").display().to_string(),
                root_path.join(".ssh/id_rsa").display().to_string(),
                root_path.join(".env").display().to_string(),
                root_path.join(".ENV.PRODUCTION").display().to_string(),
                root_path
                    .join("api_key_allocation_pins.rs")
                    .display()
                    .to_string(),
                root_path.join("token_tree.rs").display().to_string(),
                root_path.join("cloud_credentials.py").display().to_string(),
                root_path.join("added_tokens.json").display().to_string(),
                root_path.join("foo-token.txt").display().to_string(),
                root_path.join("certificate.pem").display().to_string(),
                root_path.join("UPPERCASE.PEM").display().to_string(),
            ])
        );
    }

    #[test]
    fn guest_streams_force_byte_order_sorting() {
        let inventory_script = guest_inventory_stream_script("/sandbox");
        let checksum_script = guest_checksum_stream_script("/sandbox", &[]);
        let backup_script = guest_backup_script("/sandbox", &[]);

        assert!(inventory_script.contains("LC_ALL=C /usr/bin/sort"));
        assert!(checksum_script.contains("LC_ALL=C /usr/bin/sort"));
        assert!(backup_script.contains("LC_ALL=C /usr/bin/sort"));
    }

    #[test]
    fn guest_inventory_stream_script_frames_and_sorts_records() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = tempfile::tempdir().expect("temporary guest root");
        let root_path = root.path().join("sandbox");
        fs::create_dir_all(root_path.join("project")).expect("project directory");
        fs::write(root_path.join("alpha.txt"), b"inventory").expect("first file");
        fs::hard_link(
            root_path.join("alpha.txt"),
            root_path.join("project/beta.txt"),
        )
        .expect("hard link");
        std::os::unix::fs::symlink("../alpha.txt", root_path.join("project/symlink"))
            .expect("symlink");

        let script = guest_inventory_stream_script(&root_path.display().to_string());
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("inventory stream");
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.ends_with(b"\0"), "{output:?}");
        let records = String::from_utf8(
            output
                .stdout
                .strip_suffix(b"\0")
                .expect("NUL terminator")
                .to_vec(),
        )
        .expect("inventory output is UTF-8")
        .split('\0')
        .map(|record| {
            record
                .split('\u{1e}')
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();

        let expected_paths = [
            root_path.clone(),
            root_path.join("alpha.txt"),
            root_path.join("project"),
            root_path.join("project/beta.txt"),
            root_path.join("project/symlink"),
        ];
        assert_eq!(records.len(), expected_paths.len(), "{records:?}");
        for (record, path) in records.iter().zip(expected_paths) {
            let metadata = fs::symlink_metadata(&path).expect("path metadata");
            let mode = metadata.permissions().mode() & 0o777;
            let expected = [
                path.display().to_string(),
                if metadata.file_type().is_symlink() {
                    "l".to_string()
                } else if metadata.is_dir() {
                    "d".to_string()
                } else {
                    "f".to_string()
                },
                metadata.len().to_string(),
                format!("{mode:o}"),
                metadata.nlink().to_string(),
                metadata.dev().to_string(),
                if metadata.file_type().is_symlink() {
                    fs::read_link(&path)
                        .expect("symlink target")
                        .display()
                        .to_string()
                } else {
                    String::new()
                },
            ];
            assert_eq!(record, &expected, "{}", path.display());
        }
    }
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
    pub phase: String,
    pub attached_providers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GatewayLookupError {
    DuplicateId {
        id: String,
    },
    DuplicateName {
        name: String,
    },
    NotFound {
        instance_id: String,
    },
    UnexpectedName {
        instance_id: String,
        expected_name: String,
        actual_name: String,
    },
}

#[doc(hidden)]
pub const OPENSHELL_NAME_MAX_BYTES: usize = 19;
/// Minimum bytes reserved for the unique suffix of an auto-generated gateway name.
pub const GATEWAY_NAME_MIN_SUFFIX_BYTES: usize = 6;

pub(crate) fn validate_gateway_summaries(
    summaries: &[GatewaySandbox],
) -> Result<(), GatewayLookupError> {
    let mut instance_ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for summary in summaries {
        if !instance_ids.insert(summary.id.as_str()) {
            return Err(GatewayLookupError::DuplicateId {
                id: summary.id.clone(),
            });
        }
        if !names.insert(summary.name.as_str()) {
            return Err(GatewayLookupError::DuplicateName {
                name: summary.name.clone(),
            });
        }
    }
    Ok(())
}

pub(crate) fn exact_gateway<'a>(
    summaries: &'a [GatewaySandbox],
    instance_id: &str,
    gateway_name: &str,
) -> Result<&'a GatewaySandbox, GatewayLookupError> {
    validate_gateway_summaries(summaries)?;
    let summary = summaries
        .iter()
        .find(|summary| summary.id == instance_id)
        .ok_or_else(|| GatewayLookupError::NotFound {
            instance_id: instance_id.to_string(),
        })?;
    if summary.name != gateway_name {
        return Err(GatewayLookupError::UnexpectedName {
            instance_id: instance_id.to_string(),
            expected_name: gateway_name.to_string(),
            actual_name: summary.name.clone(),
        });
    }
    Ok(summary)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmImageIdentity {
    pub image_reference: String,
    pub image_identity: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayProvider {
    pub id: String,
    pub name: String,
    pub provider_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestInventoryMetadata {
    pub path: String,
    pub file_type: char,
    pub size: u64,
    pub mode: u32,
    pub hard_link_count: u32,
    pub device_id: u64,
    pub link_target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestChecksum {
    pub path: String,
    pub sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestInventory {
    pub metadata: Vec<GuestInventoryMetadata>,
    pub checksums: Vec<GuestChecksum>,
}

pub trait OpenShellAdapter {
    fn cli_version(&self) -> Result<String, StatusError>;
    fn gateway_reachable(&self) -> Result<bool, StatusError>;
    fn list_sandboxes(&self) -> Result<Vec<GatewaySandbox>, StatusError>;
    fn list_sandbox_summaries(&self) -> Result<Vec<GatewaySandbox>, StatusError>;
    fn list_providers(&self) -> Result<Vec<GatewayProvider>, StatusError>;
    fn describe_provider_profile(
        &self,
        profile_id: &str,
    ) -> Result<ProviderProfileDescription, StatusError>;
    fn read_vm_image_identity(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<VmImageIdentity>, StatusError>;
    fn read_base_policy(&self, sandbox_name: &str) -> Result<String, StatusError>;
    fn read_effective_policy(&self, sandbox_name: &str) -> Result<String, StatusError>;
    fn read_guest_file_hash(
        &self,
        sandbox_name: &str,
        path: &GuestPath,
    ) -> Result<String, StatusError>;
    fn read_guest_file_mode(
        &self,
        sandbox_name: &str,
        path: &GuestPath,
    ) -> Result<String, StatusError>;
    fn read_guest_inventory_metadata(
        &self,
        instance_id: &str,
    ) -> Result<Vec<GuestInventoryMetadata>, StatusError>;
    fn read_guest_file_checksums(
        &self,
        instance_id: &str,
        paths: &[GuestPath],
        managed_exclusions: &[GuestPath],
    ) -> Result<Vec<GuestChecksum>, StatusError>;
    fn stream_guest_inventory_metadata(
        &self,
        instance_id: &str,
        writer: &mut dyn Write,
    ) -> Result<(), StatusError>;
    fn stream_guest_file_checksums(
        &self,
        instance_id: &str,
        managed_exclusions: &[GuestPath],
        writer: &mut dyn Write,
    ) -> Result<(), StatusError>;
    fn sync_guest(&self, instance_id: &str) -> Result<(), StatusError>;
    fn stop_sandbox(&self, instance_id: &str) -> Result<(), StatusError>;
    fn start_sandbox(&self, instance_id: &str) -> Result<(), StatusError>;
    fn delete_sandbox(&self, instance_id: &str) -> Result<(), StatusError>;
    fn stream_guest_backup(
        &self,
        instance_id: &str,
        managed_exclusions: &[GuestPath],
        writer: &mut dyn Write,
    ) -> Result<(), StatusError>;
    fn upload_file(
        &self,
        instance_id: &str,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<(), StatusError>;
    fn exec_guest(&self, instance_id: &str, args: &[String]) -> Result<String, StatusError>;
    fn read_tool_versions(&self, sandbox_name: &str) -> Result<String, StatusError>;
}

pub fn expected_vm_image_identity(
    openshell_version: &str,
    image_digest: &Digest,
    image_account: &str,
) -> String {
    format!(
        "sandbox-prepared-rootfs-ext4-umoci-v4:openshell-{openshell_version}:{image_account}:{:x}",
        Sha256::digest(image_digest.as_ref().as_bytes())
    )
}

#[doc(hidden)]
pub fn write_inventory_metadata(
    entry: &GuestInventoryMetadata,
    writer: &mut dyn Write,
) -> Result<(), StatusError> {
    writer.write_all(
        format!(
            "{}\u{1e}{}\u{1e}{}\u{1e}{:o}\u{1e}{}\u{1e}{}\u{1e}{}\0",
            entry.path,
            entry.file_type,
            entry.size,
            entry.mode,
            entry.hard_link_count,
            entry.device_id,
            entry.link_target
        )
        .as_bytes(),
    )?;
    writer.flush()?;

    Ok(())
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfileDescription {
    pub id: String,
    #[serde(default)]
    pub resource_version: u64,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    pub category: String,
    #[serde(default)]
    pub credentials: Vec<CredentialProfileDescription>,
    #[serde(default)]
    pub files: Vec<ProviderFileProfileDescription>,
    #[serde(default)]
    pub endpoints: Vec<EndpointProfileDescription>,
    #[serde(default)]
    pub binaries: Vec<BinaryProfileDescription>,
    #[serde(default)]
    pub inference_capable: bool,
    #[serde(default)]
    pub discovery: DiscoveryProfileDescription,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub scope: String,
}

impl ProviderProfileDescription {
    pub(crate) fn semantic_mismatch(&self, actual: &Self) -> Option<&'static str> {
        if self.id != actual.id {
            Some("id")
        } else if self.annotations != actual.annotations {
            Some("annotations")
        } else if self.display_name != actual.display_name {
            Some("display name")
        } else if self.description != actual.description {
            Some("description")
        } else if self.category != actual.category {
            Some("category")
        } else if self.credentials != actual.credentials {
            Some("credential configuration")
        } else if self.files != actual.files {
            Some("file configuration")
        } else if self.endpoints != actual.endpoints {
            Some("endpoint configuration")
        } else if self.binaries != actual.binaries {
            Some("binary allowlist")
        } else if self.inference_capable != actual.inference_capable {
            Some("inference capability")
        } else if self.discovery != actual.discovery {
            Some("discovery configuration")
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialProfileDescription {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub env_vars: Vec<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub stable_placeholder: bool,
    #[serde(default)]
    pub auth_style: String,
    #[serde(default)]
    pub header_name: String,
    #[serde(default)]
    pub query_param: String,
    #[serde(default)]
    pub refresh: Option<CredentialRefreshProfileDescription>,
    #[serde(default)]
    pub path_template: String,
    #[serde(default)]
    pub token_grant: Option<TokenGrantProfileDescription>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialRefreshProfileDescription {
    #[serde(default = "default_refresh_strategy")]
    pub strategy: String,
    #[serde(default)]
    pub token_url: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub refresh_before_seconds: i64,
    #[serde(default)]
    pub refresh_before: Option<String>,
    #[serde(default)]
    pub max_lifetime_seconds: i64,
    #[serde(default)]
    pub max_lifetime: Option<String>,
    #[serde(default)]
    pub material: Vec<CredentialRefreshMaterialProfileDescription>,
    #[serde(default)]
    pub additional_outputs: Vec<CredentialRefreshOutputProfileDescription>,
}

fn default_refresh_strategy() -> String {
    "unspecified".to_string()
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialRefreshMaterialProfileDescription {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialRefreshOutputProfileDescription {
    pub output: String,
    pub credential: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenGrantProfileDescription {
    #[serde(default = "default_token_grant_type")]
    pub grant_type: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub audience: String,
    #[serde(default)]
    pub jwt_svid_audience: String,
    #[serde(default)]
    pub client_assertion_type: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub cache_ttl_seconds: i64,
    #[serde(default)]
    pub cache_ttl: Option<String>,
    #[serde(default)]
    pub audience_overrides: Vec<TokenGrantAudienceOverrideProfileDescription>,
    #[serde(default)]
    pub subject_token: Option<TokenGrantSubjectTokenProfileDescription>,
    #[serde(default)]
    pub requested_token_type: String,
}

fn default_token_grant_type() -> String {
    "client_credentials".to_string()
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenGrantSubjectTokenProfileDescription {
    pub source: String,
    pub credential: String,
    #[serde(default)]
    pub subject_token_type: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenGrantAudienceOverrideProfileDescription {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u32,
    #[serde(default)]
    pub path: String,
    pub audience: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderFileProfileDescription {
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub env_var: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EndpointProfileDescription {
    pub host: String,
    #[serde(default)]
    pub port: u32,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub tls: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub enforcement: String,
    #[serde(default)]
    pub rules: Option<Vec<L7RuleProfileDescription>>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u32>,
    #[serde(default)]
    pub deny_rules: Option<Vec<L7DenyRuleProfileDescription>>,
    #[serde(default)]
    pub allow_encoded_slash: bool,
    #[serde(default)]
    pub websocket_credential_rewrite: bool,
    #[serde(default)]
    pub request_body_credential_rewrite: bool,
    #[serde(default)]
    pub allow_uninspected_credentials: bool,
    #[serde(default)]
    pub persisted_queries: String,
    #[serde(default)]
    pub graphql_persisted_queries: BTreeMap<String, GraphqlOperationProfileDescription>,
    #[serde(default)]
    pub graphql_max_body_bytes: u32,
    #[serde(default)]
    pub json_rpc_max_body_bytes: u32,
    #[serde(default)]
    pub mcp: Option<serde_json::Value>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub credential_signing: String,
    #[serde(default)]
    pub signing_service: String,
    #[serde(default)]
    pub signing_region: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryProfileDescription {
    #[serde(default)]
    pub credentials: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct L7RuleProfileDescription {
    #[serde(default)]
    pub allow: Option<L7AllowProfileDescription>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct L7AllowProfileDescription {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub query: BTreeMap<String, QueryMatcherProfileDescription>,
    #[serde(default)]
    pub operation_type: String,
    #[serde(default)]
    pub operation_name: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, QueryMatcherProfileDescription>,
    #[serde(default)]
    pub tool: Option<QueryMatcherProfileDescription>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct L7DenyRuleProfileDescription {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub query: BTreeMap<String, QueryMatcherProfileDescription>,
    #[serde(default)]
    pub operation_type: String,
    #[serde(default)]
    pub operation_name: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, QueryMatcherProfileDescription>,
    #[serde(default)]
    pub tool: Option<QueryMatcherProfileDescription>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryMatcherProfileDescription {
    pub glob: String,
    pub any: Vec<String>,
}

impl<'de> Deserialize<'de> for QueryMatcherProfileDescription {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum QueryMatcherInput {
            Glob(String),
            Matcher {
                #[serde(default)]
                glob: String,
                #[serde(default)]
                any: Vec<String>,
            },
        }

        match QueryMatcherInput::deserialize(deserializer)? {
            QueryMatcherInput::Glob(glob) => Ok(Self {
                glob,
                any: Vec::new(),
            }),
            QueryMatcherInput::Matcher { glob, any } => Ok(Self { glob, any }),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GraphqlOperationProfileDescription {
    #[serde(default)]
    pub operation_type: String,
    #[serde(default)]
    pub operation_name: String,
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryProfileDescription {
    pub path: String,
}

impl<'de> Deserialize<'de> for BinaryProfileDescription {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum BinaryInput {
            Path(String),
            Object { path: String },
        }

        match BinaryInput::deserialize(deserializer)? {
            BinaryInput::Path(path) => Ok(Self { path }),
            BinaryInput::Object { path } => Ok(Self { path }),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RealOpenShell {
    executable: String,
    vm: Option<VmHostConfig>,
    root: PathBuf,
}

impl RealOpenShell {
    fn require_ready_exact(&self, instance_id: &str) -> Result<(String, String), StatusError> {
        let summaries = self.read_sandbox_summaries()?;
        let matching = summaries
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let sandbox = matching[0];
        if sandbox.phase != "Ready" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                sandbox.phase
            ));
        }

        Ok((sandbox.name.clone(), sandbox.phase.clone()))
    }

    fn recheck_ready(&self, instance_id: &str, name: &str, phase: &str) -> Result<(), StatusError> {
        let summaries = self.read_sandbox_summaries()?;
        let matching = summaries
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            return invalid(format!(
                "gateway identity for '{instance_id}' changed during the restore stream"
            ));
        }
        if matching[0].name != name || matching[0].phase != phase {
            return invalid(format!(
                "sandbox '{instance_id}' changed name or phase during the restore stream"
            ));
        }

        Ok(())
    }
    pub fn new(executable: impl Into<String>) -> Self {
        Self::with_vm(
            executable,
            Some(VmHostConfig {
                state_dir: PathBuf::from("/opt/homebrew/var/openshell/vm-driver"),
                image_account: "image-account".to_string(),
            }),
        )
    }

    pub fn with_vm(executable: impl Into<String>, vm: Option<VmHostConfig>) -> Self {
        let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::with_vm_and_root(executable, vm, root)
    }

    pub fn with_vm_and_root(
        executable: impl Into<String>,
        vm: Option<VmHostConfig>,
        root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            executable: executable.into(),
            vm,
            root: root.into(),
        }
    }

    fn run(&self, args: &[String]) -> Result<String, StatusError> {
        self.run_with_cwd(&self.root, args)
    }

    fn run_with_cwd(&self, cwd: &Path, args: &[String]) -> Result<String, StatusError> {
        let output = Command::new(&self.executable)
            .args(args)
            .current_dir(cwd)
            .output()
            .map_err(|error| StatusError::OpenShell {
                message: format!("failed to start '{}': {error}", self.executable),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(StatusError::OpenShell {
                message: format!(
                    "'{} {}' failed with status {}: {}",
                    self.executable,
                    args.join(" "),
                    output.status.code().unwrap_or(-1),
                    if stderr.is_empty() {
                        "no stderr".to_string()
                    } else {
                        stderr
                    }
                ),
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

    fn run_planned_command_in(&self, cwd: &Path, argv: &[String]) -> Result<String, StatusError> {
        if argv.first().map(String::as_str) != Some("openshell") {
            return invalid("planned external command must begin with 'openshell'");
        }
        self.run_with_cwd(cwd, &argv[1..])
    }

    fn require_exact_sandbox(
        &self,
        instance_id: &str,
        name: &str,
        providers: &[String],
        expected_phases: &[&str],
    ) -> Result<GatewaySandbox, StatusError> {
        let sandboxes = self.list_sandboxes()?;
        let matches = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }

        let sandbox = matches[0];
        let actual_providers = sandbox
            .attached_providers
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let expected_providers = providers
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if sandbox.name != name
            || !expected_phases.contains(&sandbox.phase.as_str())
            || actual_providers != expected_providers
        {
            return invalid(format!(
                "sandbox '{instance_id}' changed name, phase, or provider set before the planned command (expected phase one of {{{}}}, found '{}')",
                expected_phases.join(", "),
                sandbox.phase
            ));
        }

        Ok(sandbox.clone())
    }

    fn execute_exact_id_command(
        &self,
        command: &PlanCommand,
        instance_id: &str,
        name: &str,
        providers: &[String],
        expected_phase_before: &str,
        expected_phase_after: Option<&str>,
        cwd: &Path,
    ) -> Result<ExecutionOutcome, crate::execution::ExecutionError> {
        self.require_exact_sandbox(instance_id, name, providers, &[expected_phase_before])
            .map_err(|error| crate::execution::ExecutionError::Validation {
                message: error.to_string(),
            })?;
        let argv = command
            .argv()
            .ok_or_else(|| crate::execution::ExecutionError::Validation {
                message: "deletion command has no argv".to_string(),
            })?;
        self.run_planned_command_in(cwd, &argv).map_err(|error| {
            crate::execution::ExecutionError::Validation {
                message: error.to_string(),
            }
        })?;

        match expected_phase_after {
            Some(phase) => {
                self.require_exact_sandbox(instance_id, name, providers, &[phase])
                    .map_err(|error| crate::execution::ExecutionError::Validation {
                        message: error.to_string(),
                    })?;
            }
            None => {
                let sandboxes = self.list_sandboxes().map_err(|error| {
                    crate::execution::ExecutionError::Validation {
                        message: error.to_string(),
                    }
                })?;
                if sandboxes.iter().any(|sandbox| sandbox.id == instance_id) {
                    return Err(crate::execution::ExecutionError::Validation {
                        message: format!("sandbox '{instance_id}' still exists after deletion"),
                    });
                }
            }
        }

        Ok(ExecutionOutcome::Completed)
    }

    fn read_policy_payload(&self, args: Vec<String>, label: &str) -> Result<String, StatusError> {
        let output = self.run(&args)?;
        let response: PolicyGetJson =
            serde_json::from_str(&output).map_err(|error| StatusError::OpenShell {
                message: format!("'{label}' returned invalid JSON: {error}"),
            })?;
        if !response.policy.is_object() {
            return invalid(format!("'{label}' returned no policy object"));
        }

        serde_yaml::to_string(&response.policy).map_err(|error| StatusError::OpenShell {
            message: format!(
                "'{label}' returned a policy that cannot be rendered as YAML: {error}"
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

    fn read_sandbox_summaries(&self) -> Result<Vec<GatewaySandbox>, StatusError> {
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

            sandboxes.push(GatewaySandbox {
                id: sandbox.id,
                name: sandbox.name,
                phase: sandbox.phase,
                attached_providers: Vec::new(),
            });
        }

        Ok(sandboxes)
    }

    fn run_guest_command_for_exact_id(
        &self,
        instance_id: &str,
        guest_args: Vec<String>,
    ) -> Result<String, StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot inventory an unsafe sandbox instance ID");
        }

        let before = self.read_sandbox_summaries()?;
        let matching_before = before
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching_before.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let sandbox = matching_before[0];
        if sandbox.phase != "Ready" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                sandbox.phase
            ));
        }

        let name = sandbox.name.clone();
        let mut args = vec![
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            name.clone(),
            "--no-tty".to_string(),
            "--no-login-shell".to_string(),
            "--".to_string(),
        ];
        args.extend(guest_args);
        let output = self.run(&args)?;

        let after = self.read_sandbox_summaries()?;
        let matching_after = after
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching_after.len() != 1 {
            return invalid(format!(
                "gateway identity for '{instance_id}' changed during the guest command"
            ));
        }
        let after_sandbox = matching_after[0];
        if after_sandbox.name != name || after_sandbox.phase != sandbox.phase {
            return invalid(format!(
                "sandbox '{instance_id}' changed name or phase during the guest command"
            ));
        }

        Ok(output)
    }

    fn run_guest_stream_for_exact_id(
        &self,
        instance_id: &str,
        guest_args: Vec<String>,
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot stream from an unsafe sandbox instance ID");
        }

        let before = self.read_sandbox_summaries()?;
        let matching_before = before
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching_before.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let sandbox = matching_before[0];
        if sandbox.phase != "Ready" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                sandbox.phase
            ));
        }

        let name = sandbox.name.clone();
        let mut args = vec![
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            name.clone(),
            "--no-tty".to_string(),
            "--no-login-shell".to_string(),
            "--".to_string(),
        ];
        args.extend(guest_args);
        let mut child = Command::new(&self.executable)
            .args(&args)
            .current_dir(&self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| StatusError::OpenShell {
                message: format!("failed to start '{}': {error}", self.executable),
            })?;
        let mut stderr = child.stderr.take().ok_or_else(|| StatusError::OpenShell {
            message: "OpenShell did not provide a stderr pipe".to_string(),
        })?;
        let stderr_thread = std::thread::spawn(move || {
            let mut message = String::new();
            let _ = stderr.read_to_string(&mut message);
            message
        });
        let mut stdout = child.stdout.take().ok_or_else(|| StatusError::OpenShell {
            message: "OpenShell did not provide a stdout pipe".to_string(),
        })?;
        if let Err(error) = std::io::copy(&mut stdout, writer) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        let status = child.wait()?;
        let stderr = stderr_thread.join().map_err(|_| StatusError::OpenShell {
            message: "OpenShell stderr reader failed".to_string(),
        })?;
        if !status.success() {
            return Err(StatusError::OpenShell {
                message: format!(
                    "'{} sandbox exec' stream failed with status {}: {}",
                    self.executable,
                    status.code().unwrap_or(-1),
                    if stderr.trim().is_empty() {
                        "no stderr".to_string()
                    } else {
                        stderr.trim().to_string()
                    }
                ),
            });
        }

        let after = self.read_sandbox_summaries()?;
        let matching_after = after
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching_after.len() != 1 {
            return invalid(format!(
                "gateway identity for '{instance_id}' changed during the guest stream"
            ));
        }
        let after_sandbox = matching_after[0];
        if after_sandbox.name != name || after_sandbox.phase != sandbox.phase {
            return invalid(format!(
                "sandbox '{instance_id}' changed name or phase during the guest stream"
            ));
        }

        Ok(())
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
    phase: String,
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
        let parsed_sandboxes = self.read_sandbox_summaries()?;
        let mut sandboxes = Vec::new();

        for sandbox in parsed_sandboxes {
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
                phase: sandbox.phase,
                attached_providers,
            });
        }

        Ok(sandboxes)
    }

    fn list_sandbox_summaries(&self) -> Result<Vec<GatewaySandbox>, StatusError> {
        self.read_sandbox_summaries()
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

    fn describe_provider_profile(
        &self,
        profile_id: &str,
    ) -> Result<ProviderProfileDescription, StatusError> {
        let args = vec![
            "profile".to_string(),
            "describe".to_string(),
            profile_id.to_string(),
            "-o".to_string(),
            "json".to_string(),
            "--workspace".to_string(),
            "default".to_string(),
            "--color".to_string(),
            "never".to_string(),
        ];
        let output = self.run(&args)?;
        let profile: ProviderProfileDescription =
            serde_json::from_str(&output).map_err(|error| StatusError::OpenShell {
                message: format!(
                    "'{} {}' returned invalid JSON: {error}",
                    self.executable,
                    args.join(" ")
                ),
            })?;
        if profile.id != profile_id {
            return invalid(format!(
                "OpenShell returned profile '{}' when profile '{}' was requested",
                profile.id, profile_id
            ));
        }

        Ok(profile)
    }

    fn read_vm_image_identity(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<VmImageIdentity>, StatusError> {
        if !is_safe_sandbox_id(sandbox_id) {
            return invalid("OpenShell returned an unsafe sandbox ID");
        }

        let Some(vm) = &self.vm else {
            return Ok(None);
        };
        let sandbox_directory = vm.state_dir.join("sandboxes").join(sandbox_id);
        let image_reference = read_vm_identity_file(&sandbox_directory.join("image-reference"))?;
        let image_identity = read_vm_identity_file(&sandbox_directory.join("image-identity"))?;

        Ok(match (image_reference, image_identity) {
            (Some(image_reference), Some(image_identity)) => Some(VmImageIdentity {
                image_reference,
                image_identity,
            }),
            _ => None,
        })
    }

    fn read_base_policy(&self, sandbox_name: &str) -> Result<String, StatusError> {
        self.read_policy_payload(
            vec![
                "policy".to_string(),
                "get".to_string(),
                sandbox_name.to_string(),
                "--base".to_string(),
                "--workspace".to_string(),
                "default".to_string(),
                "-o".to_string(),
                "json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ],
            "policy get --base",
        )
    }

    fn read_effective_policy(&self, sandbox_name: &str) -> Result<String, StatusError> {
        self.read_policy_payload(
            vec![
                "policy".to_string(),
                "get".to_string(),
                sandbox_name.to_string(),
                "--full".to_string(),
                "--workspace".to_string(),
                "default".to_string(),
                "-o".to_string(),
                "json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ],
            "policy get --full",
        )
    }

    fn read_guest_file_hash(
        &self,
        sandbox_name: &str,
        path: &GuestPath,
    ) -> Result<String, StatusError> {
        self.run(&[
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            sandbox_name.to_string(),
            "--".to_string(),
            "sha256sum".to_string(),
            path.as_ref().to_string(),
        ])
    }

    fn read_guest_file_mode(
        &self,
        sandbox_name: &str,
        path: &GuestPath,
    ) -> Result<String, StatusError> {
        self.run(&[
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            sandbox_name.to_string(),
            "--".to_string(),
            "stat".to_string(),
            "-c".to_string(),
            "%a".to_string(),
            path.as_ref().to_string(),
        ])
    }

    fn read_guest_inventory_metadata(
        &self,
        instance_id: &str,
    ) -> Result<Vec<GuestInventoryMetadata>, StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot inventory an unsafe sandbox instance ID");
        }

        let output = self.run_guest_command_for_exact_id(
            instance_id,
            vec![
                "/usr/bin/find".to_string(),
                "/sandbox".to_string(),
                "-xdev".to_string(),
                "-printf".to_string(),
                "%y\\0%s\\0%m\\0%n\\0%D\\0%p\\0%l\\0".to_string(),
            ],
        )?;

        parse_inventory_metadata(&output)
    }

    fn read_guest_file_checksums(
        &self,
        instance_id: &str,
        paths: &[GuestPath],
        managed_exclusions: &[GuestPath],
    ) -> Result<Vec<GuestChecksum>, StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot checksum an unsafe sandbox instance ID");
        }
        if paths.is_empty() {
            return Ok(Vec::new());
        }

        let script = guest_checksum_script(
            "/sandbox",
            &managed_exclusions
                .iter()
                .map(|path| path.as_ref().to_string())
                .collect::<Vec<_>>(),
        );
        let output = self.run_guest_command_for_exact_id(
            instance_id,
            vec!["/bin/sh".to_string(), "-c".to_string(), script],
        )?;

        parse_guest_checksums(&output)
    }

    fn stream_guest_inventory_metadata(
        &self,
        instance_id: &str,
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        let script = guest_inventory_stream_script("/sandbox");
        self.run_guest_stream_for_exact_id(
            instance_id,
            vec!["/bin/sh".to_string(), "-c".to_string(), script],
            writer,
        )
    }

    fn stream_guest_file_checksums(
        &self,
        instance_id: &str,
        managed_exclusions: &[GuestPath],
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        let script = guest_checksum_stream_script(
            "/sandbox",
            &managed_exclusions
                .iter()
                .map(|path| path.as_ref().to_string())
                .collect::<Vec<_>>(),
        );
        self.run_guest_stream_for_exact_id(
            instance_id,
            vec!["/bin/sh".to_string(), "-c".to_string(), script],
            writer,
        )
    }

    fn sync_guest(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot sync an unsafe sandbox instance ID");
        }

        self.run_guest_command_for_exact_id(instance_id, vec!["sync".to_string()])?;
        Ok(())
    }

    fn stop_sandbox(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot stop an unsafe sandbox instance ID");
        }
        let sandboxes = self.list_sandboxes()?;
        let matches = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let name = matches[0].name.clone();
        let providers = matches[0].attached_providers.clone();
        self.require_exact_sandbox(instance_id, &name, &providers, &["Ready", "Error"])?;
        self.run(&["sandbox".to_string(), "stop".to_string(), name.clone()])?;
        self.require_exact_sandbox(instance_id, &name, &providers, &["Stopped"])?;
        Ok(())
    }

    fn start_sandbox(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot start an unsafe sandbox instance ID");
        }
        let sandboxes = self.list_sandboxes()?;
        let matches = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let name = matches[0].name.clone();
        let providers = matches[0].attached_providers.clone();
        self.require_exact_sandbox(instance_id, &name, &providers, &["Stopped", "Error"])?;
        self.run(&["sandbox".to_string(), "start".to_string(), name.clone()])?;
        self.require_exact_sandbox(instance_id, &name, &providers, &["Ready"])?;
        Ok(())
    }

    fn delete_sandbox(&self, instance_id: &str) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot delete an unsafe sandbox instance ID");
        }
        let sandboxes = self.list_sandboxes()?;
        let matches = sandboxes
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let name = matches[0].name.clone();
        let providers = matches[0].attached_providers.clone();
        self.require_exact_sandbox(instance_id, &name, &providers, &["Stopped"])?;
        self.run(&["sandbox".to_string(), "delete".to_string(), name])?;
        let after = self.read_sandbox_summaries()?;
        if after.iter().any(|sandbox| sandbox.id == instance_id) {
            return invalid(format!(
                "sandbox '{instance_id}' still exists after deletion"
            ));
        }
        Ok(())
    }

    fn stream_guest_backup(
        &self,
        instance_id: &str,
        managed_exclusions: &[GuestPath],
        writer: &mut dyn Write,
    ) -> Result<(), StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot back up an unsafe sandbox instance ID");
        }

        let before = self.read_sandbox_summaries()?;
        let matching_before = before
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching_before.len() != 1 {
            return invalid(format!(
                "gateway does not report exactly one sandbox with ID '{instance_id}'"
            ));
        }
        let sandbox = matching_before[0];
        if sandbox.phase != "Ready" {
            return invalid(format!(
                "sandbox '{instance_id}' has unsupported phase '{}'",
                sandbox.phase
            ));
        }

        let name = sandbox.name.clone();
        let script = guest_backup_script(
            "/sandbox",
            &managed_exclusions
                .iter()
                .map(|path| path.as_ref().to_string())
                .collect::<Vec<_>>(),
        );
        let mut child = Command::new(&self.executable)
            .args([
                "sandbox",
                "exec",
                "-n",
                name.as_str(),
                "--no-tty",
                "--no-login-shell",
                "--",
                "/bin/sh",
                "-c",
                script.as_str(),
            ])
            .current_dir(&self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| StatusError::OpenShell {
                message: format!("failed to start '{}': {error}", self.executable),
            })?;

        let mut stderr = child.stderr.take().ok_or_else(|| StatusError::OpenShell {
            message: "OpenShell did not provide a stderr pipe".to_string(),
        })?;
        let stderr_thread = std::thread::spawn(move || {
            let mut message = String::new();
            let _ = stderr.read_to_string(&mut message);
            message
        });
        let mut stdout = child.stdout.take().ok_or_else(|| StatusError::OpenShell {
            message: "OpenShell did not provide a stdout pipe".to_string(),
        })?;
        if let Err(error) = std::io::copy(&mut stdout, writer) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        let status = child.wait()?;
        let stderr = stderr_thread.join().map_err(|_| StatusError::OpenShell {
            message: "OpenShell stderr reader failed".to_string(),
        })?;
        if !status.success() {
            return Err(StatusError::OpenShell {
                message: format!(
                    "'{} sandbox exec' backup stream failed with status {}: {}",
                    self.executable,
                    status.code().unwrap_or(-1),
                    if stderr.trim().is_empty() {
                        "no stderr".to_string()
                    } else {
                        stderr.trim().to_string()
                    }
                ),
            });
        }

        let after = self.read_sandbox_summaries()?;
        let matching_after = after
            .iter()
            .filter(|sandbox| sandbox.id == instance_id)
            .collect::<Vec<_>>();
        if matching_after.len() != 1 {
            return invalid(format!(
                "gateway identity for '{instance_id}' changed during the backup stream"
            ));
        }
        let after_sandbox = matching_after[0];
        if after_sandbox.name != name || after_sandbox.phase != sandbox.phase {
            return invalid(format!(
                "sandbox '{instance_id}' changed name or phase during the backup stream"
            ));
        }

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
        if remote_path.is_empty()
            || !remote_path.starts_with('/')
            || remote_path.contains('\0')
            || remote_path.split('/').any(|component| component == "..")
        {
            return invalid(format!("unsafe upload destination '{remote_path}'"));
        }
        let (name, phase) = self.require_ready_exact(instance_id)?;
        let local = local_path.to_str().ok_or_else(|| StatusError::Validation {
            message: "restore upload source path is not valid UTF-8".to_string(),
        })?;
        let output = Command::new(&self.executable)
            .args(["sandbox", "upload", name.as_str(), local, remote_path])
            .current_dir(&self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| StatusError::OpenShell {
                message: format!("failed to start '{}': {error}", self.executable),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(StatusError::OpenShell {
                message: format!(
                    "'{} sandbox upload' failed with status {}: {}",
                    self.executable,
                    output.status.code().unwrap_or(-1),
                    if stderr.is_empty() {
                        "no stderr".to_string()
                    } else {
                        stderr
                    }
                ),
            });
        }
        self.recheck_ready(instance_id, &name, &phase)
    }

    fn exec_guest(&self, instance_id: &str, args: &[String]) -> Result<String, StatusError> {
        if !is_safe_sandbox_id(instance_id) {
            return invalid("cannot exec an unsafe sandbox instance ID");
        }
        let (name, phase) = self.require_ready_exact(instance_id)?;
        let argv = vec![
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            name.clone(),
            "--no-tty".to_string(),
            "--no-login-shell".to_string(),
            "--".to_string(),
        ]
        .into_iter()
        .chain(args.iter().cloned())
        .collect::<Vec<_>>();
        let output = Command::new(&self.executable)
            .args(&argv)
            .current_dir(&self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| StatusError::OpenShell {
                message: format!("failed to start '{}': {error}", self.executable),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(StatusError::OpenShell {
                message: format!(
                    "'{} sandbox exec {}' failed with status {}: {}",
                    self.executable,
                    args.join(" "),
                    output.status.code().unwrap_or(-1),
                    if stderr.is_empty() {
                        "no stderr".to_string()
                    } else {
                        stderr
                    }
                ),
            });
        }
        self.recheck_ready(instance_id, &name, &phase)?;

        String::from_utf8(output.stdout).map_err(|_| StatusError::OpenShell {
            message: format!(
                "'{} sandbox exec {}' returned non-UTF-8 output",
                self.executable,
                args.join(" ")
            ),
        })
    }

    fn read_tool_versions(&self, sandbox_name: &str) -> Result<String, StatusError> {
        self.run(&[
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            sandbox_name.to_string(),
            "--".to_string(),
            "/usr/local/bin/mise".to_string(),
            "ls".to_string(),
            "--json".to_string(),
        ])
    }
}

fn parse_inventory_metadata(output: &str) -> Result<Vec<GuestInventoryMetadata>, StatusError> {
    if output.len() > MAX_INVENTORY_OUTPUT_BYTES {
        return invalid(format!(
            "guest inventory output exceeds {} bytes",
            MAX_INVENTORY_OUTPUT_BYTES
        ));
    }
    if !output.ends_with('\0') {
        return invalid("guest inventory metadata output is not NUL-terminated");
    }

    let mut fields = output.split('\0').collect::<Vec<_>>();
    if fields.pop() != Some("") {
        return invalid("guest inventory metadata output is malformed");
    }
    let field_count = fields.len();
    if field_count % 7 != 0 {
        return invalid(format!(
            "guest inventory metadata has an invalid record count: {field_count} fields (remainder {}), output length {} bytes",
            field_count % 7,
            output.len()
        ));
    }
    let record_count = field_count / 7;
    if record_count > MAX_INVENTORY_ENTRIES {
        return invalid(format!(
            "guest inventory metadata exceeds {MAX_INVENTORY_ENTRIES} entries: {record_count} entries, output length {} bytes",
            output.len()
        ));
    }

    let mut metadata = Vec::new();
    for record in fields.chunks(7) {
        let [file_type, size, mode, hard_link_count, device_id, path, link_target] = record else {
            return invalid("guest inventory metadata record is incomplete");
        };
        let mut file_type_characters = file_type.chars();
        let file_type = file_type_characters
            .next()
            .ok_or_else(|| StatusError::Validation {
                message: "guest inventory file type is empty".to_string(),
            })?;
        if file_type_characters.next().is_some() {
            return invalid("guest inventory file type is not one character");
        }
        let size = size
            .parse::<u64>()
            .map_err(|error| StatusError::Validation {
                message: format!("guest inventory size is invalid: {error}"),
            })?;
        let mode = u32::from_str_radix(mode, 8).map_err(|error| StatusError::Validation {
            message: format!("guest inventory mode is invalid: {error}"),
        })?;
        let hard_link_count =
            hard_link_count
                .parse::<u32>()
                .map_err(|error| StatusError::Validation {
                    message: format!("guest inventory hard-link count is invalid: {error}"),
                })?;
        let device_id = device_id
            .parse::<u64>()
            .map_err(|error| StatusError::Validation {
                message: format!("guest inventory device ID is invalid: {error}"),
            })?;

        if path.is_empty() {
            return invalid("guest inventory path is empty");
        }
        metadata.push(GuestInventoryMetadata {
            path: path.to_string(),
            file_type,
            size,
            mode,
            hard_link_count,
            device_id,
            link_target: link_target.to_string(),
        });
    }

    Ok(metadata)
}

fn guest_checksum_script(root: &str, managed_exclusions: &[String]) -> String {
    let quoted_root = shell_single_quote(root);
    if managed_exclusions.is_empty() {
        format!(
            "/usr/bin/find {quoted_root} -xdev -type f -print0 | /usr/bin/xargs -0 -r /usr/bin/sha256sum --zero"
        )
    } else {
        let exclusions = guest_find_exclusions(managed_exclusions);
        format!(
            "/usr/bin/find {quoted_root} -xdev -type f -regextype posix-extended ! \\( {} \\) -print0 | /usr/bin/xargs -0 -r /usr/bin/sha256sum --zero",
            exclusions.join(" -o ")
        )
    }
}

fn guest_inventory_stream_script(root: &str) -> String {
    let quoted_root = shell_single_quote(root);

    format!(
        "/usr/bin/find {quoted_root} -xdev -printf '%p\\036%y\\036%s\\036%m\\036%n\\036%D\\036%l\\0' | LC_ALL=C /usr/bin/sort -z -S 64M"
    )
}

fn guest_checksum_stream_script(root: &str, managed_exclusions: &[String]) -> String {
    let quoted_root = shell_single_quote(root);
    if managed_exclusions.is_empty() {
        format!(
            "/usr/bin/find {quoted_root} -xdev -type f -print0 | LC_ALL=C /usr/bin/sort -z -S 64M | /usr/bin/xargs -0 -r /usr/bin/sha256sum --zero"
        )
    } else {
        let exclusions = guest_find_exclusions(managed_exclusions);
        format!(
            "/usr/bin/find {quoted_root} -xdev -type f -regextype posix-extended ! \\( {} \\) -print0 | LC_ALL=C /usr/bin/sort -z -S 64M | /usr/bin/xargs -0 -r /usr/bin/sha256sum --zero",
            exclusions.join(" -o ")
        )
    }
}

fn guest_backup_script(root: &str, managed_exclusions: &[String]) -> String {
    let quoted_root = shell_single_quote(root);
    let managed_exclusions = managed_exclusions
        .iter()
        .map(|path| {
            path.strip_prefix("/sandbox/")
                .map(|relative| format!("./{relative}"))
                .unwrap_or_else(|| path.clone())
        })
        .collect::<Vec<_>>();
    if managed_exclusions.is_empty() {
        format!(
            "cd {quoted_root} && /usr/bin/find . -xdev \\( -type d -o -type f \\) -print0 | LC_ALL=C /usr/bin/sort -z -S 64M | /usr/bin/tar --create --hard-dereference --null --no-recursion --files-from=- --format=posix --file=-"
        )
    } else {
        let exclusions = guest_find_exclusions(&managed_exclusions);
        format!(
            "cd {quoted_root} && /usr/bin/find . -xdev -regextype posix-extended \\( -type d -o \\( -type f ! \\( {} \\) \\) \\) -print0 | LC_ALL=C /usr/bin/sort -z -S 64M | /usr/bin/tar --create --hard-dereference --null --no-recursion --files-from=- --format=posix --file=-",
            exclusions.join(" -o ")
        )
    }
}

fn guest_find_exclusions(managed_exclusions: &[String]) -> Vec<String> {
    let mut exclusions = Vec::new();
    for path in managed_exclusions {
        exclusions.push(format!("-path {}", shell_single_quote(path)));
    }

    exclusions
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn parse_guest_checksums(output: &str) -> Result<Vec<GuestChecksum>, StatusError> {
    if output.len() > MAX_INVENTORY_OUTPUT_BYTES {
        return invalid(format!(
            "guest checksum output exceeds {} bytes",
            MAX_INVENTORY_OUTPUT_BYTES
        ));
    }
    if !output.ends_with('\0') {
        return invalid("guest checksum output is not NUL-terminated");
    }

    let mut records = output.split('\0').collect::<Vec<_>>();
    if records.pop() != Some("") {
        return invalid("guest checksum output is malformed");
    }
    if records.len() > MAX_INVENTORY_ENTRIES {
        return invalid("guest checksum output has too many records");
    }

    let mut checksums = Vec::new();
    for record in records {
        let Some((digest, path)) = record.split_once("  ") else {
            return invalid("guest checksum record is malformed");
        };
        let sha256 = Digest::try_from(format!("sha256:{digest}"))?;
        if path.is_empty() {
            return invalid("guest checksum path is empty");
        }
        checksums.push(GuestChecksum {
            path: path.to_string(),
            sha256,
        });
    }
    checksums.sort_by(|left, right| left.path.cmp(&right.path));

    Ok(checksums)
}

#[derive(Deserialize)]
struct SandboxCreateOutput {
    id: String,
}

#[derive(Deserialize)]
struct PolicyGetJson {
    policy: serde_json::Value,
}

impl PlanExecutor for RealOpenShell {
    fn execute(
        &self,
        command: &PlanCommand,
        context: ExecutionContext<'_>,
    ) -> Result<ExecutionOutcome, crate::execution::ExecutionError> {
        match command {
            PlanCommand::RenderProviderProfile { .. }
            | PlanCommand::RenderGuestEnvironment { .. } => {
                execute_internal_command(command, context)
            }
            PlanCommand::SandboxCreate { .. } => {
                let argv =
                    command
                        .argv()
                        .ok_or_else(|| crate::execution::ExecutionError::Validation {
                            message: "sandbox-create command has no argv".to_string(),
                        })?;
                let output = self
                    .run_planned_command_in(context.repository_root, &argv)
                    .map_err(|error| crate::execution::ExecutionError::Validation {
                        message: error.to_string(),
                    })?;
                let parsed: SandboxCreateOutput =
                    serde_json::from_str(output.trim()).map_err(|error| {
                        crate::execution::ExecutionError::Validation {
                            message: format!(
                                "'{} {}' returned invalid sandbox-create JSON: {error}",
                                self.executable,
                                argv[1..].join(" ")
                            ),
                        }
                    })?;
                if !is_safe_sandbox_id(&parsed.id) {
                    return Err(crate::execution::ExecutionError::Validation {
                        message: "sandbox-create returned an unsafe sandbox ID".to_string(),
                    });
                }

                Ok(ExecutionOutcome::SandboxCreated {
                    instance_id: parsed.id,
                })
            }
            PlanCommand::SandboxSync {
                instance_id,
                name,
                providers,
            } => self.execute_exact_id_command(
                command,
                instance_id,
                name,
                providers,
                "Ready",
                Some("Ready"),
                context.repository_root,
            ),
            command => {
                let argv =
                    command
                        .argv()
                        .ok_or_else(|| crate::execution::ExecutionError::Validation {
                            message: format!("external command {command:?} has no argv"),
                        })?;
                self.run_planned_command_in(context.repository_root, &argv)
                    .map_err(|error| crate::execution::ExecutionError::Validation {
                        message: error.to_string(),
                    })?;
                Ok(ExecutionOutcome::Completed)
            }
        }
    }
}

pub(crate) fn is_safe_sandbox_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn read_vm_identity_file(path: &Path) -> Result<Option<String>, StatusError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return invalid(format!(
                "VM image identity file '{}' cannot be inspected: {error}",
                path.display()
            ));
        }
    };

    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return invalid(format!(
            "VM image identity file '{}' must be a regular file",
            path.display()
        ));
    }
    if metadata.len() > MAX_VM_IDENTITY_FILE_BYTES {
        return invalid(format!(
            "VM image identity file '{}' exceeds {} bytes",
            path.display(),
            MAX_VM_IDENTITY_FILE_BYTES
        ));
    }

    let bytes = fs::read(path).map_err(|error| StatusError::Validation {
        message: format!(
            "VM image identity file '{}' cannot be read: {error}",
            path.display()
        ),
    })?;
    let text = String::from_utf8(bytes).map_err(|_| StatusError::Validation {
        message: format!(
            "VM image identity file '{}' is not valid UTF-8",
            path.display()
        ),
    })?;
    let mut value = text.as_str();
    if let Some(without_newline) = value.strip_suffix('\n') {
        value = without_newline;
    }
    if let Some(without_carriage_return) = value.strip_suffix('\r') {
        value = without_carriage_return;
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return invalid(format!(
            "VM image identity file '{}' contains control characters",
            path.display()
        ));
    }
    if value.is_empty() {
        return invalid(format!(
            "VM image identity file '{}' is empty",
            path.display()
        ));
    }

    Ok(Some(value.to_string()))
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
    Mismatch,
    Missing,
}

#[doc(hidden)]
pub fn rendered_provider_profile(
    repository_root: &Path,
    template: &crate::catalog::SandboxTemplate,
    provider: &crate::manifest::Provider,
    host_config: &HostConfig,
) -> Result<ProviderProfileDescription, StatusError> {
    let profile_path = provider
        .source
        .as_ref()
        .trim_start_matches("repo://")
        .to_string();
    let mut rendered =
        std::fs::read_to_string(repository_root.join(profile_path)).map_err(|error| {
            StatusError::Validation {
                message: format!("provider profile '{}' cannot be read: {error}", provider.id),
            }
        })?;
    for substitution in &template.host_substitutions {
        let applies = provider
            .endpoints
            .iter()
            .any(|endpoint| endpoint.host == substitution.placeholder);
        if applies {
            rendered = rendered.replace(
                substitution.placeholder.as_str(),
                host_config.value(substitution.host_config_key),
            );
        }
    }

    let mut profile: ProviderProfileDescription =
        serde_yaml::from_str(&rendered).map_err(|error| StatusError::Validation {
            message: format!("provider profile '{}' is invalid: {error}", provider.id),
        })?;
    if profile.id != provider.provider_type {
        return invalid(format!(
            "provider profile '{}' has id '{}' instead of provider type '{}'",
            provider.id, profile.id, provider.provider_type
        ));
    }
    profile.resource_version = 0;
    Ok(profile)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExpectedProvider {
    id: String,
    name: String,
    provider_type: String,
    profile: ProviderProfileDescription,
}

pub(crate) fn provider_statuses(
    repository_root: &Path,
    template: &crate::catalog::SandboxTemplate,
    host_config: &HostConfig,
    gateway_providers: &[GatewayProvider],
    adapter: &dyn OpenShellAdapter,
) -> Result<Vec<ProviderStatus>, StatusError> {
    let mut expected_providers = BTreeMap::new();
    for provider in &template.providers {
        let profile = rendered_provider_profile(repository_root, template, provider, host_config)?;
        let expected = ExpectedProvider {
            id: provider.id.clone(),
            name: provider.provider_name.clone(),
            provider_type: provider.provider_type.clone(),
            profile,
        };
        if expected_providers
            .insert(provider.id.clone(), expected.clone())
            .is_some_and(|existing| existing != expected)
        {
            return invalid(format!(
                "template defines conflicting identities for provider '{}'",
                provider.id
            ));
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
                let actual_profile = if actual.provider_type == expected.provider_type {
                    Some(adapter.describe_provider_profile(&expected.provider_type)?)
                } else {
                    None
                };
                let identity = if let Some(ref actual_profile) = actual_profile {
                    match expected.profile.semantic_mismatch(actual_profile) {
                        None => ProviderIdentityStatus::Verified,
                        Some(_) => ProviderIdentityStatus::Mismatch,
                    }
                } else {
                    ProviderIdentityStatus::Mismatch
                };
                let detail = match identity {
                    ProviderIdentityStatus::Verified => {
                        "provider profile identity verified".to_string()
                    }
                    ProviderIdentityStatus::Mismatch => actual_profile
                        .and_then(|profile| expected.profile.semantic_mismatch(&profile))
                        .map(|category| format!("same-name provider differs in {category}"))
                        .unwrap_or_else(|| {
                            "same-name provider has a different provider type".to_string()
                        }),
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

    Ok(provider_statuses)
}
