mod common;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use common::MockOpenShell;
use ods::{
    catalog::{DeletionPolicy, SandboxTemplate},
    host_state::{BackupMetadata, Provenance, Timestamp, TransactionPhase},
    manifest::{
        Architecture, Digest, GuestFile, GuestPath, Image, OpenShellCli, PlatformDigest,
        PolicyArtifact, RepoArtifact, Resources,
    },
    migration,
    plan::HostConfig,
    sandbox::{
        self, SandboxBackupSelector, SandboxBackupSourceKind, SandboxRecord, SandboxState,
        SandboxStateStore,
    },
    status::{GatewaySandbox, GuestChecksum, GuestInventory, GuestInventoryMetadata},
};
use sha2::{Digest as Sha256Digest, Sha256};

const LLM_HOST: &str = "llm.internal.example.test";
const FOREIGN_INSTANCE_ID: &str = "foreign-instance";
const FOREIGN_GATEWAY_NAME: &str = "foreign-physical";

struct Environment {
    _repository: tempfile::TempDir,
    home: tempfile::TempDir,
    repository_root: PathBuf,
    host_config: HostConfig,
}

#[test]
fn foreign_backup_supports_zero_and_multiple_managed_records() {
    for managed_count in [0, 2] {
        let environment = environment();
        let mut state = SandboxState::empty();
        for index in 0..managed_count {
            let name = format!("managed-{index}");
            let instance_id = format!("managed-instance-{index}");
            let gateway_name = format!("ods-managed-{index}");
            state
                .sandboxes
                .push(managed_record(&name, &gateway_name, &instance_id));
        }
        write_state(environment.home.path(), &state);
        let state_before = fs::read_to_string(state_path(environment.home.path())).ok();

        let mut sandboxes = Vec::new();
        for index in 0..managed_count {
            sandboxes.push(gateway(
                &format!("managed-instance-{index}"),
                &format!("ods-managed-{index}"),
            ));
        }
        sandboxes.push(gateway(FOREIGN_INSTANCE_ID, FOREIGN_GATEWAY_NAME));
        let inventory = inventory_pass();
        let adapter = adapter(&environment, sandboxes)
            .with_guest_inventories(
                FOREIGN_INSTANCE_ID,
                vec![inventory.clone(), inventory.clone(), inventory.clone()],
            )
            .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));

        let backup = sandbox::backup(
            environment.home.path(),
            SandboxBackupSelector::Instance(FOREIGN_INSTANCE_ID),
            &adapter,
        )
        .unwrap_or_else(|error| panic!("managed_count {managed_count}: {error}"));

        assert_eq!(backup.source_kind, SandboxBackupSourceKind::Foreign);
        assert_eq!(backup.logical_name, None);
        assert_eq!(backup.gateway_name, FOREIGN_GATEWAY_NAME);
        assert_eq!(backup.instance_id, FOREIGN_INSTANCE_ID);
        assert_eq!(backup.backup.manifest.schema_version, 4);
        assert_eq!(
            backup.backup.manifest.source_instance_id,
            FOREIGN_INSTANCE_ID
        );
        assert_eq!(backup.backup.manifest.source_name, FOREIGN_GATEWAY_NAME);
        assert_eq!(backup.backup.manifest.quiescence_passes, 3);
        assert_eq!(
            backup.backup.manifest.file_count, 4,
            "managed_count {managed_count}"
        );
        assert!(
            inventory_records(&backup.backup.inventory_path)
                .iter()
                .any(|record| record[0] == "/sandbox/.bashrc"
                    && record[4].parse::<u32>().unwrap() > 0)
        );
        assert!(
            archive_file_contents(&backup.backup.archive_path).contains_key("/sandbox/.ssh/id_rsa")
        );
        assert_eq!(
            backup.backup.archive_path.parent(),
            Some(
                &environment
                    .home
                    .path()
                    .join(".local/state/ods/backups")
                    .join(&backup.backup.manifest.backup_id)
            )
            .map(|value| value.as_path())
        );

        let output = backup
            .backup
            .manifest
            .human_readable(&backup.backup.archive_path);
        assert!(output.contains("Next action: run restore preflight"));

        let verified = migration::verify_source_backup(
            &backup.backup.archive_path,
            &backup.backup.manifest_path,
        )
        .expect("verify source backup");
        assert_eq!(verified, backup.backup.manifest);
        assert_eq!(
            fs::read_to_string(state_path(environment.home.path())).ok(),
            state_before
        );
        assert_eq!(adapter.guest_sync_calls(), vec![FOREIGN_INSTANCE_ID]);
        assert!(adapter.executed_plan_commands().is_empty());
    }
}

#[test]
fn managed_name_backup_uses_exact_record_and_records_backup_metadata() {
    let environment = environment();
    let record = managed_record("managed", "ods-managed", "managed-instance");
    let mut state = SandboxState::empty();
    state.sandboxes.push(record);
    write_state(environment.home.path(), &state);
    let inventory = inventory_pass();
    let adapter = adapter(
        &environment,
        vec![
            gateway("managed-instance", "ods-managed"),
            gateway(FOREIGN_INSTANCE_ID, FOREIGN_GATEWAY_NAME),
        ],
    )
    .with_guest_inventories(
        "managed-instance",
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream("managed-instance", backup_archive(&inventory));

    let backup = sandbox::backup(
        environment.home.path(),
        SandboxBackupSelector::Name("managed"),
        &adapter,
    )
    .expect("managed backup");

    assert_eq!(backup.source_kind, SandboxBackupSourceKind::Managed);
    assert_eq!(backup.logical_name.as_deref(), Some("managed"));
    assert_eq!(backup.instance_id, "managed-instance");
    assert_eq!(backup.backup.manifest.source_name, "ods-managed");

    let state = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("read state")
        .expect("state exists");
    let sandbox = state.find_by_name("managed").expect("managed record");
    assert_eq!(
        sandbox.backup,
        Some(BackupMetadata {
            backup_id: backup.backup.manifest.backup_id.clone(),
            checksum: backup.backup.manifest.archive_sha256,
            created_at: sandbox.updated_at,
        })
    );
    assert!(adapter
        .guest_sync_calls()
        .contains(&"managed-instance".to_string()));
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn exact_instance_selector_accepts_a_managed_record_and_records_backup_metadata() {
    let environment = environment();
    let mut state = SandboxState::empty();
    for index in 0..2 {
        state.sandboxes.push(managed_record(
            &format!("managed-{index}"),
            &format!("ods-managed-{index}"),
            &format!("managed-instance-{index}"),
        ));
    }
    write_state(environment.home.path(), &state);
    let inventory = inventory_pass();
    let adapter = adapter(
        &environment,
        vec![
            gateway("managed-instance-0", "ods-managed-0"),
            gateway("managed-instance-1", "ods-managed-1"),
        ],
    );
    let adapter = adapter
        .with_guest_inventories(
            "managed-instance-1",
            vec![inventory.clone(), inventory.clone(), inventory.clone()],
        )
        .with_guest_backup_stream("managed-instance-1", backup_archive(&inventory));

    let backup = sandbox::backup(
        environment.home.path(),
        SandboxBackupSelector::Instance("managed-instance-1"),
        &adapter,
    )
    .expect("exact managed instance backup");

    assert_eq!(backup.source_kind, SandboxBackupSourceKind::Managed);
    assert_eq!(backup.logical_name.as_deref(), Some("managed-1"));
    assert_eq!(backup.instance_id, "managed-instance-1");
    let state = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("read state")
        .expect("state exists");
    let sandbox = state
        .find_by_name("managed-1")
        .expect("managed record")
        .clone();
    assert_eq!(
        sandbox.backup,
        Some(BackupMetadata {
            backup_id: backup.backup.manifest.backup_id,
            checksum: backup.backup.manifest.archive_sha256,
            created_at: sandbox.updated_at,
        })
    );
    assert_eq!(
        adapter.guest_sync_calls(),
        vec!["managed-instance-1".to_string()]
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn source_inventory_drift_fails_closed_without_publishing_a_backup() {
    let environment = environment();
    let mut changed_pass = inventory_pass();
    changed_pass
        .checksums
        .iter_mut()
        .find(|checksum| checksum.path == "/sandbox/project/notes.txt")
        .expect("source checksum")
        .sha256 = digest("changed content");
    let adapter = adapter(
        &environment,
        vec![gateway(FOREIGN_INSTANCE_ID, FOREIGN_GATEWAY_NAME)],
    )
    .with_guest_inventories(FOREIGN_INSTANCE_ID, vec![inventory_pass(), changed_pass]);

    let error = sandbox::backup(
        environment.home.path(),
        SandboxBackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect_err("drift must fail");

    assert!(
        error
            .to_string()
            .contains("source inventory changed before the backup stream"),
        "{error}"
    );
    let backup_entries = fs::read_dir(backup_root(environment.home.path()))
        .expect("backup root")
        .count();
    assert_eq!(backup_entries, 0);
    assert_eq!(adapter.guest_sync_calls(), vec![FOREIGN_INSTANCE_ID]);
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn repeated_foreign_backup_reuses_an_existing_verified_backup_id() {
    let environment = environment();
    let inventory = inventory_pass();
    let adapter = adapter(
        &environment,
        vec![gateway(FOREIGN_INSTANCE_ID, FOREIGN_GATEWAY_NAME)],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![
            inventory.clone(),
            inventory.clone(),
            inventory.clone(),
            inventory.clone(),
            inventory.clone(),
            inventory.clone(),
        ],
    )
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory))
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));

    let first = sandbox::backup(
        environment.home.path(),
        SandboxBackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("first backup");
    let second = sandbox::backup(
        environment.home.path(),
        SandboxBackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("idempotent second backup");

    assert_eq!(second.backup.manifest, first.backup.manifest);
    assert_eq!(second.backup.archive_path, first.backup.archive_path);
    assert_eq!(second.backup.manifest_path, first.backup.manifest_path);
    let backup_entries = fs::read_dir(backup_root(environment.home.path()))
        .expect("backup root")
        .count();
    assert_eq!(backup_entries, 1);
    assert_eq!(
        adapter.guest_sync_calls(),
        vec![
            FOREIGN_INSTANCE_ID.to_string(),
            FOREIGN_INSTANCE_ID.to_string()
        ]
    );
}

#[test]
fn stream_drift_fails_closed_without_publishing_a_backup() {
    let environment = environment();
    let mut changed_pass = inventory_pass();
    changed_pass
        .checksums
        .iter_mut()
        .find(|checksum| checksum.path == "/sandbox/project/notes.txt")
        .expect("source checksum")
        .sha256 = digest("changed content");
    let inventory = inventory_pass();
    let adapter = adapter(
        &environment,
        vec![gateway(FOREIGN_INSTANCE_ID, FOREIGN_GATEWAY_NAME)],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), changed_pass],
    )
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));

    let error = sandbox::backup(
        environment.home.path(),
        SandboxBackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect_err("stream drift must fail");
    let error = error.to_string();

    assert!(
        error.contains("source inventory changed during the backup stream"),
        "{error}"
    );
    assert!(!error.contains("tier1"), "{error}");
    let backup_entries = fs::read_dir(backup_root(environment.home.path()))
        .expect("backup root")
        .count();
    assert_eq!(backup_entries, 0);
    assert_eq!(adapter.guest_sync_calls(), vec![FOREIGN_INSTANCE_ID]);
    assert!(adapter.executed_plan_commands().is_empty());
}

fn environment() -> Environment {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let home = tempfile::tempdir().expect("temporary home");

    Environment {
        _repository: repository,
        home,
        repository_root,
        host_config,
    }
}

fn adapter(environment: &Environment, sandboxes: Vec<GatewaySandbox>) -> MockOpenShell {
    let template = fixture_template();
    MockOpenShell::catalog_fixture(
        &environment.repository_root,
        &template,
        &environment.host_config,
    )
    .expect("mock adapter")
    .with_sandboxes(sandboxes)
}

fn digest_of(fill: char) -> Digest {
    Digest::try_from(format!("sha256:{}", fill.to_string().repeat(64))).expect("digest")
}

fn artifact(path: &str) -> RepoArtifact {
    RepoArtifact::try_from(format!("repo://{path}")).expect("repo artifact")
}

fn fixture_template() -> SandboxTemplate {
    let adapter_file = GuestFile {
        source: artifact("guest/adapter.py"),
        destination: GuestPath::try_from("/sandbox/.local/bin/adapter.py".to_string())
            .expect("guest path"),
        hash: digest_of('c'),
        mode: ods::manifest::FileMode::try_from("0755".to_string()).expect("file mode"),
    };
    SandboxTemplate {
        name: "alpha".to_string(),
        gateway_name_prefix: "ods-alpha".to_string(),
        deletion_policy: DeletionPolicy::Managed,
        openshell_cli: OpenShellCli {
            version: "0.1.11".to_string(),
        },
        image: Image {
            registry: "ghcr.io".to_string(),
            repository: "example/dev-base".to_string(),
            index_digest: digest_of('a'),
            platform_digests: vec![PlatformDigest {
                architecture: Architecture::Amd64,
                digest: digest_of('b'),
            }],
        },
        resources: Resources {
            vcpus: 4,
            memory_mib: 8192,
            overlay_disk_mib: 65536,
        },
        base_policy: PolicyArtifact {
            source: artifact("policies/base.yaml"),
            semantic_hash: digest_of('d'),
        },
        guest_adapter: adapter_file,
        guest_files: Vec::new(),
        guest_environment: None,
        host_substitutions: Vec::new(),
        policy: PolicyArtifact {
            source: artifact("policies/alpha.yaml"),
            semantic_hash: digest_of('e'),
        },
        providers: Vec::new(),
    }
}

fn managed_record(name: &str, gateway_name: &str, instance_id: &str) -> SandboxRecord {
    let record_digest = digest(instance_id);
    let timestamp = Timestamp {
        unix_seconds: 1,
        nanoseconds: 0,
    };
    SandboxRecord {
        managed_id: format!("sbx_{:064x}", Sha256::digest(instance_id.as_bytes())),
        name: name.to_string(),
        gateway_name: gateway_name.to_string(),
        instance_id: instance_id.to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        catalog_digest: record_digest.clone(),
        catalog_source: "https://github.com/example/openshell-sandbox-catalog.git".to_string(),
        catalog_ref: "v1.0.0".to_string(),
        catalog_commit: "0000000000000000000000000000000000000000".to_string(),
        catalog_path: None,
        template_name: "alpha".to_string(),
        template_digest: record_digest.clone(),
        plan_hash: Some(record_digest.clone()),
        resolved_image_digest: record_digest,
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        restore: None,
        created_at: timestamp,
        updated_at: timestamp,
    }
}

fn write_state(home: &Path, state: &SandboxState) {
    let state_directory = home.join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    fs::set_permissions(&state_directory, PermissionsExt::from_mode(0o700))
        .expect("state directory mode");
    let state_path = state_directory.join("state.yaml");
    fs::write(
        &state_path,
        serde_yaml::to_string(state).expect("state YAML"),
    )
    .expect("state file");
    fs::set_permissions(&state_path, PermissionsExt::from_mode(0o600)).expect("state file mode");
}

fn state_path(home: &Path) -> PathBuf {
    home.join(".local/state/ods/state.yaml")
}

fn backup_root(home: &Path) -> PathBuf {
    home.join(".local/state/ods/backups")
}

fn inventory_records(path: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(path)
        .expect("inventory sidecar")
        .split('\0')
        .filter(|record| !record.is_empty())
        .map(|record| {
            record
                .split('\u{1e}')
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn gateway(instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn inventory_pass() -> GuestInventory {
    GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            directory("/sandbox/project"),
            directory("/sandbox/.ssh"),
            file("/sandbox/project/notes.txt", 12, 0o644, 1),
            file("/sandbox/.bashrc", 12, 0o644, 1),
            file(
                "/sandbox/.cargo/git/checkouts/smg-0c7d87cb6bfe2b37/f23bf08/crates/auth/tests/api_key_allocation_pins.rs",
                11,
                0o644,
                1,
            ),
            file("/sandbox/.ssh/id_rsa", 10, 0o600, 1),
        ],
        checksums: vec![
            checksum("/sandbox/project/notes.txt", "user content"),
            checksum("/sandbox/.bashrc", "managed file"),
            checksum(
                "/sandbox/.cargo/git/checkouts/smg-0c7d87cb6bfe2b37/f23bf08/crates/auth/tests/api_key_allocation_pins.rs",
                "source code",
            ),
            checksum("/sandbox/.ssh/id_rsa", "credential"),
        ],
    }
}

fn directory(path: &str) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'd',
        size: 0,
        mode: 0o755,
        hard_link_count: 2,
        device_id: 64768,
        link_target: String::new(),
    }
}

fn file(path: &str, size: u64, mode: u32, hard_link_count: u32) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'f',
        size,
        mode,
        hard_link_count,
        device_id: 64768,
        link_target: String::new(),
    }
}

fn checksum(path: &str, contents: &str) -> GuestChecksum {
    GuestChecksum {
        path: path.to_string(),
        sha256: digest(contents),
    }
}

fn digest(contents: &str) -> Digest {
    Digest::try_from(format!("sha256:{:x}", Sha256::digest(contents.as_bytes())))
        .expect("valid SHA-256 digest")
}

fn backup_archive(_inventory: &GuestInventory) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_archive_entry(
        &mut builder,
        &directory("/sandbox"),
        ".".to_string(),
        Vec::new(),
    );
    append_archive_entry(
        &mut builder,
        &file("/sandbox/.bashrc", 12, 0o644, 1),
        "./.bashrc".to_string(),
        b"managed file".to_vec(),
    );
    append_archive_entry(
        &mut builder,
        &file(
            "/sandbox/.cargo/git/checkouts/smg-0c7d87cb6bfe2b37/f23bf08/crates/auth/tests/api_key_allocation_pins.rs",
            11,
            0o644,
            1,
        ),
        "./.cargo/git/checkouts/smg-0c7d87cb6bfe2b37/f23bf08/crates/auth/tests/api_key_allocation_pins.rs".to_string(),
        b"source code".to_vec(),
    );
    append_archive_entry(
        &mut builder,
        &directory("/sandbox/.ssh"),
        "./.ssh".to_string(),
        Vec::new(),
    );
    append_archive_entry(
        &mut builder,
        &file("/sandbox/.ssh/id_rsa", 10, 0o600, 1),
        "./.ssh/id_rsa".to_string(),
        b"credential".to_vec(),
    );
    append_archive_entry(
        &mut builder,
        &directory("/sandbox/project"),
        "./project".to_string(),
        Vec::new(),
    );
    append_archive_entry(
        &mut builder,
        &file("/sandbox/project/notes.txt", 12, 0o644, 1),
        "./project/notes.txt".to_string(),
        b"user content".to_vec(),
    );
    builder.into_inner().expect("backup archive")
}

fn archive_file_contents(path: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let file = fs::File::open(path).expect("backup archive");
    let mut archive = tar::Archive::new(file);
    let mut contents = std::collections::BTreeMap::new();
    for entry in archive.entries().expect("archive entries") {
        let mut entry = entry.expect("archive entry");
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let archive_path = entry
            .path()
            .expect("archive path")
            .to_string_lossy()
            .to_string();
        let relative = archive_path.strip_prefix("./").unwrap_or(&archive_path);
        let path = if relative == "." {
            "/sandbox".to_string()
        } else {
            format!("/sandbox/{relative}")
        };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes).expect("archive contents");
        contents.insert(path, bytes);
    }

    contents
}

fn append_archive_entry(
    builder: &mut tar::Builder<Vec<u8>>,
    entry: &GuestInventoryMetadata,
    path: String,
    contents: Vec<u8>,
) {
    let mut header = tar::Header::new_gnu();
    header.set_size(contents.len() as u64);
    header.set_mode(entry.mode);
    if entry.file_type == 'd' {
        header.set_entry_type(tar::EntryType::Directory);
    } else {
        header.set_entry_type(tar::EntryType::Regular);
    }
    header.set_cksum();
    builder
        .append_data(&mut header, path, contents.as_slice())
        .expect("archive entry");
}
