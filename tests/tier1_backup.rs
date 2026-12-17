use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use ods::{
    host_state::{BackupMetadata, Provenance, Timestamp, TransactionPhase},
    manifest::{Digest, Manifest},
    migration,
    plan::HostConfig,
    status::{
        GatewaySandbox, GuestChecksum, GuestInventory, GuestInventoryMetadata, MockOpenShell,
    },
    tier1::{
        self, Tier1BackupSelector, Tier1BackupSourceKind, Tier1Sandbox, Tier1State, Tier1StateStore,
    },
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const FOREIGN_INSTANCE_ID: &str = "foreign-instance";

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
        let mut state = Tier1State::empty();
        for index in 0..managed_count {
            let name = format!("managed-{index}");
            let instance_id = format!("managed-instance-{index}");
            let gateway_name = format!("ods-managed-{index}");
            state
                .insert(managed_record(&name, &gateway_name, &instance_id))
                .expect("insert managed record");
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
        sandboxes.push(gateway(FOREIGN_INSTANCE_ID, "tier1"));
        let inventory = inventory_pass();
        let adapter = adapter(&environment, sandboxes)
            .with_guest_inventories(
                FOREIGN_INSTANCE_ID,
                vec![inventory.clone(), inventory.clone(), inventory.clone()],
            )
            .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));

        let backup = tier1::backup(
            environment.home.path(),
            Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
            &adapter,
        )
        .unwrap_or_else(|error| panic!("managed_count {managed_count}: {error}"));

        assert_eq!(backup.source_kind, Tier1BackupSourceKind::Foreign);
        assert_eq!(backup.logical_name, None);
        assert_eq!(backup.gateway_name, "tier1");
        assert_eq!(backup.instance_id, FOREIGN_INSTANCE_ID);
        assert_eq!(backup.backup.manifest.schema_version, 4);
        assert_eq!(
            backup.backup.manifest.source_instance_id,
            FOREIGN_INSTANCE_ID
        );
        assert_eq!(backup.backup.manifest.source_name, "tier1");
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
                    .join(".local/state/ods/backups/tier1")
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
    let record = managed_record("tier", "ods-tier", "managed-instance");
    let mut state = Tier1State::empty();
    state.insert(record).expect("insert managed record");
    write_state(environment.home.path(), &state);
    let inventory = inventory_pass();
    let adapter = adapter(
        &environment,
        vec![
            gateway("managed-instance", "ods-tier"),
            gateway(FOREIGN_INSTANCE_ID, "tier1"),
        ],
    )
    .with_guest_inventories(
        "managed-instance",
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream("managed-instance", backup_archive(&inventory));

    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Name("tier"),
        &adapter,
    )
    .expect("managed backup");

    assert_eq!(backup.source_kind, Tier1BackupSourceKind::Managed);
    assert_eq!(backup.logical_name.as_deref(), Some("tier"));
    assert_eq!(backup.instance_id, "managed-instance");
    assert_eq!(backup.backup.manifest.source_name, "ods-tier");

    let state = Tier1StateStore::for_home(environment.home.path())
        .read()
        .expect("read state")
        .expect("state exists");
    let sandbox = state.find_by_name("tier").expect("managed record");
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
    let mut state = Tier1State::empty();
    for index in 0..2 {
        let name = format!("managed-{index}");
        let gateway_name = format!("ods-managed-{index}");
        let instance_id = format!("managed-instance-{index}");
        state
            .insert(managed_record(&name, &gateway_name, &instance_id))
            .expect("insert managed record");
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

    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance("managed-instance-1"),
        &adapter,
    )
    .expect("exact managed instance backup");

    assert_eq!(backup.source_kind, Tier1BackupSourceKind::Managed);
    assert_eq!(backup.logical_name.as_deref(), Some("managed-1"));
    assert_eq!(backup.instance_id, "managed-instance-1");
    let state = Tier1StateStore::for_home(environment.home.path())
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
    let adapter = adapter(&environment, vec![gateway(FOREIGN_INSTANCE_ID, "tier1")])
        .with_guest_inventories(FOREIGN_INSTANCE_ID, vec![inventory_pass(), changed_pass]);

    let error = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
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
    let adapter = adapter(&environment, vec![gateway(FOREIGN_INSTANCE_ID, "tier1")])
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

    let first = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("first backup");
    let second = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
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
    let adapter = adapter(&environment, vec![gateway(FOREIGN_INSTANCE_ID, "tier1")])
        .with_guest_inventories(
            FOREIGN_INSTANCE_ID,
            vec![inventory.clone(), inventory.clone(), changed_pass],
        )
        .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));

    let error = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect_err("stream drift must fail");
    let error = error.to_string();

    assert!(
        error.starts_with(
            "tier1 source backup is invalid: source inventory changed during the backup stream"
        ),
        "{error}"
    );
    assert!(!error.contains("migration preflight"), "{error}");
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
    copy_repository_fixture(Path::new(REPOSITORY_ROOT), &repository_root);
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
    let manifest = Manifest::load(&environment.repository_root).expect("legacy manifest");
    MockOpenShell::pre_ods_repository(
        &environment.repository_root,
        &manifest,
        &environment.host_config,
    )
    .expect("mock adapter")
    .with_sandboxes(sandboxes)
}

fn managed_record(name: &str, gateway_name: &str, instance_id: &str) -> Tier1Sandbox {
    let profile_digest = digest(instance_id);
    let timestamp = Timestamp {
        unix_seconds: 1,
        nanoseconds: 0,
    };
    Tier1Sandbox {
        managed_id: format!("t1_{:x}", Sha256::digest(instance_id.as_bytes())),
        name: name.to_string(),
        gateway_name: gateway_name.to_string(),
        instance_id: instance_id.to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: profile_digest.clone(),
        template_name: "tier1".to_string(),
        template_digest: profile_digest.clone(),
        plan_hash: Some(profile_digest.clone()),
        resolved_image_digest: profile_digest,
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        restore: None,
        created_at: timestamp,
        updated_at: timestamp,
    }
}

fn write_state(home: &Path, state: &Tier1State) {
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
    home.join(".local/state/ods/backups/tier1")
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

fn copy_repository_fixture(source_root: &Path, destination_root: &Path) {
    fs::copy(
        source_root.join("ods.lock.yaml"),
        destination_root.join("ods.lock.yaml"),
    )
    .expect("copy manifest");
    for directory in ["providers", "policies", "guest"] {
        copy_tree(
            &source_root.join(directory),
            &destination_root.join(directory),
        );
    }
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create directory");
    for entry in fs::read_dir(source).expect("read directory") {
        let entry = entry.expect("directory entry");
        let child_destination = destination.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &child_destination);
        } else {
            fs::copy(entry.path(), child_destination).expect("copy file");
        }
    }
}
