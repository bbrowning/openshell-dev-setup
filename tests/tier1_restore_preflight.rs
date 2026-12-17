use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use ods::{
    host_state::{Provenance, Timestamp, TransactionPhase},
    manifest::{Digest, Manifest},
    migration::{self, RestoreReviewKind},
    plan::HostConfig,
    status::{
        GatewaySandbox, GuestChecksum, GuestInventory, GuestInventoryMetadata, MockOpenShell,
    },
    tier1::{self, Tier1BackupSelector, Tier1Sandbox, Tier1State, Tier1TemplateManifest},
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const SOURCE_INSTANCE_ID: &str = "source-instance";

#[test]
fn restore_preflight_supports_zero_one_and_many_records_and_binds_review() {
    let environment = environment();
    let inventory = credential_inventory();
    let sandboxes = vec![
        gateway(SOURCE_INSTANCE_ID, "source"),
        gateway("target-instance", "ods-target"),
        gateway("other-instance", "ods-other"),
        gateway("recreated-instance", "ods-recreated"),
    ];
    let adapter = build_adapter(&environment, sandboxes)
        .with_guest_inventories(
            SOURCE_INSTANCE_ID,
            vec![inventory.clone(), inventory.clone(), inventory.clone()],
        )
        .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&inventory));

    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    assert_eq!(backup.backup.manifest.schema_version, 4);
    assert_eq!(backup.backup.manifest.file_count, 16);

    let zero_record_error = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect_err("absent target must fail closed");
    assert!(
        zero_record_error
            .to_string()
            .contains("tier1 sandbox name 'tier' is not managed"),
        "{zero_record_error}"
    );

    let (manifest_digest, template_digest) = fixture_digests();
    let mut one_state = Tier1State::empty();
    one_state
        .insert(managed_record(
            "tier",
            "ods-target",
            "target-instance",
            manifest_digest.clone(),
            template_digest.clone(),
        ))
        .expect("insert target");
    write_state(environment.home.path(), &one_state);
    let first = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("one managed target");
    assert_preflight_review(&first);

    let mut many_state = one_state;
    many_state
        .insert(managed_record(
            "other",
            "ods-other",
            "other-instance",
            manifest_digest.clone(),
            template_digest.clone(),
        ))
        .expect("insert second target");
    write_state(environment.home.path(), &many_state);
    let repeated = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("many managed targets with one exact name");
    assert_eq!(repeated, first);
    assert_preflight_review(&repeated);

    let mut renamed = many_state;
    renamed
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.managed_id == first.target_managed_id)
        .expect("target managed record")
        .name = "tier-renamed".to_string();
    renamed
        .insert(managed_record(
            "tier",
            "ods-recreated",
            "recreated-instance",
            manifest_digest,
            template_digest,
        ))
        .expect("insert recreated target");
    write_state(environment.home.path(), &renamed);
    let recreated = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("recreated logical name resolves the exact new record");
    assert_eq!(recreated.target_instance_id, "recreated-instance");
    assert_ne!(recreated.plan_hash, first.plan_hash);
    assert!(recreated
        .review
        .iter()
        .all(|entry| entry.plan_hash == recreated.plan_hash));
    assert_eq!(adapter.guest_sync_calls(), vec![SOURCE_INSTANCE_ID]);
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn restore_preflight_enforces_exact_instance_and_source_identity() {
    let environment = environment();
    let inventory = ordinary_inventory();
    let adapter = build_adapter(
        &environment,
        vec![
            gateway(SOURCE_INSTANCE_ID, "source"),
            gateway("target-instance", "wrong-name"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&inventory));
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");

    let mut state = Tier1State::empty();
    let (manifest_digest, template_digest) = fixture_digests();
    state
        .insert(managed_record(
            "tier",
            "ods-target",
            "target-instance",
            manifest_digest,
            template_digest,
        ))
        .expect("insert target");
    write_state(environment.home.path(), &state);

    let physical_name_error = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect_err("gateway physical name must match the exact target record");
    assert!(
        physical_name_error
            .to_string()
            .contains("has physical name 'wrong-name' instead of 'ods-target'"),
        "{physical_name_error}"
    );

    let target = state
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.name == "tier")
        .expect("target record");
    target.instance_id = SOURCE_INSTANCE_ID.to_string();
    target.gateway_name = "source".to_string();
    write_state(environment.home.path(), &state);
    let adapter_with_exact_target =
        build_adapter(&environment, vec![gateway(SOURCE_INSTANCE_ID, "source")]);
    let same_instance_error = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter_with_exact_target,
    )
    .expect_err("source and target exact IDs must differ");
    assert!(
        same_instance_error
            .to_string()
            .contains("backup source and restore target must use different exact instance IDs"),
        "{same_instance_error}"
    );
}

#[test]
fn restore_preflight_fails_fast_on_unmanaged_target_before_archive_verification() {
    let environment = environment();
    let inventory = ordinary_inventory();
    let adapter = build_adapter(
        &environment,
        vec![
            gateway(SOURCE_INSTANCE_ID, "source"),
            gateway("target-instance", "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&inventory));
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");

    fs::write(&backup.backup.archive_path, b"corrupt").expect("corrupt archive");

    let error = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "foo",
        &adapter,
    )
    .expect_err("unmanaged target must fail closed");
    assert!(
        error
            .to_string()
            .contains("tier1 sandbox name 'foo' is not managed"),
        "{error}"
    );
}

#[test]
fn restore_preflight_fails_closed_on_a_corrupt_archive() {
    let environment = environment();
    let inventory = ordinary_inventory();
    let adapter = build_adapter(
        &environment,
        vec![
            gateway(SOURCE_INSTANCE_ID, "source"),
            gateway("target-instance", "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&inventory));
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");

    let mut state = Tier1State::empty();
    let (manifest_digest, template_digest) = fixture_digests();
    state
        .insert(managed_record(
            "tier",
            "ods-target",
            "target-instance",
            manifest_digest,
            template_digest,
        ))
        .expect("insert target");
    write_state(environment.home.path(), &state);

    corrupt_archive(&backup.backup.archive_path);

    let error = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect_err("a corrupt archive must fail closed");
    assert!(
        error
            .to_string()
            .contains("source backup archive checksum does not match the manifest"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn restore_preflight_fails_closed_when_profile_drifted_since_create() {
    let environment = environment();
    let inventory = ordinary_inventory();
    let adapter = build_adapter(
        &environment,
        vec![
            gateway(SOURCE_INSTANCE_ID, "source"),
            gateway("target-instance", "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&inventory));
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");

    // The managed record was created from a different profile content, so its
    // recorded digests differ from the current repository fixture.
    let mut state = Tier1State::empty();
    state
        .insert(managed_record(
            "tier",
            "ods-target",
            "target-instance",
            digest(b"other-profile"),
            digest(b"other-template"),
        ))
        .expect("insert target");
    write_state(environment.home.path(), &state);

    let error = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect_err("a drifted profile must fail closed");
    assert!(error.to_string().contains("manifest digest"), "{error}");
}

#[test]
fn restore_preflight_reports_no_records_for_pinned_files_matching_the_profile() {
    let environment = environment();
    let pinned = [
        ("/sandbox/.local/bin/llm-scrubd.py", "guest/llm-scrubd.py"),
        (
            "/sandbox/.config/mise/config.toml",
            "guest/mise/config.toml",
        ),
        ("/sandbox/.bashrc", "guest/dotfiles/.bashrc"),
        ("/sandbox/.bash_profile", "guest/dotfiles/.bash_profile"),
        ("/sandbox/.tmux.conf", "guest/dotfiles/.tmux.conf"),
    ];
    let mut files = vec![("/sandbox/notes.txt", b"ordinary user content\n".as_slice())];
    let mut contents = std::collections::BTreeMap::<String, Vec<u8>>::new();
    for (guest_path, repo_relative) in pinned {
        let bytes = fs::read(Path::new(REPOSITORY_ROOT).join(repo_relative))
            .expect("pinned profile artifact");
        contents.insert(guest_path.to_string(), bytes);
    }
    for (path, bytes) in &contents {
        files.push((path.as_str(), bytes.as_slice()));
    }
    let inventory = inventory(files);
    // The archive stream must contain the exact bytes recorded in the
    // inventory checksums, so build it from the same buffers.
    let adapter = build_adapter(
        &environment,
        vec![
            gateway(SOURCE_INSTANCE_ID, "source"),
            gateway("target-instance", "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(
        SOURCE_INSTANCE_ID,
        pinned_backup_archive(&inventory, &contents),
    );

    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");

    let mut state = Tier1State::empty();
    let (manifest_digest, template_digest) = fixture_digests();
    state
        .insert(managed_record(
            "tier",
            "ods-target",
            "target-instance",
            manifest_digest,
            template_digest,
        ))
        .expect("insert target");
    write_state(environment.home.path(), &state);

    let plan = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("preflight with identical pinned files");
    assert_eq!(plan.pinned_identical, 5);
    assert!(plan.review.is_empty(), "{:?}", plan.review);
    assert_eq!(fs::read_to_string(&plan.review_path).expect("review"), "");
}

fn pinned_backup_archive(
    inventory: &GuestInventory,
    contents: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_archive_entry(
        &mut builder,
        &directory("/sandbox"),
        ".".to_string(),
        Vec::new(),
    );
    for entry in &inventory.metadata {
        if entry.file_type == 'd' {
            continue;
        }
        let bytes = if entry.path == "/sandbox/notes.txt" {
            b"ordinary user content\n".to_vec()
        } else {
            contents
                .get(&entry.path)
                .unwrap_or_else(|| panic!("missing contents for {}", entry.path))
                .clone()
        };
        let relative = entry
            .path
            .strip_prefix("/sandbox/")
            .map(|relative| format!("./{relative}"))
            .expect("guest path");
        append_archive_entry(&mut builder, entry, relative, bytes);
    }
    builder.into_inner().expect("backup archive")
}

fn assert_preflight_review(plan: &migration::RestorePreflightPlan) {
    assert_eq!(plan.source_instance_id, SOURCE_INSTANCE_ID);
    assert_eq!(plan.target_instance_id, "target-instance");
    assert_eq!(plan.schema_version, 2);
    assert_eq!(plan.pinned_identical, 0);

    let by_path = plan
        .review
        .iter()
        .map(|entry| (entry.path.as_ref(), entry.clone()))
        .collect::<BTreeMap<_, _>>();
    let expected = ["/sandbox/.bashrc", "/sandbox/.tmux.conf"];
    assert_eq!(by_path.len(), expected.len(), "{by_path:?}");
    for path in expected {
        let entry = by_path
            .get(path)
            .unwrap_or_else(|| panic!("missing review entry for {path}"));
        assert_eq!(entry.schema_version, 2, "{path}");
        assert_eq!(entry.kind, RestoreReviewKind::ManagedCollision, "{path}");
        assert_eq!(entry.plan_hash, plan.plan_hash, "{path}");
    }
    for absent in [
        "/sandbox/public.pem",
        "/sandbox/public.crt",
        "/sandbox/private.key",
        "/sandbox/.ssh/id_rsa",
        "/sandbox/bundle.p12",
        "/sandbox/bundle.pfx",
        "/sandbox/.npmrc",
        "/sandbox/.llm.env",
        "/sandbox/session.json",
        "/sandbox/tokens.md",
        "/sandbox/router.py",
        "/sandbox/.netrc",
        "/sandbox/lib.o",
        "/sandbox/notes.txt",
    ] {
        assert!(
            !by_path.contains_key(absent),
            "{absent} is planned for verbatim restore and must not produce a review record"
        );
    }

    let review = fs::read_to_string(&plan.review_path).expect("review manifest");
    for line in review.lines() {
        let entry: migration::RestoreReviewEntry =
            serde_json::from_str(line).expect("valid review record");
        assert_eq!(entry.plan_hash, plan.plan_hash);
        assert_eq!(entry.schema_version, 2);
        assert_eq!(entry.kind, RestoreReviewKind::ManagedCollision);
    }
    assert_eq!(review.lines().count(), plan.review.len());
}

struct Environment {
    _repository: tempfile::TempDir,
    home: tempfile::TempDir,
    repository_root: PathBuf,
    host_config: HostConfig,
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

fn build_adapter(environment: &Environment, sandboxes: Vec<GatewaySandbox>) -> MockOpenShell {
    let manifest = Manifest::load(&environment.repository_root).expect("legacy manifest");
    MockOpenShell::pre_ods_repository(
        &environment.repository_root,
        &manifest,
        &environment.host_config,
    )
    .expect("mock adapter")
    .with_sandboxes(sandboxes)
}

fn credential_inventory() -> GuestInventory {
    inventory(vec![
        (
            "/sandbox/public.pem",
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n",
        ),
        (
            "/sandbox/public.crt",
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n",
        ),
        (
            "/sandbox/private.key",
            b"-----BEGIN RSA PRIVATE KEY-----\nZm9v\n-----END RSA PRIVATE KEY-----\n",
        ),
        ("/sandbox/.bashrc", b"alias ll='ls -al'\n"),
        ("/sandbox/.tmux.conf", b"set -g mouse on\n"),
        (
            "/sandbox/.ssh/id_rsa",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nZm9v\n-----END OPENSSH PRIVATE KEY-----\n",
        ),
        ("/sandbox/bundle.p12", PKCS12_BYTES),
        ("/sandbox/bundle.pfx", PKCS12_BYTES),
        (
            "/sandbox/.npmrc",
            b"//registry.example/:_authToken=token-value\n",
        ),
        ("/sandbox/.llm.env", b"LLM_API_KEY=actual-value\n"),
        (
            "/sandbox/session.json",
            b"{\"access_token\":\"session-value\"}\n",
        ),
        (
            "/sandbox/tokens.md",
            b"see ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abc for details\n",
        ),
        (
            "/sandbox/router.py",
            b"self._password = 'fixture-ish-value-not-a-secret-123'\n",
        ),
        (
            "/sandbox/.netrc",
            b"machine api.example.com login alice password correct-horse-battery-staple\n",
        ),
        (
            "/sandbox/lib.o",
            b"\x7fELF\x00token api_key secret abc123\x00\x01\x02",
        ),
        ("/sandbox/notes.txt", b"ordinary user content\n"),
    ])
}

fn ordinary_inventory() -> GuestInventory {
    inventory(vec![("/sandbox/notes.txt", b"ordinary user content\n")])
}

fn inventory(files: Vec<(&str, &[u8])>) -> GuestInventory {
    let mut metadata = vec![directory("/sandbox")];
    let mut checksums = Vec::new();
    for (path, contents) in files {
        metadata.push(file(path, contents.len() as u64, 0o644));
        checksums.push(checksum(path, contents));
    }
    metadata.sort_by(|left, right| left.path.cmp(&right.path));
    checksums.sort_by(|left, right| left.path.cmp(&right.path));
    GuestInventory {
        metadata,
        checksums,
    }
}

fn backup_archive(inventory: &GuestInventory) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_archive_entry(
        &mut builder,
        &directory("/sandbox"),
        ".".to_string(),
        Vec::new(),
    );
    for entry in &inventory.metadata {
        if entry.file_type == 'd' {
            continue;
        }
        let contents = ordinary_content(&entry.path);
        let relative = entry
            .path
            .strip_prefix("/sandbox/")
            .map(|relative| format!("./{relative}"))
            .expect("guest path");
        append_archive_entry(&mut builder, entry, relative, contents);
    }
    builder.into_inner().expect("backup archive")
}

fn ordinary_content(path: &str) -> Vec<u8> {
    match path {
        "/sandbox/.bashrc" => b"alias ll='ls -al'\n".to_vec(),
        "/sandbox/.tmux.conf" => b"set -g mouse on\n".to_vec(),
        "/sandbox/public.pem" => {
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n".to_vec()
        }
        "/sandbox/public.crt" => {
            b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n".to_vec()
        }
        "/sandbox/private.key" => {
            b"-----BEGIN RSA PRIVATE KEY-----\nZm9v\n-----END RSA PRIVATE KEY-----\n".to_vec()
        }
        "/sandbox/.ssh/id_rsa" => {
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nZm9v\n-----END OPENSSH PRIVATE KEY-----\n"
                .to_vec()
        }
        "/sandbox/bundle.p12" | "/sandbox/bundle.pfx" => PKCS12_BYTES.to_vec(),
        "/sandbox/.npmrc" => b"//registry.example/:_authToken=token-value\n".to_vec(),
        "/sandbox/.llm.env" => b"LLM_API_KEY=actual-value\n".to_vec(),
        "/sandbox/session.json" => b"{\"access_token\":\"session-value\"}\n".to_vec(),
        "/sandbox/tokens.md" => {
            b"see ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abc for details\n".to_vec()
        }
        "/sandbox/router.py" => b"self._password = 'fixture-ish-value-not-a-secret-123'\n".to_vec(),
        "/sandbox/.netrc" => {
            b"machine api.example.com login alice password correct-horse-battery-staple\n".to_vec()
        }
        "/sandbox/lib.o" => b"\x7fELF\x00token api_key secret abc123\x00\x01\x02".to_vec(),
        "/sandbox/notes.txt" => b"ordinary user content\n".to_vec(),
        _ => Vec::new(),
    }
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

fn file(path: &str, size: u64, mode: u32) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'f',
        size,
        mode,
        hard_link_count: 1,
        device_id: 64768,
        link_target: String::new(),
    }
}

fn checksum(path: &str, contents: &[u8]) -> GuestChecksum {
    GuestChecksum {
        path: path.to_string(),
        sha256: digest(contents),
    }
}

fn digest(contents: &[u8]) -> Digest {
    Digest::try_from(format!("sha256:{:x}", Sha256::digest(contents)))
        .expect("valid SHA-256 digest")
}

fn corrupt_archive(archive_path: &Path) {
    let mut bytes = fs::read(archive_path).expect("backup archive");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(archive_path, bytes).expect("corrupt the backup archive");
}

const PKCS12_BYTES: &[u8] = &[
    0x30, 0x82, 0x01, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03,
];

fn gateway(instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn fixture_digests() -> (Digest, Digest) {
    let templates = Tier1TemplateManifest::load_transitional(Path::new(REPOSITORY_ROOT))
        .expect("transitional manifest");
    (
        templates.semantic_digest().expect("manifest digest"),
        templates.template_digest("tier1").expect("template digest"),
    )
}

fn managed_record(
    name: &str,
    gateway_name: &str,
    instance_id: &str,
    manifest_digest: Digest,
    template_digest: Digest,
) -> Tier1Sandbox {
    let profile_digest = digest(instance_id.as_bytes());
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
        manifest_digest,
        template_name: "tier1".to_string(),
        template_digest,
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
