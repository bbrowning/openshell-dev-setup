use std::{
    fs,
    path::{Path, PathBuf},
};

use ods::{
    host_state::{HostState, HostStateStore, Provenance, RoleState, Timestamp, TransactionPhase},
    journal::JournalStore,
    manifest::{Digest, Manifest, Role},
    migration,
    plan::{HostConfig, PlanCommand},
    status::{
        GatewaySandbox, GuestChecksum, GuestInventory, GuestInventoryMetadata, MockOpenShell,
    },
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const SOURCE_INSTANCE_ID: &str = "foreign-instance";
const TARGET_INSTANCE_ID: &str = "managed-default-instance";

struct Environment {
    _repository: tempfile::TempDir,
    home: tempfile::TempDir,
    repository_root: PathBuf,
    manifest: Manifest,
    host_config: HostConfig,
    source_inventories: Vec<GuestInventory>,
    target_inventories: Vec<GuestInventory>,
}

#[test]
fn preflight_inventories_excludes_classifies_and_reports_collisions_without_mutation() {
    let environment = environment(
        vec![source_pass(), source_pass()],
        vec![target_pass(), target_pass()],
    );
    let state_before =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state before");
    let adapter = adapter(&environment);

    let plan = migration::preflight(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("migration preflight");

    assert!(plan.dry_run);
    assert_eq!(plan.source_instance_id, SOURCE_INSTANCE_ID);
    assert_eq!(plan.source_name, "tier1");
    assert_eq!(plan.target_instance_id, TARGET_INSTANCE_ID);
    assert_eq!(plan.target_name, "ods-tier1-default");
    assert_eq!(plan.commands, Vec::<PlanCommand>::new());
    assert_eq!(plan.inventory.len(), 4);
    assert_eq!(plan.excluded.len(), 2);
    assert_eq!(plan.collisions.len(), 1);

    let by_path = plan
        .inventory
        .iter()
        .map(|entry| (entry.path.as_ref(), entry.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let user = &by_path["/sandbox/project/notes.txt"];
    assert_eq!(user.kind, migration::InventoryKind::File);
    assert_eq!(user.size, 6);
    assert_eq!(user.mode, "0644");
    assert_eq!(user.sha256, Some(digest("user content")));
    assert_eq!(
        user.classification,
        migration::ContentClassification::UserContent
    );
    assert_eq!(
        by_path["/sandbox/.editorconfig"].classification,
        migration::ContentClassification::Dotfile
    );
    assert_eq!(
        by_path["/sandbox/.cache/tool/cache.bin"].classification,
        migration::ContentClassification::ToolCache
    );
    assert_eq!(
        by_path["/sandbox/.local/state/app/state.json"].classification,
        migration::ContentClassification::GeneratedState
    );

    let excluded_by_path = plan
        .excluded
        .iter()
        .map(|entry| (entry.path.as_ref(), entry.reason))
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        excluded_by_path["/sandbox/.ssh/id_rsa"],
        migration::ExclusionReason::CredentialShaped
    );
    assert_eq!(
        excluded_by_path["/sandbox/.bashrc"],
        migration::ExclusionReason::ManifestManaged
    );
    assert_eq!(
        plan.collisions[0].path.as_ref(),
        "/sandbox/project/notes.txt"
    );
    assert_eq!(plan.collisions[0].source.sha256, user.sha256);
    assert_eq!(
        plan.collisions[0].destination.sha256,
        Some(digest("destination content"))
    );

    let state_after =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state after");
    assert_eq!(state_before, state_after);
    assert!(adapter.executed_plan_commands().is_empty());
    assert!(!JournalStore::for_home(environment.home.path())
        .read()
        .expect("journal")
        .is_some());
    assert!(plan
        .human_readable()
        .contains("Mode: dry run; no mutation commands"));
}

#[test]
fn checksum_drift_between_inventory_passes_fails_closed() {
    let mut changed_pass = source_pass();
    changed_pass
        .checksums
        .iter_mut()
        .find(|checksum| checksum.path == "/sandbox/project/notes.txt")
        .expect("user checksum")
        .sha256 = digest("changed");
    let environment = environment(
        vec![source_pass(), changed_pass],
        vec![target_pass(), target_pass()],
    );
    let adapter = adapter(&environment);

    let error = migration::preflight(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect_err("checksum drift must fail");

    assert!(
        error
            .to_string()
            .contains("foreign source inventory changed between the two required passes"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn foreign_physical_name_is_not_an_instance_selector() {
    let environment = environment(
        vec![source_pass(), source_pass()],
        vec![target_pass(), target_pass()],
    );
    let adapter = adapter(&environment);

    let error = migration::preflight(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        "tier1",
        &adapter,
    )
    .expect_err("physical name must not select the foreign sandbox");

    assert!(
        error
            .to_string()
            .contains("gateway does not report exactly one sandbox with ID 'tier1'"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn managed_default_instance_id_is_rejected_as_a_foreign_source() {
    let environment = environment(
        vec![source_pass(), source_pass()],
        vec![target_pass(), target_pass()],
    );
    let adapter = adapter(&environment);

    let error = migration::preflight(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        TARGET_INSTANCE_ID,
        &adapter,
    )
    .expect_err("managed target cannot be its own migration source");

    assert!(
        error
            .to_string()
            .contains("source and target instance IDs must differ"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn preflight_accepts_hard_linked_files_and_symlinks() {
    let mut source = source_pass();
    source
        .metadata
        .push(file("/sandbox/project/hard-linked-a", 12, 0o644, 2));
    source
        .metadata
        .push(file("/sandbox/project/hard-linked-b", 12, 0o644, 2));
    source
        .checksums
        .push(checksum("/sandbox/project/hard-linked-a", "hard linked"));
    source
        .checksums
        .push(checksum("/sandbox/project/hard-linked-b", "hard linked"));
    source
        .metadata
        .push(file_on_device("/sandbox/.bash_history", 7, 0o600, 1, 64769));
    source
        .checksums
        .push(checksum("/sandbox/.bash_history", "history"));
    source.metadata.push(symlink(
        "/sandbox/.codex/packages/standalone/current",
        "1.2.3",
    ));
    source.metadata.push(symlink(
        "/sandbox/.local/share/mise/shims/idle3.13",
        "/usr/local/bin/python3.13",
    ));
    source.metadata.push(symlink(
        "/sandbox/project/escaping-link",
        "../../outside/tool",
    ));
    let environment = environment(
        vec![source.clone(), source],
        vec![target_pass(), target_pass()],
    );
    let adapter = adapter(&environment);

    let plan = migration::preflight(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("migration preflight");

    let by_path = plan
        .inventory
        .iter()
        .map(|entry| (entry.path.as_ref(), entry.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let hard_linked_digest = digest("hard linked");
    assert_eq!(
        by_path["/sandbox/project/hard-linked-a"].sha256,
        Some(hard_linked_digest.clone())
    );
    assert_eq!(
        by_path["/sandbox/project/hard-linked-b"].sha256,
        Some(hard_linked_digest)
    );
    assert_eq!(
        by_path["/sandbox/.codex/packages/standalone/current"].kind,
        migration::InventoryKind::Symlink
    );
    assert_eq!(
        by_path["/sandbox/.codex/packages/standalone/current"].link_target,
        Some("1.2.3".to_string())
    );
    assert_eq!(
        by_path["/sandbox/.codex/packages/standalone/current"].sha256,
        None
    );
    assert_eq!(
        by_path["/sandbox/.local/share/mise/shims/idle3.13"].link_target,
        Some("/usr/local/bin/python3.13".to_string())
    );
    assert_eq!(
        by_path["/sandbox/project/escaping-link"].link_target,
        Some("../../outside/tool".to_string())
    );
    assert_eq!(
        by_path["/sandbox/.bash_history"].classification,
        migration::ContentClassification::GeneratedState
    );
    assert_eq!(plan.commands, Vec::<PlanCommand>::new());
    assert!(plan
        .human_readable()
        .contains("type=\"symlink\", size=5, mode=0777, class=\"tool_cache\", target=1.2.3",));
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn unsafe_inventory_entries_fail_closed() {
    let cases = [
        (
            "empty symlink target",
            GuestInventory {
                metadata: vec![directory("/sandbox"), symlink("/sandbox/link", "")],
                checksums: Vec::new(),
            },
            "guest inventory symlink has an empty target: /sandbox/link",
        ),
        (
            "zero hard-link count",
            GuestInventory {
                metadata: vec![
                    directory("/sandbox"),
                    file("/sandbox/invalid-hard-link-count", 1, 0o644, 0),
                ],
                checksums: Vec::new(),
            },
            "guest inventory has an invalid hard-link count: /sandbox/invalid-hard-link-count",
        ),
        (
            "special file",
            GuestInventory {
                metadata: vec![directory("/sandbox"), special("/sandbox/pipe")],
                checksums: Vec::new(),
            },
            "guest inventory rejects a special file: /sandbox/pipe",
        ),
        (
            "unsafe path",
            GuestInventory {
                metadata: vec![
                    directory("/sandbox"),
                    file("/sandbox/../escape", 1, 0o644, 1),
                ],
                checksums: Vec::new(),
            },
            "guest inventory path is not normalized: /sandbox/../escape",
        ),
        (
            "nested directory mount",
            GuestInventory {
                metadata: vec![
                    directory("/sandbox"),
                    directory_on_device("/sandbox/mount", 64769),
                ],
                checksums: Vec::new(),
            },
            "guest inventory rejects a nested directory mount point: /sandbox/mount",
        ),
        (
            "unreadable file",
            GuestInventory {
                metadata: vec![
                    directory("/sandbox"),
                    file("/sandbox/unreadable", 1, 0o000, 1),
                ],
                checksums: Vec::new(),
            },
            "mock OpenShell has no checksum for '/sandbox/unreadable'",
        ),
    ];

    for (name, source, expected_error) in cases {
        let environment = environment(
            vec![source.clone(), source],
            vec![target_pass(), target_pass()],
        );
        let adapter = adapter(&environment);
        let error = migration::preflight(
            &environment.repository_root,
            &environment.manifest,
            &environment.host_config,
            environment.home.path(),
            SOURCE_INSTANCE_ID,
            &adapter,
        )
        .expect_err(&format!("{name} inventory should fail"));

        assert!(
            error.to_string().contains(expected_error),
            "{name}: {error}"
        );
        assert!(adapter.executed_plan_commands().is_empty());
    }
}

fn environment(
    source_inventories: Vec<GuestInventory>,
    target_inventories: Vec<GuestInventory>,
) -> Environment {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    copy_repository_fixture(Path::new(REPOSITORY_ROOT), &repository_root);
    let manifest = Manifest::load(&repository_root).expect("manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let home = tempfile::tempdir().expect("temporary home");
    write_default_state(&manifest, home.path(), &repository_root);

    Environment {
        _repository: repository,
        home,
        repository_root,
        manifest,
        host_config,
        source_inventories,
        target_inventories,
    }
}

fn adapter(environment: &Environment) -> MockOpenShell {
    MockOpenShell::pre_ods_repository(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
    )
    .expect("mock adapter")
    .with_sandboxes(vec![source_sandbox(), target_sandbox()])
    .with_guest_inventories(SOURCE_INSTANCE_ID, environment.source_inventories.clone())
    .with_guest_inventories(TARGET_INSTANCE_ID, environment.target_inventories.clone())
}

fn source_sandbox() -> GatewaySandbox {
    GatewaySandbox {
        id: SOURCE_INSTANCE_ID.to_string(),
        name: "tier1".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn target_sandbox() -> GatewaySandbox {
    GatewaySandbox {
        id: TARGET_INSTANCE_ID.to_string(),
        name: "ods-tier1-default".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn write_default_state(manifest: &Manifest, home: &Path, repository_root: &Path) {
    let rendered_plan = ods::plan::render(
        repository_root,
        manifest,
        Role::Default,
        &HostConfig::new(LLM_HOST).expect("host config"),
    );
    let plan_hash = match rendered_plan {
        Ok(plan) => plan.plan_hash,
        Err(error) => panic!("failed to render default plan for state: {error}"),
    };
    let timestamp = Timestamp {
        unix_seconds: 1,
        nanoseconds: 0,
    };
    let role_state = RoleState {
        role: Role::Default,
        instance_id: TARGET_INSTANCE_ID.to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: manifest.semantic_digest().expect("manifest digest"),
        plan_hash: Some(plan_hash),
        resolved_image_digest: manifest.image.index_digest.clone(),
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        created_at: timestamp,
        updated_at: timestamp,
    };
    let state = HostState {
        schema_version: 1,
        roles: vec![role_state],
    };
    HostStateStore::for_home(home)
        .try_mutate(move |_| Ok(state))
        .expect("write default state");
}

fn source_pass() -> GuestInventory {
    GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            directory("/sandbox/project"),
            directory("/sandbox/.editorconfig-parent"),
            directory("/sandbox/.cache/tool"),
            directory("/sandbox/.local/state/app"),
            directory("/sandbox/.ssh"),
            file("/sandbox/project/notes.txt", 6, 0o644, 1),
            file("/sandbox/.editorconfig", 2, 0o600, 1),
            file("/sandbox/.cache/tool/cache.bin", 3, 0o600, 1),
            file("/sandbox/.local/state/app/state.json", 4, 0o600, 1),
            file("/sandbox/.ssh/id_rsa", 10, 0o600, 1),
            file("/sandbox/.bashrc", 10, 0o644, 1),
        ],
        checksums: vec![
            checksum("/sandbox/project/notes.txt", "user content"),
            checksum("/sandbox/.editorconfig", "dotfile"),
            checksum("/sandbox/.cache/tool/cache.bin", "cache"),
            checksum("/sandbox/.local/state/app/state.json", "state"),
        ],
    }
}

fn target_pass() -> GuestInventory {
    GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            directory("/sandbox/project"),
            file("/sandbox/project/notes.txt", 8, 0o600, 1),
            file("/sandbox/target-only.txt", 4, 0o644, 1),
        ],
        checksums: vec![
            checksum("/sandbox/project/notes.txt", "destination content"),
            checksum("/sandbox/target-only.txt", "target only"),
        ],
    }
}

fn directory(path: &str) -> GuestInventoryMetadata {
    directory_on_device(path, 64768)
}

fn directory_on_device(path: &str, device_id: u64) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'd',
        size: 4096,
        mode: 0o755,
        hard_link_count: 2,
        device_id,
        link_target: String::new(),
    }
}

fn file(path: &str, size: u64, mode: u32, hard_link_count: u32) -> GuestInventoryMetadata {
    file_on_device(path, size, mode, hard_link_count, 64768)
}

fn file_on_device(
    path: &str,
    size: u64,
    mode: u32,
    hard_link_count: u32,
    device_id: u64,
) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'f',
        size,
        mode,
        hard_link_count,
        device_id,
        link_target: String::new(),
    }
}

fn symlink(path: &str, target: &str) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'l',
        size: target.len() as u64,
        mode: 0o777,
        hard_link_count: 1,
        device_id: 64768,
        link_target: target.to_string(),
    }
}

fn special(path: &str) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'p',
        size: 0,
        mode: 0o644,
        hard_link_count: 1,
        device_id: 64768,
        link_target: String::new(),
    }
}

fn checksum(path: &str, content: &str) -> GuestChecksum {
    GuestChecksum {
        path: path.to_string(),
        sha256: digest(content),
    }
}

fn digest(content: &str) -> Digest {
    Digest::try_from(format!("sha256:{:x}", Sha256::digest(content.as_bytes())))
        .expect("valid digest")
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
    fs::create_dir_all(destination).expect("create destination");
    for entry in fs::read_dir(source).expect("read source") {
        let entry = entry.expect("directory entry");
        let file_type = entry.file_type().expect("file type");
        let child_destination = destination.join(entry.file_name());
        if file_type.is_dir() {
            copy_tree(&entry.path(), &child_destination);
        } else if file_type.is_file() {
            fs::copy(entry.path(), child_destination).expect("copy file");
        }
    }
}
