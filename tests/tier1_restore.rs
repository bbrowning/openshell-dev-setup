use std::{
    fs,
    path::{Path, PathBuf},
};

use ods::{
    manifest::{Digest, Manifest, Role},
    migration,
    plan::HostConfig,
    status::{
        expected_vm_image_identity, GatewaySandbox, GuestChecksum, GuestInventory,
        GuestInventoryMetadata, MockOpenShell, OpenShellAdapter, VmImageIdentity,
    },
    tier1::{self, Tier1BackupSelector, Tier1TemplateManifest},
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const FOREIGN_INSTANCE_ID: &str = "pre-ods-tier1";
const TARGET_INSTANCE_ID: &str = "target-instance";
const RECREATED_INSTANCE_ID: &str = "recreated-instance";

#[test]
fn restore_recreates_files_directories_modes_and_symlinks_and_records_restore() {
    let environment = environment();
    let inventory = credential_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    let created = tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    assert_eq!(created.status, tier1::Tier1VerificationStatus::Healthy);

    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();

    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup_id,
        "tier",
        &adapter,
    )
    .expect("restore preflight");
    assert_eq!(preflight.review.len(), 1, "the differing .bashrc collides");

    let summary = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup_id,
        "tier",
        &preflight.plan_hash,
    )
    .expect("restore succeeds");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.directories, 1);
    assert_eq!(summary.symlinks, 1);
    assert_eq!(summary.pinned_skipped, 1);
    assert_eq!(summary.plan_hash, preflight.plan_hash);
    assert_eq!(
        summary.verification.status,
        tier1::Tier1VerificationStatus::Healthy
    );

    let uploads = adapter.guest_uploads();
    assert_eq!(
        uploads.len(),
        2,
        "the verified archive and the symlink archive are staged"
    );
    let archive_upload = uploads
        .iter()
        .find(|(_, remote, _)| !remote.ends_with("-links.tar"))
        .expect("the restore archive is staged");
    assert_eq!(archive_upload.0, TARGET_INSTANCE_ID);
    assert!(archive_upload.1.starts_with("/sandbox/.ods-restore-"));
    let exec_calls = adapter.guest_exec_calls();
    let sha256_index = exec_calls
        .iter()
        .position(|(id, args)| {
            id == TARGET_INSTANCE_ID
                && args.first().map(String::as_str) == Some("/usr/bin/sha256sum")
                && args[1] == archive_upload.1
        })
        .expect("the staged archive is re-hashed in the guest");
    let tar_index = exec_calls
        .iter()
        .position(|(id, args)| {
            id == TARGET_INSTANCE_ID && args.first().map(String::as_str) == Some("/usr/bin/tar")
        })
        .expect("the guest tar extraction is recorded");
    assert!(
        tar_index > sha256_index,
        "extraction runs only after the staged archive is re-hashed"
    );
    let tar_args = &exec_calls[tar_index].1;
    assert!(
        tar_args
            .windows(2)
            .any(|window| window == ["--exclude", "./.bashrc"])
            && tar_args
                .windows(2)
                .any(|window| window == ["--exclude", ".bashrc"]),
        "the pinned file is excluded from extraction: {tar_args:?}"
    );
    assert!(
        !tar_args
            .windows(2)
            .any(|window| window == ["--exclude", "./project"]),
        "ordinary directories are not excluded: {tar_args:?}"
    );
    let rm_index = exec_calls
        .iter()
        .position(|(id, args)| {
            id == TARGET_INSTANCE_ID && args.first().map(String::as_str) == Some("/usr/bin/rm")
        })
        .expect("the staged archive is removed");
    assert!(rm_index > tar_index, "staging is removed after extraction");
    let symlink_upload = uploads
        .iter()
        .find(|(_, remote, _)| remote.ends_with("-links.tar"))
        .expect("the symlink archive is staged");
    assert_eq!(symlink_upload.0, TARGET_INSTANCE_ID);
    let symlink_members = archive_members(&symlink_upload.2);
    assert_eq!(symlink_members.len(), 1);
    assert_eq!(symlink_members[0].path, "project/current");
    assert_eq!(symlink_members[0].entry_type, tar::EntryType::Symlink);
    assert_eq!(symlink_members[0].link_target.as_deref(), Some("notes.txt"));

    let store = tier1::Tier1StateStore::for_home(environment.home.path());
    let state = store.read().expect("read state").expect("state");
    let target = state.find_by_name("tier").expect("target record");
    let backup_metadata = target.backup.as_ref().expect("backup metadata recorded");
    assert_eq!(backup_metadata.backup_id, backup_id);
    let restore_metadata = target.restore.as_ref().expect("restore metadata recorded");
    assert_eq!(restore_metadata.backup_id, backup_id);
    assert_eq!(restore_metadata.plan_hash, preflight.plan_hash);
    assert_eq!(target.instance_id, TARGET_INSTANCE_ID);
    assert!(adapter
        .guest_sync_calls()
        .contains(&TARGET_INSTANCE_ID.to_string()));
}

#[test]
fn restore_streams_extract_with_gnu_tar_like_the_guest_would() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let environment = environment();
    let inventory = credential_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("preflight passes");
    tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &preflight.plan_hash,
    )
    .expect("restore succeeds");

    let uploads = adapter.guest_uploads();
    let archive_upload = uploads
        .iter()
        .find(|(_, remote, _)| !remote.ends_with("-links.tar"))
        .expect("the restore archive is staged");
    assert_eq!(archive_upload.0, TARGET_INSTANCE_ID);
    let extraction = tempfile::tempdir().expect("extraction root");
    let staged = extraction.path().join("backup.tar");
    fs::write(&staged, &archive_upload.2).expect("staged archive written");
    let destination = extraction.path().join("restore");
    fs::create_dir(&destination).expect("restore destination");
    let exec_calls = adapter.guest_exec_calls();
    let tar_args = exec_calls
        .iter()
        .find(|(id, args)| {
            id == TARGET_INSTANCE_ID && args.first().map(String::as_str) == Some("/usr/bin/tar")
        })
        .map(|(_, args)| args.clone())
        .expect("tar extraction is recorded");
    let local_args = tar_args
        .iter()
        .map(|arg| {
            if arg == "/sandbox" {
                destination.display().to_string()
            } else if arg.starts_with("/sandbox/.ods-restore-") {
                staged.display().to_string()
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>();
    let output = Command::new("/usr/bin/tar")
        .args(&local_args[1..])
        .output()
        .expect("gnu tar runs");
    assert!(
        output.status.success(),
        "gnu tar rejected the extraction: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let symlink_upload = uploads
        .iter()
        .find(|(_, remote, _)| remote.ends_with("-links.tar"))
        .expect("the symlink archive is staged");
    let links_staged = extraction.path().join("links.tar");
    fs::write(&links_staged, &symlink_upload.2).expect("symlink archive written");
    let exec_calls = adapter.guest_exec_calls();
    let links_tar_call = exec_calls
        .iter()
        .find(|(id, args)| {
            id == TARGET_INSTANCE_ID
                && args.first().map(String::as_str) == Some("/usr/bin/tar")
                && args.iter().any(|arg| arg.ends_with("-links.tar"))
        })
        .map(|(_, args)| args.clone())
        .expect("symlink extraction is recorded");
    let local_links_args = links_tar_call
        .iter()
        .map(|arg| {
            if arg == "/sandbox" {
                destination.display().to_string()
            } else if arg.ends_with("-links.tar") {
                links_staged.display().to_string()
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>();
    let output = Command::new("/usr/bin/tar")
        .args(&local_links_args[1..])
        .output()
        .expect("gnu tar runs");
    assert!(
        output.status.success(),
        "gnu tar rejected the symlink extraction: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let root = &destination;
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::read(root.join("project/notes.txt")).expect("restored file"),
        b"ordinary user content\n"
    );
    assert_eq!(
        fs::symlink_metadata(root.join("project/notes.txt"))
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        fs::symlink_metadata(root.join("project"))
            .expect("directory metadata")
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert!(
        !root.join(".bashrc").exists(),
        "the pinned file is never extracted"
    );
    assert_eq!(
        fs::read_link(root.join("project/current")).expect("restored symlink"),
        PathBuf::from("notes.txt")
    );
}

#[test]
fn restore_fails_closed_on_plan_hash_mismatch_before_any_write() {
    let environment = environment();
    let inventory = ordinary_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");

    let error = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &digest(b"not-the-accepted-plan-hash"),
    )
    .expect_err("a mismatched plan hash must fail closed");
    assert!(
        error
            .to_string()
            .contains("does not match the restore plan"),
        "{error}"
    );
    assert!(
        adapter.guest_uploads().is_empty(),
        "no archive bytes may reach the guest"
    );
    assert!(
        adapter.guest_exec_calls().is_empty(),
        "no guest command may run"
    );
    assert!(
        !adapter
            .guest_sync_calls()
            .contains(&TARGET_INSTANCE_ID.to_string()),
        "the target is never synced"
    );
    let store = tier1::Tier1StateStore::for_home(environment.home.path());
    let state = store.read().expect("read state").expect("state");
    assert!(state
        .find_by_name("tier")
        .expect("target")
        .restore
        .is_none());
}

#[test]
fn restore_fails_closed_on_a_corrupt_archive_before_any_write() {
    let environment = environment();
    let inventory = ordinary_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let plan = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("accepted restore plan");

    corrupt_archive(&backup.backup.archive_path);

    let error = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &plan.plan_hash,
    )
    .expect_err("a corrupt archive must fail closed");
    assert!(
        error
            .to_string()
            .contains("source backup archive checksum does not match the manifest"),
        "{error}"
    );
    assert!(
        adapter.guest_uploads().is_empty(),
        "no archive bytes may reach the guest"
    );
    assert!(
        adapter.guest_exec_calls().is_empty(),
        "no guest command may run"
    );
    assert!(
        !adapter
            .guest_sync_calls()
            .contains(&TARGET_INSTANCE_ID.to_string()),
        "the target is never synced"
    );
    let store = tier1::Tier1StateStore::for_home(environment.home.path());
    let state = store.read().expect("read state").expect("state");
    assert!(state
        .find_by_name("tier")
        .expect("target")
        .restore
        .is_none());
}

#[test]
fn restore_fails_closed_when_a_target_symlink_would_be_traversed() {
    let environment = environment();
    let inventory = traversal_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(
        TARGET_INSTANCE_ID,
        vec![GuestInventory {
            metadata: vec![directory("/sandbox"), symlink("/sandbox/link2", "/etc")],
            checksums: Vec::new(),
        }],
    )
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("preflight passes; the topology problem is only visible in the target");

    let error = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &preflight.plan_hash,
    )
    .expect_err("a target symlink in the restore path must fail closed");
    assert!(
        error.to_string().contains("traverses the target symlink")
            || error.to_string().contains("non-directory"),
        "{error}"
    );
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());
}

#[test]
fn restore_fails_closed_when_a_parent_directory_is_missing() {
    let environment = environment();
    let inventory = missing_parent_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("preflight passes");

    let error = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &preflight.plan_hash,
    )
    .expect_err("a missing parent directory must fail closed");
    assert!(
        error.to_string().contains("missing its parent directory"),
        "{error}"
    );
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());
}

#[test]
fn restore_fails_closed_without_a_managed_target() {
    let environment = environment();
    let inventory = ordinary_inventory();
    let adapter = build_adapter(&environment, vec![foreign_tier1()])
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
    .expect("foreign source backup");

    let error = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &digest(b"any-plan-hash"),
    )
    .expect_err("an unmanaged target must fail closed");
    assert!(
        error
            .to_string()
            .contains("tier1 sandbox name 'tier' is not managed"),
        "{error}"
    );
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());
}

fn create_target(environment: &Environment, name: &str, gateway_name: &str, instance_id: &str) {
    let creator =
        build_adapter(environment, vec![foreign_tier1()]).with_created_instance_id(instance_id);
    tier1::create(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        name,
        Some(gateway_name),
        &creator,
        &creator,
    )
    .expect("create managed target");
}

struct Environment {
    _repository: tempfile::TempDir,
    home: tempfile::TempDir,
    repository_root: PathBuf,
    manifest: Manifest,
    templates: Tier1TemplateManifest,
    host_config: HostConfig,
}

fn environment() -> Environment {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    copy_repository_fixture(Path::new(REPOSITORY_ROOT), &repository_root);
    let manifest = Manifest::load(&repository_root).expect("legacy manifest");
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("transitional manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let home = tempfile::tempdir().expect("temporary home");

    Environment {
        _repository: repository,
        home,
        repository_root,
        manifest,
        templates,
        host_config,
    }
}

fn build_adapter(environment: &Environment, sandboxes: Vec<GatewaySandbox>) -> MockOpenShell {
    MockOpenShell::pre_ods_repository(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
    )
    .expect("mock adapter")
    .with_sandboxes(sandboxes)
}

fn healthy_adapter(environment: &Environment, sandboxes: Vec<GatewaySandbox>) -> MockOpenShell {
    let repository_root = &environment.repository_root;
    let manifest = &environment.manifest;
    let host_config = &environment.host_config;
    let adapter = build_adapter(environment, sandboxes)
        .with_base_policy(base_policy_text(repository_root, manifest))
        .with_effective_policy(effective_policy_text(manifest))
        .with_tool_versions(tool_json(repository_root));
    let mut adapter = with_guest_files(adapter, repository_root, manifest);
    let managed_ids = adapter
        .list_sandboxes()
        .expect("sandboxes")
        .into_iter()
        .filter(|sandbox| sandbox.id != FOREIGN_INSTANCE_ID)
        .map(|sandbox| sandbox.id)
        .collect::<Vec<_>>();
    for instance_id in managed_ids {
        adapter = adapter.with_vm_image_identity_for_sandbox(
            instance_id,
            expected_identity(manifest, host_config),
        );
    }
    adapter
}

fn with_guest_files(
    mut adapter: MockOpenShell,
    repository_root: &Path,
    manifest: &Manifest,
) -> MockOpenShell {
    let mut files = vec![manifest.guest_adapter.clone()];
    files.extend(manifest.guest_files.iter().cloned());
    for file in files {
        let source = file.source.as_ref().trim_start_matches("repo://");
        let contents = fs::read(repository_root.join(source)).expect("guest file");
        let hash = format!("sha256:{:x}", Sha256::digest(&contents));
        adapter = adapter.with_guest_file(file.destination.as_ref(), hash, file.mode.as_ref());
    }
    adapter
}

fn expected_identity(manifest: &Manifest, host_config: &HostConfig) -> VmImageIdentity {
    VmImageIdentity {
        image_reference: manifest.image_reference(),
        image_identity: expected_vm_image_identity(
            &manifest.openshell_cli.version,
            &manifest.image.index_digest,
            &host_config.vm.image_account,
        ),
    }
}

fn base_policy_text(repository_root: &Path, manifest: &Manifest) -> String {
    let policy = manifest.role_policy(Role::Default).expect("default policy");
    let path = policy.source.as_ref().trim_start_matches("repo://");
    fs::read_to_string(repository_root.join(path)).expect("base policy")
}

fn effective_policy_text(manifest: &Manifest) -> String {
    let mut policy = String::from(
        "version: 1\nnetwork_policies:\n  web_broad:\n    name: web-broad-https\n  mise_tooling:\n    name: mise-tooling\n",
    );
    for provider in &manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers
    {
        let key = provider
            .provider_name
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
        policy.push_str(&format!("  _provider_{key}:\n    name: _provider_{key}\n"));
    }
    policy
}

fn tool_json(repository_root: &Path) -> String {
    let config_text =
        fs::read_to_string(repository_root.join("guest/mise/config.toml")).expect("mise config");
    let config: toml::Table = toml::from_str(&config_text).expect("parse mise config");
    let tools = config
        .get("tools")
        .and_then(toml::Value::as_table)
        .expect("tools table");
    let mut output = String::from("{");
    for (index, (name, expected)) in tools.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        let expected = expected.as_str().expect("tool version");
        output.push_str(&format!(
            "\"{name}\":[{{\"version\":\"1.0.0\",\"requested_version\":\"{expected}\",\"installed\":true,\"active\":true}}]"
        ));
    }
    output.push_str("}\n");
    output
}

fn foreign_tier1() -> GatewaySandbox {
    gateway(FOREIGN_INSTANCE_ID, "tier1")
}

fn gateway(instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn managed_gateway(manifest: &Manifest, instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: provider_names(manifest).into_iter().collect(),
    }
}

fn provider_names(manifest: &Manifest) -> std::collections::BTreeSet<String> {
    manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect()
}

fn fresh_target_inventory() -> GuestInventory {
    GuestInventory {
        metadata: vec![directory("/sandbox")],
        checksums: Vec::new(),
    }
}

fn credential_inventory() -> GuestInventory {
    let bashrc = b"alias ll='ls -al'\n";
    inventory(vec![
        ("/sandbox/.bashrc", bashrc.as_slice()),
        (
            "/sandbox/project/notes.txt",
            b"ordinary user content\n".as_slice(),
        ),
    ])
    .with_symlink("/sandbox/project/current", "notes.txt")
}

trait InventoryExt {
    fn with_symlink(self, path: &str, target: &str) -> GuestInventory;
}

impl InventoryExt for GuestInventory {
    fn with_symlink(mut self, path: &str, target: &str) -> GuestInventory {
        self.metadata.push(symlink(path, target));
        self.metadata
            .sort_by(|left, right| left.path.cmp(&right.path));
        self
    }
}

fn ordinary_inventory() -> GuestInventory {
    inventory(vec![(
        "/sandbox/notes.txt",
        b"ordinary user content\n".as_slice(),
    )])
}

fn traversal_inventory() -> GuestInventory {
    inventory(vec![
        ("/sandbox/link2/evil.txt", b"evil\n".as_slice()),
        ("/sandbox/keep.txt", b"ordinary\n".as_slice()),
    ])
}

fn missing_parent_inventory() -> GuestInventory {
    // A file whose parent directory is not recorded anywhere; the restore
    // precheck must fail closed rather than let the guest create it.
    GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            file("/sandbox/a/b/evil.txt", b"evil\n".len() as u64, 0o644),
        ],
        checksums: vec![checksum("/sandbox/a/b/evil.txt", b"evil\n")],
    }
}

fn inventory(files: Vec<(&str, &[u8])>) -> GuestInventory {
    let mut metadata = vec![directory("/sandbox")];
    let mut checksums = Vec::new();
    for (path, contents) in files {
        if let Some(parent) = Path::new(path).parent() {
            let parent = parent.to_string_lossy().to_string();
            if parent != "/sandbox" && !metadata.iter().any(|entry| entry.path == parent) {
                metadata.push(directory(&parent));
            }
        }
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

fn checksum(path: &str, contents: &[u8]) -> GuestChecksum {
    GuestChecksum {
        path: path.to_string(),
        sha256: digest(contents),
    }
}

fn digest(contents: &[u8]) -> Digest {
    Digest::try_from(format!("sha256:{:x}", Sha256::digest(contents))).expect("valid digest")
}

fn corrupt_archive(archive_path: &Path) {
    let mut bytes = fs::read(archive_path).expect("backup archive");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(archive_path, bytes).expect("corrupt the backup archive");
}

fn file_contents(path: &str) -> Vec<u8> {
    match path {
        "/sandbox/.bashrc" => b"alias ll='ls -al'\n".to_vec(),
        "/sandbox/notes.txt" => b"ordinary user content\n".to_vec(),
        "/sandbox/keep.txt" => b"ordinary\n".to_vec(),
        "/sandbox/project/notes.txt" => b"ordinary user content\n".to_vec(),
        "/sandbox/link2/evil.txt" => b"evil\n".to_vec(),
        "/sandbox/a/b/evil.txt" => b"evil\n".to_vec(),
        _ => panic!("no fixture contents for {path}"),
    }
}

fn backup_archive(inventory: &GuestInventory) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in &inventory.metadata {
        match entry.file_type {
            'd' => {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                header.set_mode(entry.mode);
                header.set_cksum();
                let member = archive_member(&entry.path);
                builder
                    .append_data(&mut header, member, std::io::empty())
                    .expect("directory member");
            }
            'f' => {
                let bytes = file_contents(&entry.path);
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(bytes.len() as u64);
                header.set_mode(entry.mode);
                header.set_cksum();
                let member = archive_member(&entry.path);
                builder
                    .append_data(&mut header, member, bytes.as_slice())
                    .expect("file member");
            }
            'l' => {}
            other => panic!("unexpected inventory file type {other}"),
        }
    }
    builder.into_inner().expect("backup archive")
}

fn archive_member(path: &str) -> String {
    if path == "/sandbox" {
        return ".".to_string();
    }
    format!("./{}", path.strip_prefix("/sandbox/").expect("guest path"))
}

#[derive(Debug, PartialEq, Eq)]
struct ArchiveMember {
    path: String,
    entry_type: tar::EntryType,
    contents: Vec<u8>,
    link_target: Option<String>,
}

fn archive_members(archive: &[u8]) -> Vec<ArchiveMember> {
    let mut archive = tar::Archive::new(archive);
    let mut members = Vec::new();
    for entry in archive.entries().expect("archive entries") {
        let mut entry = entry.expect("archive entry");
        let path = entry
            .path()
            .expect("member path")
            .to_string_lossy()
            .trim_start_matches("./")
            .to_string();
        let entry_type = entry.header().entry_type();
        let link_target = entry
            .link_name()
            .expect("link target")
            .map(|target| target.to_string_lossy().to_string());
        let mut contents = Vec::new();
        use std::io::Read;
        entry
            .by_ref()
            .read_to_end(&mut contents)
            .expect("member contents");
        members.push(ArchiveMember {
            path,
            entry_type,
            contents,
            link_target,
        });
    }
    members
}

fn copy_repository_fixture(source_root: &Path, destination_root: &Path) {
    fs::create_dir_all(destination_root).expect("destination root");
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

#[test]
fn restore_into_recreated_target_binds_to_the_new_instance() {
    let environment = environment();
    create_target(&environment, "tier", "ods-tier-one", "instance-one");
    let adapter_a = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, "instance-one", "ods-tier-one"),
        ],
    );
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter_a,
        "tier",
    )
    .expect("first target verified");
    let store = tier1::Tier1StateStore::for_home(environment.home.path());
    tier1::rename(&store, "tier", "tier-retired").expect("rename first target");

    create_target(&environment, "tier", "ods-tier-two", RECREATED_INSTANCE_ID);
    let inventory = ordinary_inventory();
    let adapter_b = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, "instance-one", "ods-tier-one"),
            managed_gateway(&environment.manifest, RECREATED_INSTANCE_ID, "ods-tier-two"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(RECREATED_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter_b,
        "tier",
    )
    .expect("recreated target verified");

    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter_b,
    )
    .expect("foreign source backup");
    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter_b,
    )
    .expect("preflight resolves the recreated target");
    assert_eq!(preflight.target_instance_id, RECREATED_INSTANCE_ID);

    let summary = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter_b,
        &backup.backup.manifest.backup_id,
        "tier",
        &preflight.plan_hash,
    )
    .expect("restore into the recreated target");
    assert_eq!(summary.target_instance_id, RECREATED_INSTANCE_ID);
    assert!(adapter_b
        .guest_uploads()
        .iter()
        .all(|(instance_id, _, _)| instance_id == RECREATED_INSTANCE_ID));

    let state = store.read().expect("read state").expect("state");
    let retired = state.find_by_name("tier-retired").expect("retired record");
    assert!(retired.restore.is_none(), "the retired record is untouched");
    assert_eq!(retired.instance_id, "instance-one");
    let recreated = state.find_by_name("tier").expect("recreated record");
    assert_eq!(recreated.instance_id, RECREATED_INSTANCE_ID);
    assert_eq!(
        recreated.restore.as_ref().map(|restore| &restore.plan_hash),
        Some(&preflight.plan_hash)
    );
}

#[test]
fn restore_skips_symlinks_at_managed_paths() {
    let environment = environment();
    let inventory = GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            symlink("/sandbox/.bashrc", "elsewhere"),
            file(
                "/sandbox/notes.txt",
                b"ordinary user content\n".len() as u64,
                0o644,
            ),
        ],
        checksums: vec![checksum("/sandbox/notes.txt", b"ordinary user content\n")],
    };
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        &adapter,
    )
    .expect("preflight passes");

    let summary = tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &preflight.plan_hash,
    )
    .expect("restore succeeds");
    assert_eq!(
        summary.symlinks, 0,
        "the managed path keeps the target file"
    );
    assert_eq!(summary.pinned_skipped, 1);
    assert!(
        adapter
            .guest_uploads()
            .iter()
            .all(|(_, remote, _)| !remote.ends_with("-links.tar")),
        "no symlink archive is staged"
    );
}

fn restore_after_verification(
    environment: &Environment,
    adapter: &MockOpenShell,
) -> Result<tier1::Tier1RestoreSummary, ods::tier1::Tier1Error> {
    let inventory = ordinary_inventory();
    let backup = tier1::backup(
        environment.home.path(),
        Tier1BackupSelector::Instance(FOREIGN_INSTANCE_ID),
        adapter,
    )
    .expect("foreign source backup");
    let preflight = migration::restore_preflight(
        &environment.repository_root,
        environment.home.path(),
        &backup.backup.manifest.backup_id,
        "tier",
        adapter,
    )
    .expect("preflight passes");
    let _ = inventory;
    tier1::restore(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        adapter,
        &backup.backup.manifest.backup_id,
        "tier",
        &preflight.plan_hash,
    )
}

#[test]
fn restore_fails_closed_when_the_staged_archive_sha256_mismatches() {
    let environment = environment();
    let inventory = ordinary_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory))
    .with_sha256sum_override("0".repeat(64));
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let error = restore_after_verification(&environment, &adapter)
        .expect_err("a tampered staged archive must fail closed");
    assert!(error.to_string().contains("sha256"), "{error}");
    let exec_calls = adapter.guest_exec_calls();
    assert!(
        exec_calls
            .iter()
            .all(|(_, args)| args.first().map(String::as_str) != Some("/usr/bin/tar")),
        "extraction must not run on a re-hash mismatch"
    );
    assert!(
        exec_calls
            .iter()
            .any(|(_, args)| args.first().map(String::as_str) == Some("/usr/bin/rm")),
        "the staged archive is removed even on a re-hash mismatch"
    );
}

#[test]
fn restore_fails_closed_when_the_guest_lacks_disk_space() {
    let environment = environment();
    let inventory = ordinary_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory))
    .with_df_available_kbytes(1);
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let error = restore_after_verification(&environment, &adapter)
        .expect_err("insufficient disk space must fail closed");
    assert!(error.to_string().contains("free space"), "{error}");
    assert!(
        adapter.guest_uploads().is_empty(),
        "nothing is staged when the guest lacks space"
    );
}

#[test]
fn restore_removes_the_staged_archive_when_extraction_fails() {
    let environment = environment();
    let inventory = ordinary_inventory();
    create_target(&environment, "tier", "ods-target", TARGET_INSTANCE_ID);
    let adapter = healthy_adapter(
        &environment,
        vec![
            foreign_tier1(),
            managed_gateway(&environment.manifest, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        FOREIGN_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(FOREIGN_INSTANCE_ID, backup_archive(&inventory))
    .with_tar_failure();
    tier1::verify(
        &environment.repository_root,
        &environment.templates,
        &environment.host_config,
        environment.home.path(),
        &adapter,
        "tier",
    )
    .expect("target verified");
    let error = restore_after_verification(&environment, &adapter)
        .expect_err("a guest tar failure must surface");
    assert!(error.to_string().contains("tar"), "{error}");
    let exec_calls = adapter.guest_exec_calls();
    assert!(
        exec_calls
            .iter()
            .any(|(_, args)| args.first().map(String::as_str) == Some("/usr/bin/rm")),
        "staging is removed even when extraction fails"
    );
}
