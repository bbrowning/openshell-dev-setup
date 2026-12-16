use std::{
    fs,
    os::unix::fs::PermissionsExt,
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
    assert!(
        error.to_string().contains("/sandbox/project/notes.txt"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn quiesced_backup_creates_and_verifies_an_atomic_host_artifact() {
    let source = backup_source_pass();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let state_before =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state before");
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let adapter = adapter.with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));

    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("quiesced backup");

    assert!(backup.archive_path.starts_with(
        environment
            .home
            .path()
            .join(".local/state/ods/backups/tier1")
    ));
    assert_eq!(backup.manifest.source_instance_id, SOURCE_INSTANCE_ID);
    assert_eq!(backup.manifest.source_name, "tier1");
    assert_eq!(backup.manifest.target_instance_id, TARGET_INSTANCE_ID);
    assert_eq!(backup.manifest.target_name, "ods-tier1-default");
    assert_eq!(backup.manifest.source_root, "/sandbox");
    assert_eq!(backup.manifest.quiescence_passes, 3);
    assert_eq!(backup.manifest.files.len(), 4);
    assert_eq!(backup.manifest.directories.len(), 5);
    assert_eq!(backup.manifest.excluded.len(), 2);
    assert!(backup
        .manifest
        .excluded
        .iter()
        .any(|entry| entry.path.as_ref() == "/sandbox/.ssh/id_rsa"
            && entry.reason == migration::ExclusionReason::CredentialShaped));
    assert!(backup
        .manifest
        .excluded
        .iter()
        .any(|entry| entry.path.as_ref() == "/sandbox/.bashrc"
            && entry.reason == migration::ExclusionReason::ManifestManaged));
    assert!(!backup
        .manifest
        .files
        .iter()
        .any(|record| record.path.as_ref() == "/sandbox/.ssh/id_rsa"
            || record.path.as_ref() == "/sandbox/.bashrc"));
    assert!(backup.manifest.archive_size > 0);

    let archive_metadata = fs::metadata(&backup.archive_path).expect("archive metadata");
    let manifest_metadata = fs::metadata(&backup.manifest_path).expect("manifest metadata");
    assert!(archive_metadata.is_file());
    assert!(manifest_metadata.is_file());
    assert_eq!(archive_metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(manifest_metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(backup.archive_path.parent().expect("backup parent"))
            .expect("backup parent metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let verified = migration::verify_backup(&backup.archive_path, &backup.manifest_path)
        .expect("backup verification");
    assert_eq!(verified, backup.manifest);
    let state_after =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state after");
    assert_eq!(state_before, state_after);
    assert!(adapter.executed_plan_commands().is_empty());
    assert!(backup
        .manifest
        .human_readable(&backup.archive_path)
        .contains("Status: verified"));
}

#[test]
fn quiesced_backup_is_idempotent_for_identical_verified_content() {
    let source = backup_source_pass();
    let environment = environment(
        vec![
            source.clone(),
            source.clone(),
            source.clone(),
            source.clone(),
            source.clone(),
            source.clone(),
        ],
        vec![target_pass(), target_pass()],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let adapter = adapter.with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));

    let first = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("first backup");
    let second = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("second backup");

    assert_eq!(first.archive_path, second.archive_path);
    assert_eq!(first.manifest_path, second.manifest_path);
    assert_eq!(first.manifest.backup_id, second.manifest.backup_id);
}

#[test]
fn quiescence_drift_during_backup_stream_fails_closed_without_publishing() {
    let source = backup_source_pass();
    let mut changed_pass = source.clone();
    changed_pass
        .checksums
        .iter_mut()
        .find(|checksum| checksum.path == "/sandbox/project/notes.txt")
        .expect("user checksum")
        .sha256 = digest("changed");
    let environment = environment(
        vec![source.clone(), source.clone(), changed_pass],
        vec![target_pass(), target_pass()],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));

    let error = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect_err("post-stream drift must fail");

    assert!(
        error
            .to_string()
            .contains("foreign source inventory changed during the backup stream"),
        "{error}"
    );
    assert_no_published_backup(environment.home.path());
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn quiesced_backup_records_a_symlink_without_archiving_or_following_it() {
    let mut source = backup_source_pass();
    source.metadata.push(symlink("/sandbox/link", "target"));
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));

    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("symlink source must be recorded without archiving");

    assert_eq!(backup.manifest.symlinks.len(), 1);
    assert_eq!(backup.manifest.symlinks[0].path.as_ref(), "/sandbox/link");
    assert_eq!(backup.manifest.symlinks[0].target, "target");
    assert_eq!(backup.manifest.symlinks[0].size, 6);
    assert!(
        migration::verify_backup(&backup.archive_path, &backup.manifest_path)
            .expect("symlink-recording backup verification")
            .symlinks
            .len()
            == 1
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn quiesced_backup_rejects_a_symlink_archive_entry() {
    let mut source = backup_source_pass();
    let link = symlink("/sandbox/link", "target");
    source.metadata.push(link.clone());
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let archive = backup_archive_with_symlink(&source, &link);
    let adapter = adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, archive);

    let error = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect_err("archive symlinks must fail");

    assert!(
        error.to_string().contains("backup verification failed")
            && error.to_string().contains("non-regular entry"),
        "{error}"
    );
    assert_no_published_backup(environment.home.path());
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn checksummed_migration_plan_validates_backup_and_reports_blocking_collisions() {
    let source = backup_source_pass();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");
    let state_before =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state before planning");

    let plan = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("checksummed migration plan");

    assert!(plan.read_only);
    assert_eq!(plan.source_instance_id, SOURCE_INSTANCE_ID);
    assert_eq!(plan.source_name, "tier1");
    assert_eq!(plan.target_instance_id, TARGET_INSTANCE_ID);
    assert_eq!(plan.target_name, "ods-tier1-default");
    assert_eq!(plan.backup.archive_sha256, backup.manifest.archive_sha256);
    assert_eq!(plan.backup.backup_hash, backup.manifest.backup_hash);
    assert_eq!(
        plan.counts,
        migration::MigrationPlanCounts {
            backup_files: 4,
            backup_directories: 5,
            backup_symlinks: 0,
            backup_excluded: 2,
            target_files: 2,
            target_directories: 1,
            target_symlinks: 0,
            target_excluded: 0,
            collisions: 1,
            commands: 2,
        }
    );
    assert!(plan.blocking);
    assert_eq!(plan.collisions.len(), 1);
    assert_eq!(
        plan.collisions[0].path.as_ref(),
        "/sandbox/project/notes.txt"
    );
    assert!(plan.collisions[0].blocking);
    assert!(matches!(
        plan.collisions[0].source,
        migration::BackupPlanRecord::File(_)
    ));
    assert!(matches!(
        plan.collisions[0].target,
        migration::TargetPlanRecord::File(_)
    ));
    assert_eq!(plan.commands.len(), 2);
    assert_eq!(
        plan.commands[0].argv(),
        vec![
            "ods".to_string(),
            "t1".to_string(),
            "migration-restore".to_string(),
            "--instance".to_string(),
            SOURCE_INSTANCE_ID.to_string(),
            "--backup-sha256".to_string(),
            backup.manifest.archive_sha256.to_string(),
        ]
    );
    assert_eq!(
        plan.commands[1].argv(),
        vec![
            "ods".to_string(),
            "t1".to_string(),
            "migration-verify".to_string(),
            "--instance".to_string(),
            TARGET_INSTANCE_ID.to_string(),
            "--backup-sha256".to_string(),
            backup.manifest.archive_sha256.to_string(),
        ]
    );
    assert_eq!(plan.commands_executed, 0);
    assert!(plan.backup.excluded.iter().any(|exclusion| exclusion.origin
        == migration::ExclusionOrigin::Backup
        && exclusion.path.as_ref() == "/sandbox/.ssh/id_rsa"));
    let state_after =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state after planning");
    assert_eq!(state_before, state_after);
    assert!(adapter.executed_plan_commands().is_empty());
    assert!(plan
        .human_readable()
        .contains("Mode: read-only planning; no commands executed"));
    assert!(plan.human_readable().contains("Collision status: blocking"));
    assert!(plan.human_readable().contains("Commands executed: 0"));
}

#[test]
fn checksummed_migration_plan_records_allowlisted_target_toolchain_symlinks() {
    let mut source = backup_source_pass();
    source.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    source
        .metadata
        .push(symlink("/sandbox/.cargo/bin/cargo", "rustup"));
    let target = target_with_cargo_symlink("rustup");
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target.clone(), target],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");

    let plan = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("checksummed migration plan");

    assert_eq!(plan.schema_version, 2);
    assert_eq!(
        plan.counts,
        migration::MigrationPlanCounts {
            backup_files: 4,
            backup_directories: 7,
            backup_symlinks: 1,
            backup_excluded: 2,
            target_files: 3,
            target_directories: 3,
            target_symlinks: 1,
            target_excluded: 0,
            collisions: 1,
            commands: 2,
        }
    );
    assert_eq!(plan.collisions.len(), 1);
    let symlink = plan
        .target
        .records
        .iter()
        .find_map(|record| match record {
            migration::TargetPlanRecord::Symlink(record) => Some(record.clone()),
            _ => None,
        })
        .expect("target symlink record");
    assert_eq!(symlink.path.as_ref(), "/sandbox/.cargo/bin/cargo");
    assert_eq!(symlink.size, 6);
    assert_eq!(symlink.mode, "0777");
    assert_eq!(symlink.target, "rustup");
    assert_eq!(
        symlink.classification,
        migration::ContentClassification::ToolCache
    );
    assert_eq!(plan.commands_executed, 0);
    assert!(plan
        .human_readable()
        .contains("/sandbox/.cargo/bin/cargo -> rustup [size=6, mode=0777]"));
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn checksummed_migration_plan_accepts_reviewed_mise_symlink_families() {
    let source = backup_source_pass();
    let target = target_with_mise_links();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target.clone(), target],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");

    let plan = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("checksummed migration plan");

    assert_eq!(plan.counts.target_symlinks, 5);
    let symlinks_by_path = plan
        .target
        .records
        .iter()
        .filter_map(|record| match record {
            migration::TargetPlanRecord::Symlink(record) => {
                Some((record.path.as_ref().to_string(), record.clone()))
            }
            _ => None,
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let alias = &symlinks_by_path["/sandbox/.local/share/mise/installs/ast-grep/0"];
    assert_eq!(alias.target, "./0.51.4");
    assert_eq!(
        alias.classification,
        migration::ContentClassification::ToolCache
    );
    let shim = &symlinks_by_path["/sandbox/.local/share/mise/shims/ast-grep"];
    assert_eq!(shim.target, "/usr/local/bin/mise");
    assert_eq!(
        symlinks_by_path["/sandbox/.local/share/mise/installs/rust/1.100.1"].target,
        "/sandbox/.cargo/bin"
    );
    assert_eq!(
        symlinks_by_path["/sandbox/.local/share/mise/installs/rust/global"].target,
        "./1.100.1"
    );
    assert_eq!(
        symlinks_by_path["/sandbox/.local/state/mise/tracked-configs/a919b743b2027757"].target,
        "/sandbox/.config/mise/config.toml"
    );
    assert_eq!(plan.commands_executed, 0);
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn checksummed_migration_plan_accepts_reviewed_agent_launcher_chains() {
    let source = backup_source_pass();
    let target = target_with_agent_launcher_links();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target.clone(), target],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");

    let plan = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("checksummed migration plan");

    assert_eq!(plan.counts.target_symlinks, 4);
    assert_eq!(plan.commands_executed, 0);
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn checksummed_migration_plan_reports_blocking_symlink_remediation() {
    let mut source = backup_source_pass();
    source.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    source
        .metadata
        .push(symlink("/sandbox/.cargo/bin/cargo", "other"));
    let target = target_with_cargo_symlink("rustup");
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target.clone(), target],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");

    let plan = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("checksummed migration plan");

    assert!(plan.blocking);
    assert_eq!(plan.counts.collisions, 2);
    let collision = plan
        .collisions
        .iter()
        .find(|collision| collision.path.as_ref() == "/sandbox/.cargo/bin/cargo")
        .expect("symlink collision");
    assert!(collision.blocking);
    assert!(matches!(
        collision.source,
        migration::BackupPlanRecord::Symlink(_)
    ));
    assert!(matches!(
        collision.target,
        migration::TargetPlanRecord::Symlink(_)
    ));
    assert_eq!(plan.commands.len(), 2);
    assert_eq!(plan.commands_executed, 0);
    assert!(adapter.executed_plan_commands().is_empty());
    assert!(plan
        .human_readable()
        .contains("resolve every collision before migration execution"));
}

#[test]
fn checksummed_migration_plan_rejects_an_unaccepted_backup_checksum() {
    let source = backup_source_pass();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");

    let error = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &digest("not the accepted backup"),
        &adapter,
    )
    .expect_err("unaccepted backup checksum must fail");

    assert!(
        error
            .to_string()
            .contains("accepted backup directory is missing"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn checksummed_migration_plan_rejects_a_corrupt_accepted_archive_without_extraction() {
    let source = backup_source_pass();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let archive = backup_archive(&source);
    let adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, archive.clone());
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect("accepted backup");
    let mut corrupted_archive = fs::read(&backup.archive_path).expect("archive contents");
    let corrupt_index = corrupted_archive.len() / 2;
    corrupted_archive[corrupt_index] ^= 0xff;
    fs::write(&backup.archive_path, corrupted_archive).expect("corrupt archive");

    let error = migration::checksummed_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect_err("corrupt accepted archive must fail");

    assert!(
        error
            .to_string()
            .contains("backup archive checksum does not match the manifest"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
}

#[test]
fn checksummed_migration_plan_fails_closed_on_unsafe_target_state() {
    let source = backup_source_pass();
    let special_target = GuestInventory {
        metadata: vec![directory("/sandbox"), special("/sandbox/pipe")],
        checksums: Vec::new(),
    };
    let duplicate_target = GuestInventory {
        metadata: vec![directory("/sandbox"), directory("/sandbox")],
        checksums: Vec::new(),
    };
    let mut incomplete_target = target_pass();
    incomplete_target
        .metadata
        .push(file("/sandbox/incomplete.txt", 1, 0o644, 1));

    let cases = [
        (
            "special file",
            vec![special_target.clone(), special_target],
            "guest inventory rejects a special file",
        ),
        (
            "duplicate path",
            vec![duplicate_target.clone(), duplicate_target],
            "guest inventory contains a duplicate path",
        ),
        (
            "incomplete checksum",
            vec![incomplete_target.clone(), incomplete_target],
            "mock OpenShell has no checksum",
        ),
    ];

    for (name, target_inventories, expected_error) in cases {
        let environment = environment(
            vec![source.clone(), source.clone(), source.clone()],
            target_inventories,
        );
        let adapter = adapter(&environment)
            .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
        let backup = migration::quiesced_backup(
            &environment.repository_root,
            &environment.manifest,
            &environment.host_config,
            environment.home.path(),
            SOURCE_INSTANCE_ID,
            &adapter,
        )
        .expect("accepted backup");

        let error = migration::checksummed_migration_plan(
            &environment.repository_root,
            &environment.manifest,
            &environment.host_config,
            environment.home.path(),
            SOURCE_INSTANCE_ID,
            &backup.manifest.archive_sha256,
            &adapter,
        )
        .expect_err(&format!("{name} target must fail"));

        assert!(
            error.to_string().contains(expected_error),
            "{name}: {error}"
        );
        assert!(adapter.executed_plan_commands().is_empty());
    }
}

#[test]
fn checksummed_migration_plan_fails_closed_on_target_symlink_state() {
    let source = backup_source_pass();
    let mut unknown_target = target_pass();
    unknown_target
        .metadata
        .push(symlink("/sandbox/project/link", "target"));
    let mut arbitrary_internal_target = target_pass();
    arbitrary_internal_target.metadata.push(symlink(
        "/sandbox/project/link",
        "/sandbox/project/notes.txt",
    ));
    let mut unexpected_tracked_config_target = target_pass();
    unexpected_tracked_config_target.metadata.push(symlink(
        "/sandbox/.local/state/mise/tracked-configs/a919b743b2027757",
        "/tmp/unreviewed-mise.toml",
    ));
    let mut external_absolute_target = target_pass();
    external_absolute_target.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    external_absolute_target
        .metadata
        .push(symlink("/sandbox/.cargo/bin/cargo", "/usr/local/bin/cargo"));
    let mut external_relative_target = target_pass();
    external_relative_target.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    external_relative_target.metadata.push(symlink(
        "/sandbox/.cargo/bin/cargo",
        "../../../usr/local/bin/cargo",
    ));
    let mut unsafe_target = target_pass();
    unsafe_target.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    unsafe_target
        .metadata
        .push(symlink("/sandbox/.cargo/bin/cargo", "rustup\n"));
    let mut missing_target_target = target_pass();
    missing_target_target.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    missing_target_target
        .metadata
        .push(symlink("/sandbox/.cargo/bin/cargo", "rustup"));

    let cases = [
        (
            "unknown link",
            vec![unknown_target.clone(), unknown_target],
            "managed target symlink is not on the reviewed toolchain allowlist",
        ),
        (
            "arbitrary internal link",
            vec![arbitrary_internal_target.clone(), arbitrary_internal_target],
            "managed target symlink is not on the reviewed toolchain allowlist",
        ),
        (
            "unexpected tracked-config target",
            vec![
                unexpected_tracked_config_target.clone(),
                unexpected_tracked_config_target,
            ],
            "managed target Mise tracked-config link has an unexpected path or target",
        ),
        (
            "external absolute target",
            vec![external_absolute_target.clone(), external_absolute_target],
            "managed target symlink target is external",
        ),
        (
            "external relative target",
            vec![external_relative_target.clone(), external_relative_target],
            "managed target symlink target is external",
        ),
        (
            "unsafe target",
            vec![unsafe_target.clone(), unsafe_target],
            "guest inventory symlink target is unsafe",
        ),
        (
            "missing target",
            vec![missing_target_target.clone(), missing_target_target],
            "managed target symlink target is missing from the complete inventory",
        ),
    ];

    for (name, target_inventories, expected_error) in cases {
        let environment = environment(
            vec![source.clone(), source.clone(), source.clone()],
            target_inventories,
        );
        let adapter = adapter(&environment)
            .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
        let backup = migration::quiesced_backup(
            &environment.repository_root,
            &environment.manifest,
            &environment.host_config,
            environment.home.path(),
            SOURCE_INSTANCE_ID,
            &adapter,
        )
        .expect("accepted backup");

        let error = migration::checksummed_migration_plan(
            &environment.repository_root,
            &environment.manifest,
            &environment.host_config,
            environment.home.path(),
            SOURCE_INSTANCE_ID,
            &backup.manifest.archive_sha256,
            &adapter,
        )
        .expect_err(&format!("{name} target must fail"));

        assert!(
            error.to_string().contains(expected_error),
            "{name}: {error}"
        );
        assert!(adapter.executed_plan_commands().is_empty());
    }
}

#[test]
fn quiesced_backup_rejects_physical_name_and_managed_default_selectors() {
    let source = backup_source_pass();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );

    for selector in ["tier1", TARGET_INSTANCE_ID] {
        let adapter = adapter(&environment)
            .with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
        let error = migration::quiesced_backup(
            &environment.repository_root,
            &environment.manifest,
            &environment.host_config,
            environment.home.path(),
            selector,
            &adapter,
        )
        .expect_err("unsafe selector must fail");

        assert!(
            error.to_string().contains("tier1")
                || error
                    .to_string()
                    .contains("source and target instance IDs must differ"),
            "{selector}: {error}"
        );
        assert!(adapter.executed_plan_commands().is_empty());
    }
}

#[test]
fn corrupted_backup_stream_fails_closed_without_publishing() {
    let source = backup_source_pass();
    let mut archive = backup_archive(&source);
    let corrupt_index = archive.len() / 2;
    archive[corrupt_index] ^= 0xff;
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass(), target_pass()],
    );
    let adapter = adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, archive);

    let error = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &adapter,
    )
    .expect_err("corrupt archive must fail");

    assert!(
        error.to_string().contains("backup verification failed"),
        "{error}"
    );
    assert_no_published_backup(environment.home.path());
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

fn backup_source_pass() -> GuestInventory {
    GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            directory("/sandbox/project"),
            directory("/sandbox/.editorconfig-parent"),
            directory("/sandbox/.cache/tool"),
            directory("/sandbox/.local/state/app"),
            directory("/sandbox/.ssh"),
            file(
                "/sandbox/project/notes.txt",
                "user content".len() as u64,
                0o644,
                1,
            ),
            file("/sandbox/.editorconfig", "dotfile".len() as u64, 0o600, 1),
            file(
                "/sandbox/.cache/tool/cache.bin",
                "cache".len() as u64,
                0o600,
                1,
            ),
            file(
                "/sandbox/.local/state/app/state.json",
                "state".len() as u64,
                0o600,
                1,
            ),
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

fn backup_archive(source: &GuestInventory) -> Vec<u8> {
    backup_archive_builder(source)
        .into_inner()
        .expect("backup archive")
}

fn backup_archive_builder(source: &GuestInventory) -> tar::Builder<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    for entry in &source.metadata {
        if entry.file_type != 'd' {
            continue;
        }
        let archive_path = if entry.path == "/sandbox" {
            ".".to_string()
        } else {
            archive_relative_path(entry)
        };
        append_archive_entry(&mut builder, entry, &archive_path, Vec::new());
    }
    let checksums = source
        .checksums
        .iter()
        .map(|checksum| (checksum.path.as_str(), checksum))
        .collect::<std::collections::BTreeMap<_, _>>();
    for entry in &source.metadata {
        if entry.file_type != 'f' || !checksums.contains_key(entry.path.as_str()) {
            continue;
        }
        let checksum = checksums[entry.path.as_str()];
        let content = content_for_checksum(checksum);
        append_archive_entry(&mut builder, entry, &archive_relative_path(entry), content);
    }
    builder
}

fn backup_archive_with_symlink(source: &GuestInventory, link: &GuestInventoryMetadata) -> Vec<u8> {
    let mut builder = backup_archive_builder(source);
    let mut header = tar::Header::new_gnu();
    header
        .set_path(archive_relative_path(link))
        .expect("archive symlink path");
    header.set_mode(link.mode);
    header.set_size(0);
    header.set_mtime(0);
    header.set_entry_type(tar::EntryType::Symlink);
    header
        .set_link_name(&link.link_target)
        .expect("link target");
    header.set_cksum();
    builder
        .append(&header, std::io::empty())
        .expect("archive symlink");
    builder.into_inner().expect("backup archive with symlink")
}

fn archive_relative_path(entry: &GuestInventoryMetadata) -> String {
    format!(
        ".{}",
        entry.path.strip_prefix("/sandbox").expect("sandbox path")
    )
}

fn append_archive_entry(
    builder: &mut tar::Builder<Vec<u8>>,
    entry: &GuestInventoryMetadata,
    path: &str,
    content: Vec<u8>,
) {
    let mut header = tar::Header::new_gnu();
    header.set_path(path).expect("archive path");
    header.set_mode(entry.mode);
    header.set_size(content.len() as u64);
    header.set_mtime(0);
    header.set_entry_type(if entry.file_type == 'd' {
        tar::EntryType::Directory
    } else {
        tar::EntryType::Regular
    });
    header.set_cksum();
    builder
        .append(&header, content.as_slice())
        .expect("archive entry");
}

fn content_for_checksum(checksum: &GuestChecksum) -> Vec<u8> {
    let content = if checksum.path == "/sandbox/project/notes.txt" {
        "user content"
    } else if checksum.path == "/sandbox/.editorconfig" {
        "dotfile"
    } else if checksum.path == "/sandbox/.cache/tool/cache.bin" {
        "cache"
    } else if checksum.path == "/sandbox/.local/state/app/state.json" {
        "state"
    } else if checksum.path == "/sandbox/.cargo/bin/rustup" {
        "rustup"
    } else if checksum.path == "/sandbox/.codex/packages/standalone/releases/0.1.0/bin/codex" {
        "codex"
    } else if checksum.path == "/sandbox/.local/share/claude/versions/1.0.0" {
        "claude"
    } else {
        panic!("unexpected backup checksum path: {}", checksum.path);
    };
    assert_eq!(digest(content), checksum.sha256);
    content.as_bytes().to_vec()
}

fn assert_no_published_backup(home: &Path) {
    let source_directory = home
        .join(".local/state/ods/backups/tier1")
        .join(SOURCE_INSTANCE_ID);
    if source_directory.exists() {
        let entries = fs::read_dir(&source_directory).expect("failed backup directory");
        assert_eq!(
            entries.count(),
            0,
            "a failed backup must not publish an artifact"
        );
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

fn target_with_cargo_symlink(target: &str) -> GuestInventory {
    let mut inventory = target_pass();
    inventory.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
    ]);
    inventory.metadata.push(file(
        "/sandbox/.cargo/bin/rustup",
        "rustup".len() as u64,
        0o755,
        1,
    ));
    inventory
        .metadata
        .push(symlink("/sandbox/.cargo/bin/cargo", target));
    inventory
        .checksums
        .push(checksum("/sandbox/.cargo/bin/rustup", "rustup"));
    inventory
}

fn target_with_mise_links() -> GuestInventory {
    let mut inventory = target_pass();
    inventory.metadata.extend([
        directory("/sandbox/.cargo"),
        directory("/sandbox/.cargo/bin"),
        directory("/sandbox/.config"),
        directory("/sandbox/.config/mise"),
        directory("/sandbox/.local/state"),
        directory("/sandbox/.local/state/mise"),
        directory("/sandbox/.local/state/mise/tracked-configs"),
        directory("/sandbox/.local/share/mise"),
        directory("/sandbox/.local/share/mise/installs"),
        directory("/sandbox/.local/share/mise/installs/ast-grep"),
        directory("/sandbox/.local/share/mise/installs/ast-grep/0.51.4"),
        directory("/sandbox/.local/share/mise/installs/rust"),
        directory("/sandbox/.local/share/mise/shims"),
    ]);
    inventory.metadata.push(file(
        "/sandbox/.cargo/bin/rustup",
        "rustup".len() as u64,
        0o755,
        1,
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/share/mise/installs/ast-grep/0",
        "./0.51.4",
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/share/mise/shims/ast-grep",
        "/usr/local/bin/mise",
    ));
    inventory.metadata.push(file(
        "/sandbox/.config/mise/config.toml",
        "config".len() as u64,
        0o644,
        1,
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/share/mise/installs/rust/1.100.1",
        "/sandbox/.cargo/bin",
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/share/mise/installs/rust/global",
        "./1.100.1",
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/state/mise/tracked-configs/a919b743b2027757",
        "/sandbox/.config/mise/config.toml",
    ));
    inventory
        .checksums
        .push(checksum("/sandbox/.cargo/bin/rustup", "rustup"));
    inventory
}

fn target_with_agent_launcher_links() -> GuestInventory {
    let mut inventory = target_pass();
    inventory.metadata.extend([
        directory("/sandbox/.local"),
        directory("/sandbox/.local/bin"),
        directory("/sandbox/.local/share"),
        directory("/sandbox/.local/share/claude"),
        directory("/sandbox/.local/share/claude/versions"),
        directory("/sandbox/.codex"),
        directory("/sandbox/.codex/packages"),
        directory("/sandbox/.codex/packages/standalone"),
        directory("/sandbox/.codex/packages/standalone/releases"),
        directory("/sandbox/.codex/packages/standalone/releases/0.1.0"),
        directory("/sandbox/.codex/packages/standalone/releases/0.1.0/bin"),
    ]);
    inventory.metadata.push(symlink(
        "/sandbox/.codex/packages/standalone/current",
        "/sandbox/.codex/packages/standalone/releases/0.1.0",
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.codex/packages/standalone/releases/0.1.0/codex",
        "bin/codex",
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/bin/codex",
        "/sandbox/.codex/packages/standalone/current/bin/codex",
    ));
    inventory.metadata.push(symlink(
        "/sandbox/.local/bin/claude",
        "/sandbox/.local/share/claude/versions/1.0.0",
    ));
    inventory.metadata.push(file(
        "/sandbox/.codex/packages/standalone/releases/0.1.0/bin/codex",
        5,
        0o755,
        1,
    ));
    inventory.metadata.push(file(
        "/sandbox/.local/share/claude/versions/1.0.0",
        6,
        0o755,
        1,
    ));
    inventory.checksums.push(checksum(
        "/sandbox/.codex/packages/standalone/releases/0.1.0/bin/codex",
        "codex",
    ));
    inventory.checksums.push(checksum(
        "/sandbox/.local/share/claude/versions/1.0.0",
        "claude",
    ));
    inventory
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
