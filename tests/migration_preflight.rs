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
    assert_eq!(plan.inventory.len(), 5);
    assert_eq!(plan.excluded.len(), 1);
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
        excluded_by_path["/sandbox/.bashrc"],
        migration::ExclusionReason::ManifestManaged
    );
    assert!(
        !excluded_by_path.contains_key("/sandbox/.ssh/id_rsa"),
        "credential-shaped files are ordinary backup content"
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
    assert_eq!(backup.manifest.files.len(), 5);
    assert_eq!(backup.manifest.directories.len(), 5);
    assert_eq!(backup.manifest.excluded.len(), 1);
    assert!(!backup
        .manifest
        .excluded
        .iter()
        .any(|entry| entry.path.as_ref() == "/sandbox/.ssh/id_rsa"));
    assert!(backup
        .manifest
        .excluded
        .iter()
        .any(|entry| entry.path.as_ref() == "/sandbox/.bashrc"
            && entry.reason == migration::ExclusionReason::ManifestManaged));
    assert!(backup
        .manifest
        .files
        .iter()
        .any(|record| record.path.as_ref() == "/sandbox/.ssh/id_rsa"));
    assert!(!backup
        .manifest
        .files
        .iter()
        .any(|record| record.path.as_ref() == "/sandbox/.bashrc"));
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
fn classified_migration_plan_selects_user_state_and_reports_hard_blockers() {
    let source = backup_source_with_migration_cases();
    let target = target_with_migration_cases();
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
    let state_before =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state before planning");

    let plan = migration::classified_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("classified migration plan");

    assert!(plan.read_only);
    assert_eq!(plan.schema_version, 3);
    assert_eq!(plan.source_instance_id, SOURCE_INSTANCE_ID);
    assert_eq!(plan.target_instance_id, TARGET_INSTANCE_ID);
    assert_eq!(plan.target_name, "ods-tier1-default");
    assert_eq!(plan.backup.archive_sha256, backup.manifest.archive_sha256);
    assert_eq!(plan.backup.backup_hash, backup.manifest.backup_hash);
    assert_eq!(
        plan.counts,
        migration::MigrationPlanCounts {
            backup_files: 7,
            backup_directories: 5,
            backup_symlinks: 1,
            backup_excluded: 1,
            target_files: 6,
            target_directories: 4,
            target_symlinks: 2,
            target_excluded: 1,
            selected_restore_records: 9,
            collisions: 9,
            hard_blockers: 2,
            commands: 2,
        }
    );
    assert_eq!(
        plan.backup_classifications,
        migration::ClassificationCounts {
            user_created: 9,
            manifest_managed: 0,
            generated_tool_state: 4,
        }
    );
    assert_eq!(
        plan.target_classifications,
        migration::ClassificationCounts {
            user_created: 8,
            manifest_managed: 1,
            generated_tool_state: 3,
        }
    );
    assert_eq!(
        plan.selected_restore_roots
            .iter()
            .map(|path| path.as_ref().to_string())
            .collect::<Vec<_>>(),
        vec![
            "/sandbox/.editorconfig".to_string(),
            "/sandbox/.editorconfig-parent".to_string(),
            "/sandbox/.ssh".to_string(),
            "/sandbox/project".to_string(),
        ]
    );
    assert!(plan.backup.selected_restore.iter().any(
        |record| matches!(record, migration::RestorePlanRecord::Symlink(record)
            if record.target == "../.editorconfig")
    ));
    assert!(!plan
        .backup
        .excluded
        .iter()
        .any(|exclusion| exclusion.path.as_ref() == "/sandbox/.ssh/id_rsa"));
    assert!(plan
        .backup
        .excluded
        .iter()
        .any(|exclusion| exclusion.path.as_ref() == "/sandbox/.bashrc"
            && exclusion.classification == migration::MigrationClassification::ManifestManaged));
    assert!(plan
        .target
        .excluded
        .iter()
        .any(|exclusion| exclusion.path.as_ref() == "/sandbox/.bashrc"));
    assert!(plan.blocking);
    assert_eq!(plan.collisions.len(), 9);
    assert!(plan.collisions.iter().any(|collision| {
        collision.path.as_ref() == "/sandbox/project/notes.txt"
            && collision.category == migration::MigrationCollisionCategory::UserCreatedMismatch
            && collision.remediation
                == migration::CollisionRemediation::ReviewBeforeTargetReplacement
            && collision.blocking
    }));
    assert!(plan.collisions.iter().any(|collision| {
        collision.path.as_ref() == "/sandbox/project/type-clash"
            && collision.category == migration::MigrationCollisionCategory::TypeMismatch
            && collision.blocking
    }));
    assert!(plan.collisions.iter().any(|collision| {
        collision.path.as_ref() == "/sandbox/project/same.txt"
            && collision.category == migration::MigrationCollisionCategory::Identical
            && !collision.blocking
    }));
    assert!(plan.collisions.iter().any(|collision| {
        collision.path.as_ref() == "/sandbox/.cache/tool/cache.bin"
            && collision.category == migration::MigrationCollisionCategory::GeneratedRootOverlap
            && !collision.blocking
    }));
    assert_eq!(plan.commands.len(), 2);
    assert_eq!(
        plan.commands[0].argv(),
        vec![
            "ods".to_string(),
            "t1".to_string(),
            "migration-restore".to_string(),
            "--instance".to_string(),
            TARGET_INSTANCE_ID.to_string(),
            "--source-instance".to_string(),
            SOURCE_INSTANCE_ID.to_string(),
            "--backup-sha256".to_string(),
            backup.manifest.archive_sha256.to_string(),
            "--plan-sha256".to_string(),
            plan.plan_hash.to_string(),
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
            "--source-instance".to_string(),
            SOURCE_INSTANCE_ID.to_string(),
            "--backup-sha256".to_string(),
            backup.manifest.archive_sha256.to_string(),
            "--plan-sha256".to_string(),
            plan.plan_hash.to_string(),
        ]
    );
    assert_eq!(plan.commands_executed, 0);
    let state_after =
        fs::read_to_string(environment.home.path().join(".local/state/ods/state.yaml"))
            .expect("state after planning");
    assert_eq!(state_before, state_after);
    assert!(adapter.executed_plan_commands().is_empty());
    let human = plan.human_readable();
    assert!(human.contains("Mode: read-only planning; no commands executed"));
    assert!(human.contains("Selected restore records: 9"));
    assert!(human.contains("Hard blockers: 2"));
    assert!(human.contains("Collision status: blocking"));
    assert!(human.contains("Commands executed: 0"));
    assert!(human.contains(&plan.plan_hash.to_string()));
    assert!(human.contains("/sandbox/.ssh"));
}

#[test]
fn classified_migration_plan_accepts_historical_target_and_profile_provenance() {
    let source = backup_source_pass();
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![target_pass()],
    );
    let backup_adapter =
        adapter(&environment).with_guest_backup_stream(SOURCE_INSTANCE_ID, backup_archive(&source));
    let backup = migration::quiesced_backup(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup_adapter,
    )
    .expect("accepted historical backup");

    let updated_instance_id = "current-managed-default-instance";
    update_current_manifest_and_target(&environment, updated_instance_id);
    let updated_manifest = Manifest::load(&environment.repository_root).expect("updated manifest");
    let target = target_pass();
    let planning_adapter = adapter_for_target(
        &environment,
        updated_instance_id,
        vec![target.clone(), target],
    );

    let plan = migration::classified_migration_plan(
        &environment.repository_root,
        &updated_manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &planning_adapter,
    )
    .expect("target-agnostic migration plan");

    assert_eq!(plan.schema_version, 3);
    assert_eq!(plan.target_instance_id, updated_instance_id);
    assert_eq!(
        plan.backup.provenance.target_instance_id,
        TARGET_INSTANCE_ID
    );
    assert_eq!(plan.backup.provenance.target_name, "ods-tier1-default");
    assert_eq!(
        plan.backup.provenance.manifest_digest,
        backup.manifest.manifest_digest
    );
    assert_eq!(
        plan.backup.provenance.creation_plan_hash,
        backup.manifest.creation_plan_hash
    );
    assert_ne!(plan.manifest_digest, backup.manifest.manifest_digest);
    assert_ne!(plan.creation_plan_hash, backup.manifest.creation_plan_hash);
    assert!(plan.blocking);
    assert!(planning_adapter.executed_plan_commands().is_empty());
}

#[test]
fn classified_migration_plan_bounds_human_output_while_hashing_complete_plan() {
    let source = backup_source_with_many_blockers(15);
    let target = target_with_many_blockers(15);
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
    let plan = migration::classified_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect("classified migration plan");

    let human = plan.human_readable();
    let displayed_blockers = human
        .lines()
        .filter(|line| line.starts_with("  /sandbox/project/block-"))
        .count();
    assert_eq!(displayed_blockers, 10);
    assert!(human.contains("(+6 more; complete collisions are covered by the plan hash)"));
    assert!(!human.contains("/sandbox/project/block-15"));
    assert_eq!(plan.counts.selected_restore_records, 21);
    assert_eq!(plan.counts.hard_blockers, 16);
    assert_eq!(plan.backup.selected_restore.len(), 21);
    assert_eq!(plan.collisions.len(), 17);
    assert!(plan
        .commands
        .iter()
        .all(|command| command.argv().contains(&plan.plan_hash.to_string())));
}

#[test]
fn classified_migration_plan_fails_closed_on_unsafe_target_state() {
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

        let error = migration::classified_migration_plan(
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
fn classified_migration_plan_fails_closed_on_unsafe_symlink_metadata() {
    let source = backup_source_pass();
    let unsafe_target = GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            symlink("/sandbox/project/link", "target\\n"),
        ],
        checksums: Vec::new(),
    };
    let environment = environment(
        vec![source.clone(), source.clone(), source.clone()],
        vec![unsafe_target.clone(), unsafe_target],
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

    let error = migration::classified_migration_plan(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
        environment.home.path(),
        SOURCE_INSTANCE_ID,
        &backup.manifest.archive_sha256,
        &adapter,
    )
    .expect_err("unsafe target symlink metadata must fail");

    assert!(error
        .to_string()
        .contains("guest inventory symlink target is unsafe"));
    assert!(adapter.executed_plan_commands().is_empty());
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
            file("/sandbox/.ssh/id_rsa", "private key".len() as u64, 0o600, 1),
            file("/sandbox/.bashrc", 10, 0o644, 1),
        ],
        checksums: vec![
            checksum("/sandbox/project/notes.txt", "user content"),
            checksum("/sandbox/.editorconfig", "dotfile"),
            checksum("/sandbox/.cache/tool/cache.bin", "cache"),
            checksum("/sandbox/.local/state/app/state.json", "state"),
            checksum("/sandbox/.ssh/id_rsa", "private key"),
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
            file("/sandbox/.ssh/id_rsa", "private key".len() as u64, 0o600, 1),
            file("/sandbox/.bashrc", 10, 0o644, 1),
        ],
        checksums: vec![
            checksum("/sandbox/project/notes.txt", "user content"),
            checksum("/sandbox/.editorconfig", "dotfile"),
            checksum("/sandbox/.cache/tool/cache.bin", "cache"),
            checksum("/sandbox/.local/state/app/state.json", "state"),
            checksum("/sandbox/.ssh/id_rsa", "private key"),
        ],
    }
}

fn backup_source_with_migration_cases() -> GuestInventory {
    let mut source = backup_source_pass();
    source
        .metadata
        .push(file("/sandbox/project/same.txt", 4, 0o644, 1));
    source
        .metadata
        .push(file("/sandbox/project/type-clash", 11, 0o644, 1));
    source
        .metadata
        .push(symlink("/sandbox/project/link", "../.editorconfig"));
    source
        .checksums
        .push(checksum("/sandbox/project/same.txt", "same"));
    source
        .checksums
        .push(checksum("/sandbox/project/type-clash", "source type"));
    source
}

fn backup_source_with_many_blockers(count: usize) -> GuestInventory {
    let mut source = backup_source_pass();
    for index in 0..count {
        let path = format!("/sandbox/project/block-{index:02}.txt");
        let content = format!("source block-{index:02}");
        source
            .metadata
            .push(file(&path, content.len() as u64, 0o644, 1));
        source.checksums.push(checksum(&path, &content));
    }
    source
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
    let content = if let Some(index) = checksum
        .path
        .strip_prefix("/sandbox/project/block-")
        .and_then(|name| name.strip_suffix(".txt"))
        .and_then(|name| name.parse::<usize>().ok())
    {
        format!("source block-{index:02}")
    } else if checksum.path == "/sandbox/project/notes.txt" {
        "user content".to_string()
    } else if checksum.path == "/sandbox/.editorconfig" {
        "dotfile".to_string()
    } else if checksum.path == "/sandbox/.cache/tool/cache.bin" {
        "cache".to_string()
    } else if checksum.path == "/sandbox/.local/state/app/state.json" {
        "state".to_string()
    } else if checksum.path == "/sandbox/project/same.txt" {
        "same".to_string()
    } else if checksum.path == "/sandbox/project/type-clash" {
        "source type".to_string()
    } else if checksum.path == "/sandbox/.ssh/id_rsa" {
        "private key".to_string()
    } else {
        panic!("unexpected backup checksum path: {}", checksum.path);
    };
    assert_eq!(digest(&content), checksum.sha256);
    content.into_bytes()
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

fn target_with_migration_cases() -> GuestInventory {
    let mut inventory = target_pass();
    inventory.metadata.extend([
        directory("/sandbox/.cache"),
        directory("/sandbox/.cache/tool"),
        directory("/sandbox/.ssh"),
    ]);
    inventory
        .metadata
        .push(file("/sandbox/.cache/tool/cache.bin", 12, 0o600, 1));
    inventory
        .metadata
        .push(file("/sandbox/.bashrc", 10, 0o644, 1));
    inventory.metadata.push(file(
        "/sandbox/.ssh/id_rsa",
        "private key".len() as u64,
        0o600,
        1,
    ));
    inventory
        .metadata
        .push(file("/sandbox/project/same.txt", 4, 0o644, 1));
    inventory
        .metadata
        .push(symlink("/sandbox/project/type-clash", "notes.txt"));
    inventory
        .metadata
        .push(symlink("/sandbox/project/link", "../.editorconfig"));
    inventory
        .checksums
        .push(checksum("/sandbox/.cache/tool/cache.bin", "changed cache"));
    inventory
        .checksums
        .push(checksum("/sandbox/project/same.txt", "same"));
    inventory
        .checksums
        .push(checksum("/sandbox/.ssh/id_rsa", "private key"));
    inventory
}

fn target_with_many_blockers(count: usize) -> GuestInventory {
    let mut inventory = target_pass();
    for index in 0..count {
        let path = format!("/sandbox/project/block-{index:02}.txt");
        let content = format!("target block-{index:02}");
        inventory
            .metadata
            .push(file(&path, content.len() as u64, 0o644, 1));
        inventory.checksums.push(checksum(&path, &content));
    }
    inventory
}

fn adapter_for_target(
    environment: &Environment,
    target_instance_id: &str,
    target_inventories: Vec<GuestInventory>,
) -> MockOpenShell {
    MockOpenShell::pre_ods_repository(
        &environment.repository_root,
        &environment.manifest,
        &environment.host_config,
    )
    .expect("mock adapter")
    .with_sandboxes(vec![
        source_sandbox(),
        target_sandbox_with_id(target_instance_id),
    ])
    .with_guest_inventories(SOURCE_INSTANCE_ID, environment.source_inventories.clone())
    .with_guest_inventories(target_instance_id, target_inventories)
}

fn target_sandbox_with_id(instance_id: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: "ods-tier1-default".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn update_current_manifest_and_target(environment: &Environment, updated_instance_id: &str) {
    let manifest_path = environment.repository_root.join("ods.lock.yaml");
    let contents = fs::read_to_string(&manifest_path).expect("current manifest");
    let updated_image_digest = Digest::try_from(format!(
        "sha256:{:x}",
        Sha256::digest(b"purposeful current image")
    ))
    .expect("valid updated image digest");
    let updated_contents = contents.replace(
        &environment.manifest.image.index_digest.to_string(),
        updated_image_digest.as_ref(),
    );
    assert_ne!(contents, updated_contents);
    fs::write(&manifest_path, updated_contents).expect("updated manifest");

    let manifest = Manifest::load(&environment.repository_root).expect("updated manifest");
    let rendered_plan = ods::plan::render(
        &environment.repository_root,
        &manifest,
        Role::Default,
        &environment.host_config,
    )
    .expect("updated creation plan");
    HostStateStore::for_home(environment.home.path())
        .try_mutate(|state| {
            let mut state = state.expect("managed default state");
            let role_state = state
                .roles
                .iter_mut()
                .find(|role_state| role_state.role == Role::Default)
                .expect("managed default state");
            role_state.instance_id = updated_instance_id.to_string();
            role_state.manifest_digest =
                manifest.semantic_digest().expect("updated manifest digest");
            role_state.resolved_image_digest = manifest.image.index_digest.clone();
            role_state.plan_hash = Some(rendered_plan.plan_hash);
            Ok(state)
        })
        .expect("update current managed default");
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
