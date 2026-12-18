use std::{collections::BTreeMap, fs, path::Path, process::Command};

use ods::{
    catalog,
    host_state::TransactionPhase,
    manifest::{self, Digest, Manifest, Role},
    migration::{self, RestoreReviewKind},
    plan::HostConfig,
    sandbox::{self, SandboxStateStore, SandboxVerificationStatus},
    status::{
        expected_vm_image_identity, GatewaySandbox, GuestChecksum, GuestInventory,
        GuestInventoryMetadata, MockOpenShell, OpenShellAdapter, VmImageIdentity,
    },
};
use sha2::{Digest as Sha256Digest, Sha256};

const SOURCE: &str = "https://github.com/example/openshell-sandbox-catalog.git";
const COMMIT: &str = "0000000000000000000000000000000000000000";
const GIT_REF: &str = "v1.0.0";
const ALIAS: &str = "daily";
const TEMPLATE_NAME: &str = "alpha";
const LLM_HOST: &str = "llm.internal.example.test";
const SOURCE_INSTANCE_ID: &str = "source-instance";
const TARGET_INSTANCE_ID: &str = "target-instance";
const RECREATED_INSTANCE_ID: &str = "recreated-instance";
const FOREIGN_INSTANCE_ID: &str = "foreign-instance";

const BASE_POLICY: &str = "version: 1\nfilesystem:\n  include_workdir: true\n";
const ALPHA_POLICY: &str = "version: 1\nnetwork_policies:\n  web_broad:\n    name: web-broad-https\n  mise_tooling:\n    name: mise-tooling\n";
const BETA_POLICY: &str = "version: 1\nname: beta\n";
const ADAPTER: &str = "print(\"adapter\")\n";
const ALPHA_MISE: &str = "[tools]\nalpha = \"1.0.0\"\n";
const BETA_MISE: &str = "[tools]\nbeta = \"2.0.0\"\n";
const SOURCE_MISE: &str = "[tools]\nalpha = \"9.9.9\"\n";
const GITHUB_PROFILE: &str = "id: github\ndisplay_name: GitHub\ndescription: GitHub API and Git operations\ncategory: source_control\ncredentials:\n  - name: api_token\n    description: GitHub token\n    env_vars: [GITHUB_TOKEN, GH_TOKEN]\n    required: true\n    auth_style: bearer\n    header_name: authorization\ndiscovery:\n  credentials: [api_token]\nendpoints:\n  - host: api.github.com\n    port: 443\n    protocol: rest\n    access: read-only\n    enforcement: enforce\nbinaries:\n  - /usr/bin/gh\n";

#[test]
fn same_template_restore_success_binds_digests_and_records_restore() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));

    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);

    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    assert_eq!(
        backup.source_kind,
        sandbox::SandboxBackupSourceKind::Foreign
    );
    let backup_id = backup.backup.manifest.backup_id.clone();

    // The restore reviews live under the existing tier1 backup root; the
    // backups/<backup-id> move is part of the later host migration.
    let preflight =
        sandbox::preflight(home.path(), &adapter, &backup_id, "target").expect("restore preflight");
    let expected_review_root = home
        .path()
        .join(".local/state/ods/backups/tier1/restore-reviews");
    assert!(
        preflight.review_path.starts_with(&expected_review_root),
        "{}",
        preflight.review_path.display()
    );

    let state = SandboxStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .expect("state");
    let record = state.find_by_name("target").expect("target record").clone();
    assert_eq!(
        preflight.target_catalog_digest.as_ref(),
        Some(&record.catalog_digest)
    );
    assert_eq!(preflight.target_manifest_digest, None);
    assert_eq!(preflight.target_template_digest, record.template_digest);
    assert_eq!(preflight.target_creation_plan_hash, record.plan_hash);
    assert_eq!(preflight.target_instance_id, TARGET_INSTANCE_ID);
    assert_eq!(preflight.target_gateway_name, "ods-target");
    assert_eq!(
        preflight.review.len(),
        1,
        "the differing mise config collides"
    );
    assert_eq!(preflight.pinned_identical, 1, "the adapter matches the pin");
    for entry in &preflight.review {
        assert_eq!(entry.schema_version, 2);
        assert_eq!(entry.plan_hash, preflight.plan_hash);
        assert_eq!(entry.kind, RestoreReviewKind::ManagedCollision);
        assert_eq!(entry.path.as_ref(), "/sandbox/.config/mise/config.toml");
    }
    let review = fs::read_to_string(&preflight.review_path).expect("review manifest");
    let lines: Vec<&str> = review.lines().collect();
    assert_eq!(lines.len(), 1);
    let entry: migration::RestoreReviewEntry =
        serde_json::from_str(lines[0]).expect("valid review record");
    assert_eq!(entry.plan_hash, preflight.plan_hash);

    // The plan hash gates the restore; a foreign source stays read-only.
    let error = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &digest(b"not-the-accepted-plan-hash"),
    )
    .expect_err("a mismatched plan hash must fail closed");
    assert!(
        error
            .to_string()
            .contains("does not match the restore plan"),
        "{error}"
    );
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());

    let summary = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &preflight.plan_hash,
    )
    .expect("restore succeeds");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.directories, 3);
    assert_eq!(summary.symlinks, 1);
    assert_eq!(summary.pinned_skipped, 2);
    assert_eq!(summary.plan_hash, preflight.plan_hash);
    assert_eq!(
        summary.verification.status,
        SandboxVerificationStatus::Healthy
    );

    for (instance_id, _, _) in adapter.guest_uploads() {
        assert_eq!(
            instance_id, TARGET_INSTANCE_ID,
            "no upload may reach another sandbox"
        );
    }
    for (instance_id, _) in adapter.guest_exec_calls() {
        assert_eq!(
            instance_id, TARGET_INSTANCE_ID,
            "no guest command may reach another sandbox"
        );
    }
    assert!(adapter.delete_calls().is_empty());

    let store = SandboxStateStore::for_home(home.path());
    let state = store.read().expect("read state").expect("state");
    let target = state.find_by_name("target").expect("target record");
    let backup_metadata = target.backup.as_ref().expect("backup metadata recorded");
    assert_eq!(backup_metadata.backup_id, backup_id);
    assert_eq!(
        backup_metadata.checksum, summary.archive_sha256,
        "backup metadata binds the archive checksum"
    );
    let restore_metadata = target.restore.as_ref().expect("restore metadata recorded");
    assert_eq!(restore_metadata.backup_id, backup_id);
    assert_eq!(restore_metadata.plan_hash, preflight.plan_hash);
    assert_eq!(target.instance_id, TARGET_INSTANCE_ID);
    assert!(adapter
        .guest_sync_calls()
        .contains(&TARGET_INSTANCE_ID.to_string()));

    drop(fixture);
}

#[test]
fn cross_template_restore_fails_closed() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));
    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);
    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();

    // Pin the record to the beta template digest; the restore must fail
    // closed rather than land on a different template.
    let catalog_manifest =
        catalog::CatalogManifest::load(catalog.root()).expect("installed catalog");
    let beta_digest = catalog_manifest
        .template_digest("beta")
        .expect("beta digest");
    let store = SandboxStateStore::for_home(home.path());
    let mut state = store.read().expect("read state").expect("state");
    state.sandboxes[0].template_digest = beta_digest;
    store.try_mutate(|_| Ok(state)).expect("rewrite state");

    let error = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect_err("a cross-template restore must fail closed");
    let message = error.to_string();
    assert!(message.contains("re-hashes"), "unexpected error: {message}");
    assert!(message.contains("--git-ref"), "unexpected error: {message}");
    assert!(adapter.guest_uploads().is_empty());

    drop(fixture);
}

#[test]
fn preflight_fails_closed_when_installed_catalog_is_tampered_with() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));
    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);
    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();

    fs::write(catalog.root().join("guest/alpha-mise.toml"), BETA_MISE)
        .expect("tampered mise config");
    let error = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect_err("a tampered installed catalog must fail closed");
    let message = error.to_string();
    assert!(
        message.contains(&format!(
            "ods catalog install {SOURCE} --git-ref {COMMIT} --alias <alias>"
        )),
        "unexpected error: {message}"
    );
    assert!(adapter.guest_uploads().is_empty());

    drop(fixture);
}

#[test]
fn preflight_fails_closed_when_installed_catalog_is_missing() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));
    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);
    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();

    fs::remove_dir_all(catalog.root()).expect("remove installed catalog");
    let error = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect_err("a missing installed catalog must fail closed");
    let message = error.to_string();
    assert!(
        message.contains(&format!(
            "ods catalog install {SOURCE} --git-ref {COMMIT} --alias <alias>"
        )),
        "unexpected error: {message}"
    );
    assert!(adapter.guest_uploads().is_empty());

    drop(fixture);
}

#[test]
fn restore_fails_closed_on_a_corrupt_archive_after_preflight() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));

    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);

    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();
    let preflight = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect("accepted restore plan");

    corrupt_archive(&backup.backup.archive_path);

    let error = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &preflight.plan_hash,
    )
    .expect_err("a corrupt archive must fail closed");
    assert!(
        error
            .to_string()
            .contains("source backup archive checksum does not match the manifest"),
        "{error}"
    );
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());
    let state = SandboxStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .expect("state");
    assert!(state
        .find_by_name("target")
        .expect("target")
        .restore
        .is_none());

    drop(fixture);
}

#[test]
fn restore_fails_closed_when_the_target_record_drifts_after_preflight() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, RECREATED_INSTANCE_ID, "ods-recreated"),
        ],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
            managed_gateway(&execution, RECREATED_INSTANCE_ID, "ods-recreated"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_inventories(RECREATED_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));

    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);

    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();
    let preflight =
        sandbox::preflight(home.path(), &adapter, &backup_id, "target").expect("preflight");

    // Drift the record to a different exact instance between preflight and
    // restore; the recomputed plan no longer matches the accepted hash.
    let store = SandboxStateStore::for_home(home.path());
    let mut state = store.read().expect("read state").expect("state");
    let target = state
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.name == "target")
        .expect("target");
    target.instance_id = RECREATED_INSTANCE_ID.to_string();
    target.gateway_name = "ods-recreated".to_string();
    store.try_mutate(|_| Ok(state)).expect("rewrite state");

    let error = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &preflight.plan_hash,
    )
    .expect_err("a drifted target record must fail closed");
    assert!(
        error
            .to_string()
            .contains("does not match the restore plan")
            || error
                .to_string()
                .contains("changed after the restore plan was computed"),
        "{error}"
    );
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());

    drop(fixture);
}

#[test]
fn restore_fails_closed_when_the_target_is_renamed_after_preflight() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));

    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);

    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();
    let preflight =
        sandbox::preflight(home.path(), &adapter, &backup_id, "target").expect("preflight");

    sandbox::rename(
        &SandboxStateStore::for_home(home.path()),
        "target",
        "renamed-target",
    )
    .expect("rename target");

    let error = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &preflight.plan_hash,
    )
    .expect_err("a renamed target must fail closed");
    assert!(error.to_string().contains("is not managed"), "{error}");
    assert!(adapter.guest_uploads().is_empty());
    assert!(adapter.guest_exec_calls().is_empty());

    drop(fixture);
}

#[test]
fn preflight_fail_closed_covers_zero_one_and_many_managed_records() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");
    let other_execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-other");

    let inventory = source_inventory();
    let build_adapter = || {
        healthy_adapter(
            &catalog,
            &execution,
            &host_config,
            vec![
                source_sandbox(),
                foreign_sandbox(),
                managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
                managed_gateway(&other_execution, "other-instance", "ods-other"),
            ],
        )
        .with_guest_inventories(
            SOURCE_INSTANCE_ID,
            vec![inventory.clone(), inventory.clone(), inventory.clone()],
        )
        .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
        .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory))
    };

    let adapter = build_adapter();
    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();

    let adapter = build_adapter();
    let error = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect_err("zero managed records must fail closed");
    assert!(error.to_string().contains("is not managed"), "{error}");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![
            foreign_sandbox(),
            managed_gateway(&other_execution, "other-instance", "ods-other"),
        ],
    );
    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "other",
        Some("ods-other"),
        "other-instance",
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    );

    let adapter = build_adapter();
    let target_verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    let other_verified =
        sandbox::verify(&host_config, home.path(), &adapter, "other").expect("sibling verified");
    assert_eq!(target_verified.status, SandboxVerificationStatus::Healthy);
    assert_eq!(other_verified.status, SandboxVerificationStatus::Healthy);
    let plan = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect("many managed records with one exact name");
    assert_eq!(plan.target_instance_id, TARGET_INSTANCE_ID);
    let other_plan = sandbox::preflight(home.path(), &adapter, &backup_id, "other")
        .expect("the sibling record resolves independently");
    assert_eq!(other_plan.target_instance_id, "other-instance");
    assert_ne!(other_plan.plan_hash, plan.plan_hash);

    drop(fixture);
}

#[test]
fn preflight_and_restore_fail_closed_on_schema_v2_state() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![source_sandbox(), foreign_sandbox()],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));
    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();

    let state_directory = home.path().join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    let state_path = state_directory.join("state.yaml");
    fs::write(&state_path, "schema_version: 2\nsandboxes: []\n").expect("v2 state");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).expect("state mode");
    }

    let preflight_error = sandbox::preflight(home.path(), &adapter, &backup_id, "target")
        .expect_err("schema v2 state must fail closed");
    assert!(
        preflight_error.to_string().contains("schema v2"),
        "unexpected error: {preflight_error}"
    );
    let restore_error = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &digest(b"any-plan-hash"),
    )
    .expect_err("schema v2 state must fail closed");
    assert!(
        restore_error.to_string().contains("schema v2"),
        "unexpected error: {restore_error}"
    );

    drop(fixture);
}

#[test]
fn restore_recreates_symlinks_last_and_skips_pinned_files() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-target");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "target",
        Some("ods-target"),
        TARGET_INSTANCE_ID,
        vec![foreign_sandbox()],
    );

    let inventory = source_inventory();
    let adapter = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            source_sandbox(),
            foreign_sandbox(),
            managed_gateway(&execution, TARGET_INSTANCE_ID, "ods-target"),
        ],
    )
    .with_guest_inventories(
        SOURCE_INSTANCE_ID,
        vec![inventory.clone(), inventory.clone(), inventory.clone()],
    )
    .with_guest_inventories(TARGET_INSTANCE_ID, vec![fresh_target_inventory()])
    .with_guest_backup_stream(SOURCE_INSTANCE_ID, source_backup_archive(&inventory));

    let verified =
        sandbox::verify(&host_config, home.path(), &adapter, "target").expect("target verified");
    assert_eq!(verified.status, SandboxVerificationStatus::Healthy);

    let backup = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Instance(SOURCE_INSTANCE_ID),
        &adapter,
    )
    .expect("foreign source backup");
    let backup_id = backup.backup.manifest.backup_id.clone();
    let preflight =
        sandbox::preflight(home.path(), &adapter, &backup_id, "target").expect("preflight");

    let summary = sandbox::restore(
        &host_config,
        home.path(),
        &adapter,
        &backup_id,
        "target",
        &preflight.plan_hash,
    )
    .expect("restore succeeds");
    assert_eq!(summary.symlinks, 1);

    let uploads = adapter.guest_uploads();
    let archive_upload = uploads
        .iter()
        .find(|(_, remote, _)| !remote.ends_with("-links.tar"))
        .expect("the restore archive is staged");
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
            .any(|window| window == ["--exclude", "./.config/mise/config.toml"])
            && tar_args
                .windows(2)
                .any(|window| window == ["--exclude", ".config/mise/config.toml"]),
        "the pinned mise config is excluded from extraction: {tar_args:?}"
    );
    assert!(
        tar_args
            .windows(2)
            .any(|window| window == ["--exclude", "./.local/bin/llm-scrubd.py"])
            && tar_args
                .windows(2)
                .any(|window| window == ["--exclude", ".local/bin/llm-scrubd.py"]),
        "the pinned adapter is excluded from extraction: {tar_args:?}"
    );
    let links_upload = uploads
        .iter()
        .find(|(_, remote, _)| remote.ends_with("-links.tar"))
        .expect("the symlink archive is staged");
    assert_eq!(links_upload.0, TARGET_INSTANCE_ID);

    drop(fixture);
}

#[test]
fn sandbox_restore_parses_with_exact_arguments() {
    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args([
            "sandbox",
            "restore",
            "--backup",
            "backup-id",
            "--target-name",
            "target",
            "--plan-hash",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .env("HOME", tempfile::tempdir().expect("temporary home").path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods sandbox restore");
    // The plan hash parses; the command fails closed later on the missing
    // backup rather than on argument parsing.
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(
        !stderr.contains("unexpected argument") && !stderr.contains("Usage:"),
        "unexpected parse failure: {stderr}"
    );
}

fn source_sandbox() -> GatewaySandbox {
    gateway(SOURCE_INSTANCE_ID, "source")
}

fn foreign_sandbox() -> GatewaySandbox {
    gateway(FOREIGN_INSTANCE_ID, "foreign-sandbox")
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
        metadata: vec![
            directory("/sandbox"),
            directory("/sandbox/.config"),
            directory("/sandbox/.local"),
        ],
        checksums: Vec::new(),
    }
}

fn source_inventory() -> GuestInventory {
    let files: [(&str, &[u8]); 3] = [
        ("/sandbox/.local/bin/llm-scrubd.py", ADAPTER.as_bytes()),
        ("/sandbox/.config/mise/config.toml", SOURCE_MISE.as_bytes()),
        ("/sandbox/project/notes.txt", b"ordinary user content\n"),
    ];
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
    metadata.push(symlink("/sandbox/project/current", "notes.txt"));
    metadata.sort_by(|left, right| left.path.cmp(&right.path));
    checksums.sort_by(|left, right| left.path.cmp(&right.path));
    GuestInventory {
        metadata,
        checksums,
    }
}

fn source_backup_archive(inventory: &GuestInventory) -> Vec<u8> {
    let contents = source_contents();
    let mut builder = tar::Builder::new(Vec::new());
    for entry in &inventory.metadata {
        if entry.file_type == 'l' {
            continue;
        }
        let member = if entry.path == "/sandbox" {
            ".".to_string()
        } else {
            format!(
                "./{}",
                entry.path.strip_prefix("/sandbox/").expect("guest path")
            )
        };
        if entry.file_type == 'd' {
            append_archive_entry(&mut builder, entry, member, Vec::new());
            continue;
        }
        let bytes = contents
            .get(&entry.path)
            .unwrap_or_else(|| panic!("missing contents for {}", entry.path))
            .clone();
        append_archive_entry(&mut builder, entry, member, bytes);
    }
    builder.into_inner().expect("backup archive")
}

fn source_contents() -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([
        (
            "/sandbox/.local/bin/llm-scrubd.py".to_string(),
            ADAPTER.as_bytes().to_vec(),
        ),
        (
            "/sandbox/.config/mise/config.toml".to_string(),
            SOURCE_MISE.as_bytes().to_vec(),
        ),
        (
            "/sandbox/project/notes.txt".to_string(),
            b"ordinary user content\n".to_vec(),
        ),
    ])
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

struct Fixture {
    source: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let source = tempfile::tempdir().expect("fixture directory");
        write_catalog_fixture(source.path());
        Self { source }
    }
}

fn install_fixture(home: &Path, fixture: &Fixture) -> catalog::InstalledCatalog {
    catalog::install_from_checkout(
        home,
        fixture.source.path(),
        SOURCE,
        GIT_REF,
        COMMIT,
        None,
        ALIAS,
    )
    .expect("install catalog")
}

fn create_sandbox(
    catalog: &catalog::InstalledCatalog,
    home: &Path,
    host_config: &HostConfig,
    name: &str,
    gateway_name: Option<&str>,
    instance_id: &str,
    initial_sandboxes: Vec<GatewaySandbox>,
) -> sandbox::SandboxCreateSummary {
    let execution =
        execution_manifest(catalog, TEMPLATE_NAME, gateway_name.unwrap_or("ods-create"));
    let adapter = mock_adapter(catalog, &execution, host_config, initial_sandboxes)
        .with_created_instance_id(instance_id);
    let summary = sandbox::create(
        home,
        ALIAS,
        TEMPLATE_NAME,
        name,
        gateway_name,
        host_config,
        &adapter,
        &adapter,
    )
    .unwrap_or_else(|error| panic!("create {name}: {error}"));
    assert_eq!(summary.instance_id, instance_id);
    assert_eq!(summary.transaction_phase, TransactionPhase::Verifying);
    summary
}

fn execution_manifest(
    catalog: &catalog::InstalledCatalog,
    template_name: &str,
    gateway_name: &str,
) -> Manifest {
    use ods::manifest::{DeletionPolicy, RoleConfig};

    let manifest = catalog::CatalogManifest::load(catalog.root()).expect("installed catalog");
    let template = manifest.template(template_name).expect("template");
    let role = RoleConfig {
        role: Role::Default,
        physical_name_template: gateway_name.to_string(),
        deletion_policy: DeletionPolicy::Never,
        policy: Some(template.policy.clone()),
        policy_variant: None,
        providers: template.providers.clone(),
    };
    Manifest {
        schema_version: 1,
        openshell_cli: template.openshell_cli.clone(),
        image: template.image.clone(),
        resources: template.resources.clone(),
        base_policy: template.base_policy.clone(),
        guest_adapter: template.guest_adapter.clone(),
        guest_files: template.guest_files.clone(),
        host_substitutions: template.host_substitutions.clone(),
        policy_variants: Vec::new(),
        roles: vec![role],
    }
}

fn mock_adapter(
    catalog: &catalog::InstalledCatalog,
    manifest: &Manifest,
    host_config: &HostConfig,
    sandboxes: Vec<GatewaySandbox>,
) -> MockOpenShell {
    MockOpenShell::pre_ods_repository(catalog.root(), manifest, host_config)
        .expect("mock adapter")
        .with_sandboxes(sandboxes)
}

fn healthy_adapter(
    catalog: &catalog::InstalledCatalog,
    manifest: &Manifest,
    host_config: &HostConfig,
    sandboxes: Vec<GatewaySandbox>,
) -> MockOpenShell {
    let adapter = mock_adapter(catalog, manifest, host_config, sandboxes)
        .with_base_policy(policy_text(catalog.root(), manifest))
        .with_effective_policy(effective_policy_text(manifest))
        .with_tool_versions(tool_json(catalog.root(), manifest));
    let mut adapter = with_guest_files(adapter, catalog.root(), manifest);
    for sandbox in adapter.list_sandboxes().expect("sandboxes") {
        if sandbox.id == FOREIGN_INSTANCE_ID || sandbox.id == SOURCE_INSTANCE_ID {
            continue;
        }
        adapter = adapter.with_vm_image_identity_for_sandbox(
            sandbox.id.clone(),
            expected_identity(manifest, host_config),
        );
    }
    adapter
}

fn with_guest_files(adapter: MockOpenShell, root: &Path, manifest: &Manifest) -> MockOpenShell {
    let mut files = vec![manifest.guest_adapter.clone()];
    files.extend(manifest.guest_files.iter().cloned());
    let mut adapter = adapter;
    for file in files {
        let source = file.source.as_ref().trim_start_matches("repo://");
        let contents = fs::read(root.join(source)).expect("guest file");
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

fn policy_text(root: &Path, manifest: &Manifest) -> String {
    let policy = manifest.role_policy(Role::Default).expect("default policy");
    let path = policy.source.as_ref().trim_start_matches("repo://");
    fs::read_to_string(root.join(path)).expect("base policy")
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

fn tool_json(root: &Path, manifest: &Manifest) -> String {
    let mise_source = manifest
        .guest_files
        .iter()
        .find(|file| file.destination.as_ref() == "/sandbox/.config/mise/config.toml")
        .expect("mise guest file")
        .source
        .as_ref()
        .trim_start_matches("repo://")
        .to_string();
    let config_text = fs::read_to_string(root.join(&mise_source)).expect("mise config");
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

fn write_catalog_fixture(destination: &Path) {
    fs::create_dir_all(destination.join("policies")).expect("policy directory");
    fs::create_dir_all(destination.join("guest")).expect("guest directory");
    fs::create_dir_all(destination.join("providers")).expect("provider directory");
    fs::write(destination.join("policies/base.yaml"), BASE_POLICY).expect("base policy");
    fs::write(destination.join("policies/alpha.yaml"), ALPHA_POLICY).expect("alpha policy");
    fs::write(destination.join("policies/beta.yaml"), BETA_POLICY).expect("beta policy");
    fs::write(destination.join("guest/adapter.py"), ADAPTER).expect("adapter");
    fs::write(destination.join("guest/alpha-mise.toml"), ALPHA_MISE).expect("alpha mise");
    fs::write(destination.join("guest/beta-mise.toml"), BETA_MISE).expect("beta mise");
    fs::write(
        destination.join("providers/github.profile.yaml"),
        GITHUB_PROFILE,
    )
    .expect("github provider profile");

    let base_hash = manifest::policy_semantic_hash(&destination.join("policies/base.yaml"))
        .expect("base policy hash");
    let alpha_hash = manifest::policy_semantic_hash(&destination.join("policies/alpha.yaml"))
        .expect("alpha policy hash");
    let beta_hash = manifest::policy_semantic_hash(&destination.join("policies/beta.yaml"))
        .expect("beta policy hash");
    let adapter_hash = sha256_file(&destination.join("guest/adapter.py"));
    let alpha_mise_hash = sha256_file(&destination.join("guest/alpha-mise.toml"));
    let beta_mise_hash = sha256_file(&destination.join("guest/beta-mise.toml"));
    let github_hash = sha256_file(&destination.join("providers/github.profile.yaml"));

    let text = format!(
        r#"schema_version: 3
sandbox_templates:
  - name: alpha
    gateway_name_prefix: ods-alpha
    deletion_policy: managed
    openshell_cli:
      version: "0.1.11"
    image:
      registry: ghcr.io
      repository: example/alpha-base
      index_digest: sha256:{index_a}
      platform_digests:
        - architecture: amd64
          digest: sha256:{amd64_a}
        - architecture: arm64
          digest: sha256:{arm64_a}
    resources:
      vcpus: 4
      memory_mib: 8192
      overlay_disk_mib: 65536
    base_policy:
      source: repo://policies/base.yaml
      semantic_hash: {base_hash}
    guest_adapter:
      source: repo://guest/adapter.py
      destination: /sandbox/.local/bin/llm-scrubd.py
      hash: {adapter_hash}
      mode: "0755"
    guest_files:
      - source: repo://guest/alpha-mise.toml
        destination: /sandbox/.config/mise/config.toml
        hash: {alpha_mise_hash}
        mode: "0644"
    host_substitutions:
      - placeholder: <llm-host>
        host_config_key: llm_host
    policy:
      source: repo://policies/alpha.yaml
      semantic_hash: {alpha_hash}
    providers:
      - source: repo://providers/github.profile.yaml
        id: github
        provider_name: github
        provider_type: github
        credential: GITHUB_TOKEN
        import_global: true
        profile_hash: {github_hash}
        category: source_control
        endpoints:
          - host: api.github.com
            port: 443
            protocol: rest
            access: read-only
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
  - name: beta
    gateway_name_prefix: ods-beta
    deletion_policy: managed
    openshell_cli:
      version: "0.1.11"
    image:
      registry: ghcr.io
      repository: example/beta-base
      index_digest: sha256:{index_b}
      platform_digests:
        - architecture: amd64
          digest: sha256:{amd64_b}
        - architecture: arm64
          digest: sha256:{arm64_b}
    resources:
      vcpus: 8
      memory_mib: 16384
      overlay_disk_mib: 131072
    base_policy:
      source: repo://policies/base.yaml
      semantic_hash: {base_hash}
    guest_adapter:
      source: repo://guest/adapter.py
      destination: /sandbox/.local/bin/llm-scrubd.py
      hash: {adapter_hash}
      mode: "0755"
    guest_files:
      - source: repo://guest/beta-mise.toml
        destination: /sandbox/.config/mise/config.toml
        hash: {beta_mise_hash}
        mode: "0644"
    host_substitutions:
      - placeholder: <llm-host>
        host_config_key: llm_host
    policy:
      source: repo://policies/beta.yaml
      semantic_hash: {beta_hash}
    providers: []
"#,
        index_a = "a".repeat(64),
        amd64_a = "b".repeat(64),
        arm64_a = "c".repeat(64),
        index_b = "d".repeat(64),
        amd64_b = "e".repeat(64),
        arm64_b = "f".repeat(64),
    );
    fs::write(destination.join("ods.lock.yaml"), text).expect("catalog manifest");
    catalog::CatalogManifest::load(destination).expect("fixture catalog should validate");
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("read fixture file");
    format!("sha256:{:x}", Sha256::digest(bytes))
}
