use sha2::{Digest as Sha256Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use ods::{
    host_state::{HostStateStore, TransactionPhase},
    lifecycle,
    manifest::{Manifest, Role},
    plan::{self, GuestFileReconciliation, HostConfig, PlanCommand},
    status::{expected_vm_image_identity, GatewaySandbox, MockOpenShell, VmImageIdentity},
    verify::{self, VerificationStatus},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const TEST_INSTANCE_ID: &str = "test-instance";

#[test]
fn reconcile_repairs_policy_and_guest_file_drift_and_is_idempotent() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let drifted_base_policy =
        base_policy_text(&repository_root, &manifest).replace("version: 1", "version: 999");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_base_policy(drifted_base_policy)
        .with_guest_file(
            manifest.guest_adapter.destination.as_ref(),
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0755",
        );

    let outcome = lifecycle::reconcile(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect("reconcile policy and guest-file drift");

    assert_eq!(outcome.report.status, VerificationStatus::Healthy);
    assert_eq!(outcome.summary.command_count, 3);
    let commands = adapter.executed_plan_commands();
    let expected_commands = vec![
        PlanCommand::SetSandboxPolicy {
            sandbox: "ods-tier1-test".to_string(),
            policy: "policies/tier1.yaml".to_string(),
            policy_hash: manifest
                .role_policy(Role::Test)
                .expect("test policy")
                .semantic_hash
                .clone(),
        },
        PlanCommand::UploadGuestFile {
            sandbox: "ods-tier1-test".to_string(),
            source: manifest.guest_adapter.source.clone(),
            destination: manifest.guest_adapter.destination.clone(),
        },
        PlanCommand::SetGuestFileMode {
            sandbox: "ods-tier1-test".to_string(),
            path: manifest.guest_adapter.destination.clone(),
            mode: manifest.guest_adapter.mode.clone(),
        },
    ];
    assert_eq!(commands, expected_commands);

    let repeated = lifecycle::reconcile(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect("repeat reconciliation");
    assert_eq!(repeated.summary.command_count, 0);
    assert_ne!(
        repeated.summary.reconciliation_plan_hash,
        outcome.summary.reconciliation_plan_hash
    );
    assert_eq!(adapter.executed_plan_commands(), commands);
    assert_complete_state(home.path());

    drop(repository);
}

#[test]
fn reconcile_blocks_image_identity_drift_without_mutation() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let mut identity = expected_identity(&manifest);
    identity
        .image_identity
        .replace_range(identity.image_identity.len() - 1.., "0");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_vm_image_identity_for_sandbox(TEST_INSTANCE_ID, identity);

    let error = lifecycle::reconcile(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect_err("image drift must block reconciliation");

    assert!(error.to_string().contains("image or provider"), "{error}");
    assert!(adapter.executed_plan_commands().is_empty());
    assert_complete_state(home.path());

    drop(repository);
}

#[test]
fn reconcile_blocks_provider_identity_drift_without_mutation() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let adapter =
        healthy_adapter(&repository_root, &manifest, &host_config).with_providers(Vec::new());

    let error = lifecycle::reconcile(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect_err("provider drift must block reconciliation");

    assert!(error.to_string().contains("image or provider"), "{error}");
    assert!(adapter.executed_plan_commands().is_empty());
    assert_complete_state(home.path());

    drop(repository);
}

#[test]
fn reconcile_blocks_incomplete_creation_without_mutation() {
    let (repository, repository_root, manifest, host_config, home) = repository_fixture();
    let create_adapter =
        MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
            .expect("create adapter");
    lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &create_adapter,
        &create_adapter,
    )
    .expect("create sandbox to verifying");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let error = lifecycle::reconcile(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect_err("incomplete state must block reconciliation");

    assert!(
        error.to_string().contains("complete verified transaction"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());

    drop(repository);
}

#[test]
fn reconciliation_plan_hash_binds_the_exact_instance_and_commands() {
    let (repository, repository_root, manifest, host_config, _home) = repository_fixture();
    let creation_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("plan");
    let guest_file = GuestFileReconciliation {
        source: manifest.guest_adapter.source.clone(),
        destination: manifest.guest_adapter.destination.clone(),
        mode: manifest.guest_adapter.mode.clone(),
        needs_upload: true,
        needs_mode: false,
    };
    let reconciliation =
        plan::render_reconciliation(&creation_plan, TEST_INSTANCE_ID, true, vec![guest_file])
            .expect("reconciliation plan");
    let repeated = plan::render_reconciliation(
        &creation_plan,
        "different-instance",
        true,
        vec![GuestFileReconciliation {
            source: manifest.guest_adapter.source.clone(),
            destination: manifest.guest_adapter.destination.clone(),
            mode: manifest.guest_adapter.mode.clone(),
            needs_upload: true,
            needs_mode: false,
        }],
    )
    .expect("repeated reconciliation plan");

    assert_eq!(reconciliation.commands.len(), 3);
    assert_ne!(
        reconciliation.plan_hash, repeated.plan_hash,
        "instance ID must be bound into the reconciliation plan hash"
    );
    assert!(reconciliation
        .human_readable()
        .contains("ods tier1 reconcile plan"));

    drop(repository);
}

fn created_environment() -> (
    tempfile::TempDir,
    PathBuf,
    Manifest,
    HostConfig,
    tempfile::TempDir,
) {
    let (repository, repository_root, manifest, host_config, home) = repository_fixture();
    let create_adapter =
        MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
            .expect("create adapter");
    lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &create_adapter,
        &create_adapter,
    )
    .expect("create sandbox to verifying");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify healthy sandbox");
    assert_eq!(report.status, VerificationStatus::Healthy);

    (repository, repository_root, manifest, host_config, home)
}

fn repository_fixture() -> (
    tempfile::TempDir,
    PathBuf,
    Manifest,
    HostConfig,
    tempfile::TempDir,
) {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    copy_repository_fixture(Path::new(REPOSITORY_ROOT), &repository_root);
    let manifest = Manifest::load(&repository_root).expect("manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let home = tempfile::tempdir().expect("temporary home");

    (repository, repository_root, manifest, host_config, home)
}

fn healthy_adapter(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
) -> MockOpenShell {
    let sandbox = GatewaySandbox {
        id: TEST_INSTANCE_ID.to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: expected_provider_names(manifest)
            .into_iter()
            .collect::<Vec<_>>(),
    };
    MockOpenShell::pre_ods_repository(repository_root, manifest, host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![foreign_tier1(), sandbox])
        .with_vm_image_identity_for_sandbox(TEST_INSTANCE_ID, expected_identity(manifest))
        .with_base_policy(base_policy_text(repository_root, manifest))
        .with_effective_policy(effective_policy_text(manifest))
        .with_tool_versions(tool_json_with_node_requested_version(repository_root, "22"))
        .with_guest_files_from_manifest(repository_root, manifest)
}

trait MockGuestFiles {
    fn with_guest_files_from_manifest(self, repository_root: &Path, manifest: &Manifest) -> Self;
}

impl MockGuestFiles for MockOpenShell {
    fn with_guest_files_from_manifest(self, repository_root: &Path, manifest: &Manifest) -> Self {
        let mut adapter = self;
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
}

fn base_policy_text(repository_root: &Path, manifest: &Manifest) -> String {
    let policy = manifest.role_policy(Role::Test).expect("test role policy");
    let path = policy.source.as_ref().trim_start_matches("repo://");
    fs::read_to_string(repository_root.join(path)).expect("base policy")
}

fn effective_policy_text(manifest: &Manifest) -> String {
    let mut policy = String::from(
        "version: 1\nnetwork_policies:\n  web_broad:\n    name: web-broad-https\n  mise_tooling:\n    name: mise-tooling\n",
    );
    for name in expected_provider_names(manifest) {
        let key = name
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

fn tool_json_with_node_requested_version(repository_root: &Path, node_version: &str) -> String {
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
        let requested = if name == "node" {
            node_version
        } else {
            expected.as_str().expect("tool version")
        };
        output.push_str(&format!(
            "\"{name}\":[{{\"version\":\"1.0.0\",\"requested_version\":\"{requested}\",\"installed\":true,\"active\":true}}]"
        ));
    }
    output.push_str("}\n");

    output
}

fn expected_provider_names(manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == Role::Test)
        .expect("test role")
        .providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect()
}

fn expected_identity(manifest: &Manifest) -> VmImageIdentity {
    VmImageIdentity {
        image_reference: manifest.image_reference(),
        image_identity: expected_vm_image_identity(
            &manifest.openshell_cli.version,
            &manifest.image.index_digest,
            "image-account",
        ),
    }
}

fn foreign_tier1() -> GatewaySandbox {
    GatewaySandbox {
        id: "pre-ods-tier1".to_string(),
        name: "tier1".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn assert_complete_state(home: &Path) {
    let state = HostStateStore::for_home(home)
        .read()
        .expect("read state")
        .expect("state");
    let role_state = state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Test)
        .expect("test role");
    assert_eq!(role_state.transaction_phase, TransactionPhase::Complete);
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
