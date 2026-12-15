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
    plan::HostConfig,
    status::{
        expected_vm_image_identity, GatewaySandbox, MockOpenShell, OpenShellAdapter,
        VmImageIdentity,
    },
    verify::{self, VerificationStatus},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const TEST_INSTANCE_ID: &str = "test-instance";
const DEFAULT_INSTANCE_ID: &str = "default-instance";

#[test]
fn healthy_verification_completes_and_repeats_without_rewriting_state() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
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

    assert_eq!(
        report.status,
        VerificationStatus::Healthy,
        "{}",
        report.human_readable()
    );
    assert!(
        report
            .human_readable()
            .starts_with("ods tier1 verify\nStatus: healthy\nNext action: No action required.\n"),
        "{}",
        report.human_readable()
    );
    assert!(
        report.human_readable().contains("\nDetail:\nChecks:\n"),
        "{}",
        report.human_readable()
    );
    let state = assert_complete_state(home.path());
    let state_before_repeat = serde_yaml::to_string(&state).expect("state before repeat");

    let repeated = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("repeat verification");
    assert_eq!(repeated.status, VerificationStatus::Healthy);
    assert_complete_state(home.path());
    let state_after_repeat =
        serde_yaml::to_string(&assert_complete_state(home.path())).expect("state after repeat");
    assert_eq!(state_before_repeat, state_after_repeat);

    drop(repository);
}

#[test]
fn default_verification_completes_the_managed_default_role() {
    let (repository, repository_root, manifest, host_config, home) = repository_fixture();
    let create_adapter =
        MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
            .expect("create adapter")
            .with_created_instance_id(DEFAULT_INSTANCE_ID);
    lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Default,
        &create_adapter,
        &create_adapter,
    )
    .expect("create default sandbox");

    let default_sandbox = GatewaySandbox {
        id: DEFAULT_INSTANCE_ID.to_string(),
        name: "ods-tier1-default".to_string(),
        phase: "Ready".to_string(),
        attached_providers: expected_provider_names(&manifest)
            .into_iter()
            .collect::<Vec<_>>(),
    };
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_sandboxes(vec![foreign_tier1(), default_sandbox])
        .with_vm_image_identity_for_sandbox(DEFAULT_INSTANCE_ID, expected_identity(&manifest));
    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Default,
        &adapter,
    )
    .expect("verify healthy default sandbox");

    assert_eq!(
        report.status,
        VerificationStatus::Healthy,
        "{}",
        report.human_readable()
    );
    let state = HostStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .expect("state");
    let role_state = state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Default)
        .expect("default role");
    assert_eq!(role_state.instance_id, DEFAULT_INSTANCE_ID);
    assert_eq!(role_state.transaction_phase, TransactionPhase::Complete);

    let sandboxes = adapter.list_sandboxes().expect("gateway sandboxes");
    let foreign = sandboxes
        .iter()
        .find(|sandbox| sandbox.id == "pre-ods-tier1")
        .expect("foreign tier1");
    assert_eq!(foreign.name, "tier1");
    assert_eq!(foreign.attached_providers, Vec::<String>::new());

    drop(repository);
}

#[test]
fn resume_after_completion_suggests_verify_without_mutating_state() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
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
    let state_before_repeat =
        serde_yaml::to_string(&assert_complete_state(home.path())).expect("state before resume");

    let error = lifecycle::resume(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect_err("resume completed transaction");

    assert!(
        error
            .to_string()
            .contains("creation transaction is already complete; use 'ods t1 verify --role test'"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    let state_after_repeat =
        serde_yaml::to_string(&assert_complete_state(home.path())).expect("state after resume");
    assert_eq!(state_before_repeat, state_after_repeat);

    drop(repository);
}

#[test]
fn image_drift_is_reported_and_does_not_complete_state() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let mut identity = expected_identity(&manifest);
    identity
        .image_identity
        .replace_range(identity.image_identity.len() - 1.., "0");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_vm_image_identity_for_sandbox(TEST_INSTANCE_ID, identity);

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify drifted image");

    assert_eq!(
        report.status,
        VerificationStatus::Drifted,
        "{}",
        report.human_readable()
    );
    assert!(report.human_readable().contains("vm-image-identity"));
    assert!(
        report
            .human_readable()
            .contains("Next action: Run \"ods t1 reconcile --role test\"; reconciliation fails closed on immutable drift."),
        "{}",
        report.human_readable()
    );
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn base_policy_drift_is_reported() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let base_policy =
        base_policy_text(&repository_root, &manifest).replace("version: 1", "version: 999");
    let adapter =
        healthy_adapter(&repository_root, &manifest, &host_config).with_base_policy(base_policy);

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify drifted base policy");

    assert_eq!(
        report.status,
        VerificationStatus::Drifted,
        "{}",
        report.human_readable()
    );
    assert!(report.human_readable().contains("base-policy"));
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn unknown_effective_policy_layer_is_reported() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let mut effective_policy = effective_policy_text(&manifest);
    effective_policy.push_str("  unknown_extra:\n    name: unknown-extra-layer\n");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_effective_policy(effective_policy);

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify extra policy layer");

    assert_eq!(
        report.status,
        VerificationStatus::Drifted,
        "{}",
        report.human_readable()
    );
    assert!(report
        .human_readable()
        .contains("unknown extra: [unknown-extra-layer, unknown_extra]"));
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn provider_attachment_drift_is_reported() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let sandbox = GatewaySandbox {
        id: TEST_INSTANCE_ID.to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: vec!["llm".to_string(), "llm-anthropic".to_string()],
    };
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_sandboxes(vec![foreign_tier1(), sandbox]);

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify provider drift");

    assert_eq!(
        report.status,
        VerificationStatus::Drifted,
        "{}",
        report.human_readable()
    );
    assert!(report
        .human_readable()
        .contains("provider-identity-and-attachment"));
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn guest_adapter_hash_drift_is_reported() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let mut adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    adapter = adapter.with_guest_file(
        manifest.guest_adapter.destination.as_ref(),
        "0000000000000000000000000000000000000000000000000000000000000000",
        manifest.guest_adapter.mode.as_ref(),
    );

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify adapter drift");

    assert_eq!(
        report.status,
        VerificationStatus::Drifted,
        "{}",
        report.human_readable()
    );
    assert!(report
        .guest_files
        .iter()
        .any(|file| file.is_adapter && file.status == verify::CheckStatus::Drift));
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn tool_version_drift_is_reported() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config).with_tool_versions(
        tool_json_with_node_requested_version(&repository_root, "20"),
    );

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify tool drift");

    assert_eq!(
        report.status,
        VerificationStatus::Drifted,
        "{}",
        report.human_readable()
    );
    assert!(report
        .tools
        .iter()
        .any(|tool| tool.name == "node" && tool.status == verify::CheckStatus::Drift));
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn missing_journal_is_incomplete_and_never_completes_state() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    fs::remove_file(home.path().join(".local/state/ods/journal.yaml")).expect("remove journal");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify incomplete transaction");

    assert_eq!(
        report.status,
        VerificationStatus::Incomplete,
        "{}",
        report.human_readable()
    );
    assert!(report
        .human_readable()
        .contains("creation journal is absent"));
    assert!(
        report.human_readable().contains(
            "Next action: Run \"ods t1 resume --role test\", then \"ods t1 verify --role test\"; if no transaction exists, run \"ods t1 create --role test\"."
        ),
        "{}",
        report.human_readable()
    );
    assert_verifying_state(home.path());

    drop(repository);
}

#[test]
fn a_foreign_planned_name_is_never_selected_for_verification() {
    let (repository, repository_root, manifest, host_config, home) = created_environment();
    let foreign_test_name = GatewaySandbox {
        id: "foreign-test-instance".to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    };
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_sandboxes(vec![foreign_tier1(), foreign_test_name]);

    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
    )
    .expect("verify wrong occupancy");

    assert_eq!(
        report.status,
        VerificationStatus::Unauditable,
        "{}",
        report.human_readable()
    );
    assert!(report.human_readable().contains("foreign sandbox"));
    assert!(
        report.human_readable().contains(
            "Next action: Do not reconcile, adopt, or mutate the instance; investigate the exact instance and ODS state."
        ),
        "{}",
        report.human_readable()
    );
    assert_verifying_state(home.path());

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
            let hash = Sha256::digest(&contents);
            adapter = adapter.with_guest_file(
                file.destination.as_ref(),
                format!("sha256:{hash:x}"),
                file.mode.as_ref(),
            );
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

fn assert_complete_state(home: &Path) -> ods::host_state::HostState {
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

    state
}

fn assert_verifying_state(home: &Path) {
    let state = HostStateStore::for_home(home)
        .read()
        .expect("read state")
        .expect("state");
    let role_state = state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Test)
        .expect("test role");
    assert_eq!(role_state.transaction_phase, TransactionPhase::Verifying);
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
