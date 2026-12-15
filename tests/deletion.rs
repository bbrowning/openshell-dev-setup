use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use ods::{
    host_state::{HostStateStore, Provenance},
    journal::JournalStore,
    lifecycle,
    manifest::{Digest, Manifest, Role},
    plan::{HostConfig, PlanCommand},
    status::{
        expected_vm_image_identity, GatewaySandbox, MockOpenShell, OpenShellAdapter,
        VmImageIdentity,
    },
    verify::{self, VerificationStatus},
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const TEST_INSTANCE_ID: &str = "test-instance";
const DEFAULT_INSTANCE_ID: &str = "default-instance";

fn deletion_target(role: Role, instance_id: &str) -> lifecycle::DeletionTarget {
    lifecycle::DeletionTarget {
        role,
        instance_id: instance_id.to_string(),
    }
}

#[test]
fn delete_executes_the_exact_id_sync_stop_delete_plan_and_clears_state() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let summary = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect("delete managed test sandbox");

    assert_eq!(summary.instance_id, TEST_INSTANCE_ID);
    assert_eq!(summary.physical_name, "ods-tier1-test");
    let commands = adapter.executed_plan_commands();
    assert_eq!(commands.len(), 3, "{commands:?}");
    assert!(matches!(
        &commands[0],
        PlanCommand::SandboxSync {
            instance_id,
            name,
            ..
        } if instance_id == TEST_INSTANCE_ID && name == "ods-tier1-test"
    ));
    assert!(matches!(
        &commands[1],
        PlanCommand::SandboxStop {
            instance_id,
            name,
            ..
        } if instance_id == TEST_INSTANCE_ID && name == "ods-tier1-test"
    ));
    assert!(matches!(
        &commands[2],
        PlanCommand::SandboxDelete {
            instance_id,
            name,
            ..
        } if instance_id == TEST_INSTANCE_ID && name == "ods-tier1-test"
    ));

    let sandboxes = adapter.list_sandboxes().expect("gateway sandboxes");
    assert!(!sandboxes
        .iter()
        .any(|sandbox| sandbox.id == TEST_INSTANCE_ID));
    assert!(sandboxes
        .iter()
        .any(|sandbox| sandbox.id == "pre-ods-tier1" && sandbox.name == "tier1"));
    assert!(HostStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .is_none());
    assert!(JournalStore::for_home(home.path())
        .read()
        .expect("read journal")
        .is_none());

    drop(repository);
}

#[test]
fn deleting_test_preserves_managed_default_state_and_journal() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let default_adapter =
        MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
            .expect("default create adapter")
            .with_created_instance_id(DEFAULT_INSTANCE_ID);
    lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Default,
        &default_adapter,
        &default_adapter,
    )
    .expect("create managed default");
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect("delete managed test sandbox");

    let state = HostStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .expect("default state remains");
    assert!(state
        .roles
        .iter()
        .any(|role_state| role_state.role == Role::Default
            && role_state.instance_id == DEFAULT_INSTANCE_ID));
    assert!(!state
        .roles
        .iter()
        .any(|role_state| role_state.role == Role::Test));
    assert!(home
        .path()
        .join(".local/state/ods/journal-default.yaml")
        .is_file());
    assert!(JournalStore::for_home(home.path())
        .read()
        .expect("read test journal")
        .is_none());

    drop(repository);
}

#[test]
fn default_role_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Default, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("default role must not delete");

    assert!(
        error
            .to_string()
            .contains("tier1 deletion supports only --role test"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn adopted_provenance_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    HostStateStore::for_home(home.path())
        .mutate(|state| {
            let mut state = state.expect("host state");
            let role_state = state
                .roles
                .iter_mut()
                .find(|role_state| role_state.role == Role::Test)
                .expect("test role");
            role_state.provenance = Provenance::AdoptedAsIs;
            role_state.plan_hash = None;
            Ok(state)
        })
        .expect("mark state adopted");

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("adopted role must not delete");

    assert!(
        error
            .to_string()
            .contains("adopted sandboxes cannot be deleted"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn foreign_planned_name_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let foreign_test_name = GatewaySandbox {
        id: "foreign-test-instance".to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: expected_provider_names(&manifest).into_iter().collect(),
    };
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_sandboxes(vec![foreign_tier1(), foreign_test_name]);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("foreign sandbox must not delete");

    assert!(error.to_string().contains("foreign sandbox"), "{error}");
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn missing_exact_instance_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_sandboxes(vec![foreign_tier1()]);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("missing sandbox must not delete");

    assert!(
        error
            .to_string()
            .contains("gateway is missing exact instance"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn ambiguous_gateway_identity_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config).with_sandboxes(vec![
        foreign_tier1(),
        test_sandbox(&manifest),
        test_sandbox(&manifest),
    ]);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("ambiguous sandbox must not delete");

    assert!(error.to_string().contains("ambiguous"), "{error}");
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn mismatched_requested_id_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, "wrong-instance"),
        &adapter,
        &adapter,
    )
    .expect_err("mismatched ID must not delete");

    assert!(
        error.to_string().contains("tier1 delete is invalid"),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("requested instance ID 'wrong-instance' does not match host state"),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("pass the exact managed/test instance ID"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn physical_name_as_instance_id_gets_an_explicit_delete_error() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, "ods-tier1-test"),
        &adapter,
        &adapter,
    )
    .expect_err("physical name must not delete");

    assert!(
        error.to_string().contains("tier1 delete is invalid"),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("'ods-tier1-test' is the physical sandbox name, not an instance ID"),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("run 'ods status' and pass the exact managed/test instance ID"),
        "{error}"
    );
    assert!(
        !error.to_string().contains("tier1 create/resume is invalid"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn manifest_digest_mismatch_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    mutate_test_state(home.path(), |role_state| {
        role_state.manifest_digest = replacement_digest();
    });

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("manifest drift must not delete");

    assert!(
        error
            .to_string()
            .contains("host state does not match the reviewed manifest"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn creation_plan_hash_mismatch_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    mutate_test_state(home.path(), |role_state| {
        role_state.plan_hash = Some(replacement_digest());
    });

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("plan drift must not delete");

    assert!(
        error
            .to_string()
            .contains("host state does not match the reviewed creation plan"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn creation_metadata_mismatch_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    mutate_test_state(home.path(), |role_state| {
        role_state.created_at.unix_seconds = 1;
        role_state.created_at.nanoseconds = 0;
    });

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("creation metadata drift must not delete");

    assert!(
        error
            .to_string()
            .contains("host state creation metadata does not match the creation journal"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn host_state_provider_identity_mismatch_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);
    mutate_test_state(home.path(), |role_state| {
        role_state.provider_identities[0].id = "wrong-provider".to_string();
    });

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("provider drift must not delete");

    assert!(
        error
            .to_string()
            .contains("host state does not match the reviewed provider identities"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn gateway_provider_attachment_mismatch_fails_closed_without_gateway_or_state_changes() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let sandbox = GatewaySandbox {
        id: TEST_INSTANCE_ID.to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    };
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config)
        .with_sandboxes(vec![foreign_tier1(), sandbox]);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, TEST_INSTANCE_ID),
        &adapter,
        &adapter,
    )
    .expect_err("provider attachment drift must not delete");

    assert!(
        error
            .to_string()
            .contains("gateway attached-provider set does not match"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

#[test]
fn wildcard_instance_values_fail_closed_before_gateway_commands() {
    let (repository, repository_root, manifest, host_config, home) = completed_environment();
    let adapter = healthy_adapter(&repository_root, &manifest, &host_config);

    let error = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        deletion_target(Role::Test, "*"),
        &adapter,
        &adapter,
    )
    .expect_err("wildcard must not delete");

    assert!(
        error
            .to_string()
            .contains("instance ID must be an exact safe gateway identifier"),
        "{error}"
    );
    assert!(adapter.executed_plan_commands().is_empty());
    assert_lifecycle_files_present(home.path());

    drop(repository);
}

fn completed_environment() -> (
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

    let healthy = healthy_adapter(&repository_root, &manifest, &host_config);
    let report = verify::run(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &healthy,
    )
    .expect("verify healthy sandbox");
    assert_eq!(report.status, VerificationStatus::Healthy);

    (repository, repository_root, manifest, host_config, home)
}

fn healthy_adapter(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
) -> MockOpenShell {
    MockOpenShell::pre_ods_repository(repository_root, manifest, host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![foreign_tier1(), test_sandbox(manifest)])
        .with_vm_image_identity_for_sandbox(TEST_INSTANCE_ID, expected_identity(manifest))
        .with_base_policy(base_policy_text(repository_root, manifest))
        .with_effective_policy(effective_policy_text(manifest))
        .with_tool_versions(tool_json(repository_root))
        .with_guest_files_from_manifest(repository_root, manifest)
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

fn test_sandbox(manifest: &Manifest) -> GatewaySandbox {
    GatewaySandbox {
        id: TEST_INSTANCE_ID.to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: expected_provider_names(manifest).into_iter().collect(),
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

fn mutate_test_state(home: &Path, mutate: impl FnOnce(&mut ods::host_state::RoleState)) {
    HostStateStore::for_home(home)
        .mutate(|state| {
            let mut state = state.expect("host state");
            let role_state = state
                .roles
                .iter_mut()
                .find(|role_state| role_state.role == Role::Test)
                .expect("test role");
            mutate(role_state);
            Ok(state)
        })
        .expect("mutate host state");
}

fn replacement_digest() -> Digest {
    Digest::try_from(format!("sha256:{}1", "0".repeat(63))).expect("replacement digest")
}

fn assert_lifecycle_files_present(home: &Path) {
    assert!(HostStateStore::for_home(home)
        .read()
        .expect("read state")
        .is_some());
    assert!(JournalStore::for_home(home)
        .read()
        .expect("read journal")
        .is_some());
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
        let requested = expected.as_str().expect("tool version");
        output.push_str(&format!(
            "\"{name}\":[{{\"version\":\"1.0.0\",\"requested_version\":\"{requested}\",\"installed\":true,\"active\":true}}]"
        ));
    }
    output.push_str("}\n");

    output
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
