use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use ods::{
    host_state::TransactionPhase,
    manifest::{Manifest, Role},
    plan::{HostConfig, PlanCommand},
    status::{
        expected_vm_image_identity, GatewaySandbox, MockOpenShell, OpenShellAdapter,
        VmImageIdentity,
    },
    tier1::{
        self, Tier1EntryKind, Tier1ListFilter, Tier1StateStore, Tier1TemplateManifest,
        Tier1VerificationStatus,
    },
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const FOREIGN_INSTANCE_ID: &str = "pre-ods-tier1";

#[test]
fn generated_gateway_name_fits_the_openshell_limit() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let summary = create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        None,
        "foo-instance",
        vec![foreign_tier1()],
    );
    drop(repository);
    assert!(
        summary.gateway_name.len() <= 19,
        "generated gateway name '{}' exceeds 19 bytes",
        summary.gateway_name
    );
    assert!(summary.gateway_name.starts_with("ods-tier1-"));
}

#[test]
fn named_lifecycle_supports_zero_one_and_many_records() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("zero-record adapter");

    let zero = tier1::list(&store, &adapter, Tier1ListFilter::All).expect("zero-record list");
    assert_eq!(zero.len(), 1);
    assert_eq!(zero[0].kind, Tier1EntryKind::Foreign);
    assert_eq!(zero[0].instance_id, FOREIGN_INSTANCE_ID);
    assert!(tier1::list(&store, &adapter, Tier1ListFilter::Managed)
        .expect("managed list")
        .is_empty());

    create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );
    create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "bar",
        Some("ods-bar"),
        "bar-instance",
        vec![foreign_tier1(), gateway("foo-instance", "ods-foo")],
    );
    create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "baz",
        Some("ods-baz"),
        "baz-instance",
        vec![
            foreign_tier1(),
            gateway("foo-instance", "ods-foo"),
            gateway("bar-instance", "ods-bar"),
        ],
    );

    let state = store.read().expect("read state").expect("state");
    assert_eq!(state.sandboxes.len(), 3);
    let managed = tier1::list(
        &store,
        &mock_adapter(
            &repository_root,
            &manifest,
            &host_config,
            vec![
                foreign_tier1(),
                managed_gateway(&manifest, "foo-instance", "ods-foo"),
                managed_gateway(&manifest, "bar-instance", "ods-bar"),
                managed_gateway(&manifest, "baz-instance", "ods-baz"),
            ],
        )
        .expect("three-record adapter"),
        Tier1ListFilter::Managed,
    )
    .expect("managed list");
    assert_eq!(managed.len(), 3);
    assert!(managed
        .iter()
        .all(|entry| entry.kind == Tier1EntryKind::Managed));

    let healthy_adapter = healthy_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
            managed_gateway(&manifest, "bar-instance", "ods-bar"),
            managed_gateway(&manifest, "baz-instance", "ods-baz"),
        ],
    );
    for name in ["foo", "bar", "baz"] {
        let shown = tier1::show(&store, &healthy_adapter, name).expect("show record");
        assert_eq!(shown.sandbox.name, name);
        assert_eq!(shown.phase, "Ready");
        let report = tier1::verify(
            &repository_root,
            &templates,
            &host_config,
            home.path(),
            &healthy_adapter,
            name,
        )
        .expect("verify record");
        assert_eq!(report.status, Tier1VerificationStatus::Healthy);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|check| check.name == "exact-instance")
                .expect("exact check")
                .status,
            tier1::Tier1CheckStatus::Ok
        );
    }

    let state = store
        .read()
        .expect("read state after verify")
        .expect("state");
    assert!(state
        .sandboxes
        .iter()
        .all(|sandbox| sandbox.transaction_phase == TransactionPhase::Complete));
    let foreign = healthy_adapter
        .list_sandboxes()
        .expect("gateway sandboxes")
        .into_iter()
        .find(|sandbox| sandbox.id == FOREIGN_INSTANCE_ID)
        .expect("foreign source");
    assert_eq!(foreign, foreign_tier1());

    drop(repository);
}

#[test]
fn verify_ignores_untracked_mise_install_dirs() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");

    let record = create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "junk",
        Some("ods-junk"),
        "junk-instance",
        vec![foreign_tier1()],
    );

    let adapter = healthy_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, &record.instance_id, "ods-junk"),
        ],
    )
    .with_tool_versions(tool_json_with_untracked_install_dirs(&repository_root));

    let report = tier1::verify(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        &adapter,
        "junk",
    )
    .expect("verify with untracked mise install dirs");
    assert_eq!(
        report.status,
        Tier1VerificationStatus::Healthy,
        "{}",
        report.human_readable()
    );

    drop(repository);
}

#[test]
fn rename_then_recreate_preserves_both_exact_instances() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    let old = create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo-old"),
        "old-instance",
        vec![foreign_tier1()],
    );
    let renamed = tier1::rename(&store, "foo", "foo-retired").expect("rename record");
    assert_eq!(renamed.name, "foo-retired");
    assert_eq!(renamed.instance_id, old.instance_id);

    let replacement = create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo-new"),
        "new-instance",
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "old-instance", "ods-foo-old"),
        ],
    );
    assert_ne!(replacement.managed_id, renamed.managed_id);
    assert_ne!(replacement.instance_id, renamed.instance_id);

    let current_foo = store
        .read()
        .expect("read state")
        .expect("state")
        .find_by_name("foo")
        .expect("replacement")
        .clone();
    assert_eq!(current_foo.instance_id, "new-instance");
    assert_eq!(current_foo.gateway_name, "ods-foo-new");

    let healthy_adapter = healthy_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "old-instance", "ods-foo-old"),
            managed_gateway(&manifest, "new-instance", "ods-foo-new"),
        ],
    );
    for name in ["foo", "foo-retired"] {
        let report = tier1::verify(
            &repository_root,
            &templates,
            &host_config,
            home.path(),
            &healthy_adapter,
            name,
        )
        .expect("verify renamed pair");
        assert_eq!(report.status, Tier1VerificationStatus::Healthy);
    }

    drop(repository);
}

#[test]
fn foreign_physical_name_collision_fails_without_state_or_commands() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("adapter");

    let error = tier1::create(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("tier1"),
        &adapter,
        &adapter,
    )
    .expect_err("foreign physical name must block create");

    assert!(error.to_string().contains("already in use"));
    assert!(store.read().expect("read state").is_none());
    assert!(adapter.executed_plan_commands().is_empty());
    assert_eq!(
        adapter
            .list_sandboxes()
            .expect("gateway")
            .into_iter()
            .find(|sandbox| sandbox.id == FOREIGN_INSTANCE_ID)
            .expect("foreign"),
        foreign_tier1()
    );

    drop(repository);
}

#[test]
fn lifecycle_mutations_fail_closed_on_instance_mismatch() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );
    store
        .try_mutate(|state| {
            let mut state = state.expect("state");
            state
                .sandboxes
                .iter_mut()
                .find(|sandbox| sandbox.name == "foo")
                .expect("foo")
                .instance_id = "wrong-instance".to_string();
            Ok(state)
        })
        .expect("inject state drift");

    let adapter = healthy_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    );
    let verify_error = tier1::verify(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        &adapter,
        "foo",
    )
    .expect_err("verify must fail on exact-instance mismatch");
    assert!(verify_error.to_string().contains("wrong-instance"));

    let reconcile_error = tier1::reconcile(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        &adapter,
        &adapter,
        "foo",
    )
    .expect_err("reconcile must fail on exact-instance mismatch");
    assert!(reconcile_error.to_string().contains("wrong-instance"));
    assert!(adapter.executed_plan_commands().is_empty());

    drop(repository);
}

#[test]
fn reconcile_repairs_drift_and_leaves_the_foreign_source_untouched() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );
    let mut drifted = healthy_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    );
    let mut drifted_sandboxes = drifted.list_sandboxes().expect("sandboxes");
    let target = drifted_sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.id == "foo-instance")
        .expect("target");
    target.attached_providers.pop();
    drifted = drifted
        .with_sandboxes(drifted_sandboxes)
        .with_base_policy("version: 1\nnetwork_policies: {}\n")
        .with_guest_file(
            "/sandbox/.config/mise/config.toml",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "0000",
        );

    let summary = tier1::reconcile(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        &drifted,
        &drifted,
        "foo",
    )
    .expect("reconcile drift");
    assert_eq!(summary.report.status, Tier1VerificationStatus::Healthy);
    let commands = drifted.executed_plan_commands();
    assert!(commands
        .iter()
        .any(|command| matches!(command, PlanCommand::SetSandboxPolicy { .. })));
    assert!(commands
        .iter()
        .any(|command| matches!(command, PlanCommand::InstallPinnedTools { .. })));
    assert!(commands
        .iter()
        .any(|command| matches!(command, PlanCommand::AttachProvider { .. })));
    assert!(commands.iter().any(|command| matches!(
        command,
        PlanCommand::SandboxSync {
            instance_id,
            name,
            ..
        } if instance_id == "foo-instance" && name == "ods-foo"
    )));
    assert_eq!(
        drifted
            .list_sandboxes()
            .expect("gateway")
            .into_iter()
            .find(|sandbox| sandbox.id == FOREIGN_INSTANCE_ID)
            .expect("foreign"),
        foreign_tier1()
    );

    let repeated = tier1::reconcile(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        &drifted,
        &drifted,
        "foo",
    )
    .expect("repeat reconcile");
    assert_eq!(repeated.command_count, 2);
    assert_eq!(repeated.report.status, Tier1VerificationStatus::Healthy);
    assert_eq!(
        store
            .read()
            .expect("read state")
            .expect("state")
            .find_by_name("foo")
            .expect("foo")
            .transaction_phase,
        TransactionPhase::Complete
    );

    drop(repository);
}

fn create_named(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    name: &str,
    gateway_name: Option<&str>,
    instance_id: &str,
    initial_sandboxes: Vec<GatewaySandbox>,
) -> ods::tier1::Tier1CreateSummary {
    let manifest = Manifest::load(repository_root).expect("manifest");
    let adapter = mock_adapter(repository_root, &manifest, host_config, initial_sandboxes)
        .expect("create adapter")
        .with_created_instance_id(instance_id);
    let summary = tier1::create(
        repository_root,
        templates,
        host_config,
        home,
        name,
        gateway_name,
        &adapter,
        &adapter,
    )
    .unwrap_or_else(|error| panic!("create {name}: {error}"));
    assert_eq!(summary.instance_id, instance_id);
    assert_eq!(summary.transaction_phase, TransactionPhase::Verifying);
    summary
}

fn mock_adapter(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    sandboxes: Vec<GatewaySandbox>,
) -> Result<MockOpenShell, ods::status::StatusError> {
    MockOpenShell::pre_ods_repository(repository_root, manifest, host_config)
        .map(|adapter| adapter.with_sandboxes(sandboxes))
}

fn healthy_adapter(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    sandboxes: Vec<GatewaySandbox>,
) -> MockOpenShell {
    let adapter = mock_adapter(repository_root, manifest, host_config, sandboxes)
        .expect("healthy adapter")
        .with_base_policy(base_policy_text(repository_root, manifest))
        .with_effective_policy(effective_policy_text(manifest))
        .with_tool_versions(tool_json(repository_root));
    let mut adapter = with_guest_files(adapter, repository_root, manifest);
    let managed_ids = adapter
        .list_sandboxes()
        .expect("sandboxes")
        .into_iter()
        .map(|sandbox| sandbox.id)
        .filter(|id| id != FOREIGN_INSTANCE_ID)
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

fn tool_json_with_untracked_install_dirs(repository_root: &Path) -> String {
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
            "\"{name}\":[{{\"version\":\"global\",\"installed\":true,\"active\":false}},{{\"version\":\"latest\",\"installed\":true,\"active\":false}},{{\"version\":\"1.0.0\",\"requested_version\":\"{expected}\",\"installed\":true,\"active\":true}}]"
        ));
    }
    output.push_str("}\n");
    output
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

fn provider_names(manifest: &Manifest) -> BTreeSet<String> {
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

fn repository_fixture() -> (tempfile::TempDir, PathBuf, Manifest, HostConfig) {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    copy_repository_fixture(Path::new(REPOSITORY_ROOT), &repository_root);
    let manifest = Manifest::load(&repository_root).expect("temporary manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    (repository, repository_root, manifest, host_config)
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
