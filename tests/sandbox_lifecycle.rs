use std::{collections::BTreeSet, fs, path::Path};

use ods::{
    catalog,
    host_state::TransactionPhase,
    manifest::{self, Manifest, Role},
    plan::HostConfig,
    sandbox::{self, SandboxListFilter, SandboxStateStore, SandboxVerificationStatus},
    status::{
        expected_vm_image_identity, GatewaySandbox, MockOpenShell, OpenShellAdapter,
        VmImageIdentity,
    },
};
use sha2::{Digest as Sha256Digest, Sha256};

const SOURCE: &str = "https://github.com/example/openshell-sandbox-catalog.git";
const COMMIT: &str = "0000000000000000000000000000000000000000";
const GIT_REF: &str = "v1.0.0";
const ALIAS: &str = "daily";
const TEMPLATE_NAME: &str = "alpha";
const LLM_HOST: &str = "llm.internal.example.test";
const FOREIGN_INSTANCE_ID: &str = "foreign-instance";

const BASE_POLICY: &str = "version: 1\nfilesystem:\n  include_workdir: true\n";
const ALPHA_POLICY: &str = "version: 1\nnetwork_policies:\n  web_broad:\n    name: web-broad-https\n  mise_tooling:\n    name: mise-tooling\n";
const BETA_POLICY: &str = "version: 1\nname: beta\n";
const ADAPTER: &str = "print(\"adapter\")\n";
const ALPHA_MISE: &str = "[tools]\nalpha = \"1.0.0\"\n";
const BETA_MISE: &str = "[tools]\nbeta = \"2.0.0\"\n";
const GITHUB_PROFILE: &str = "id: github\ndisplay_name: GitHub\ndescription: GitHub API and Git operations\ncategory: source_control\ncredentials:\n  - name: api_token\n    description: GitHub token\n    env_vars: [GITHUB_TOKEN, GH_TOKEN]\n    required: true\n    auth_style: bearer\n    header_name: authorization\ndiscovery:\n  credentials: [api_token]\nendpoints:\n  - host: api.github.com\n    port: 443\n    protocol: rest\n    access: read-only\n    enforcement: enforce\nbinaries:\n  - /usr/bin/gh\n";

#[test]
fn rejects_v2_state_with_a_clear_fail_closed_error() {
    let home = tempfile::tempdir().expect("home");
    write_host_config(home.path());
    let state_directory = home.path().join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    let state_path = state_directory.join("state.yaml");
    fs::write(&state_path, "schema_version: 2\nsandboxes: []\n").expect("v2 state");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).expect("state mode");
    }

    let store = SandboxStateStore::for_home(home.path());
    let error = store.read().expect_err("v2 state must fail closed");
    assert!(
        error.to_string().contains("schema v2"),
        "unexpected error: {error}"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .arg("sandbox")
        .arg("list")
        .env("HOME", home.path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods sandbox list");
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr");
    assert!(stderr.contains("schema v2"), "unexpected stderr: {stderr}");
}

#[test]
fn installed_catalog_create_records_digest_binding() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");

    let adapter = mock_adapter(&catalog, &execution, &host_config, vec![foreign_sandbox()])
        .with_created_instance_id("foo-instance");
    let summary = sandbox::create(
        home.path(),
        ALIAS,
        TEMPLATE_NAME,
        "foo",
        Some("ods-foo"),
        &host_config,
        &adapter,
        &adapter,
    )
    .expect("create sandbox");
    assert_eq!(summary.instance_id, "foo-instance");
    assert_eq!(summary.transaction_phase, TransactionPhase::Verifying);
    assert!(summary.managed_id.starts_with("sbx_"));
    assert_eq!(summary.managed_id.len(), "sbx_".len() + 64);

    let store = SandboxStateStore::for_home(home.path());
    let state = store.read().expect("read state").expect("state");
    assert_eq!(state.schema_version, 3);
    let record = state.find_by_name("foo").expect("record").clone();
    assert_eq!(record.catalog_digest, *catalog.catalog_digest());
    assert_eq!(record.catalog_source, SOURCE);
    assert_eq!(record.catalog_ref, GIT_REF);
    assert_eq!(record.catalog_commit, COMMIT);
    assert_eq!(record.catalog_path, None);
    assert_eq!(record.template_name, TEMPLATE_NAME);
    let manifest = catalog::CatalogManifest::load(catalog.root()).expect("installed catalog");
    assert_eq!(
        record.template_digest,
        manifest
            .template_digest(TEMPLATE_NAME)
            .expect("template digest")
    );
    assert_eq!(record.managed_id, summary.managed_id);
}

#[test]
fn zero_one_and_multiple_managed_records_coexist_with_foreign_sources() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let store = SandboxStateStore::for_home(home.path());
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "unused-name");

    let zero_adapter = mock_adapter(&catalog, &execution, &host_config, vec![foreign_sandbox()]);
    let zero =
        sandbox::list(&store, &zero_adapter, SandboxListFilter::All).expect("zero-record list");
    assert_eq!(zero.len(), 1);
    assert_eq!(zero[0].instance_id, FOREIGN_INSTANCE_ID);
    assert!(
        sandbox::list(&store, &zero_adapter, SandboxListFilter::Managed)
            .expect("managed list")
            .is_empty()
    );

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );
    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "bar",
        Some("ods-bar"),
        "bar-instance",
        vec![foreign_sandbox(), gateway("foo-instance", "ods-foo")],
    );
    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "baz",
        Some("ods-baz"),
        "baz-instance",
        vec![
            foreign_sandbox(),
            gateway("foo-instance", "ods-foo"),
            gateway("bar-instance", "ods-bar"),
        ],
    );

    let managed_gateways = vec![
        foreign_sandbox(),
        managed_gateway(&execution, "foo-instance", "ods-foo"),
        managed_gateway(&execution, "bar-instance", "ods-bar"),
        managed_gateway(&execution, "baz-instance", "ods-baz"),
    ];
    let healthy = healthy_adapter(&catalog, &execution, &host_config, managed_gateways.clone());
    let managed =
        sandbox::list(&store, &healthy, SandboxListFilter::Managed).expect("managed list");
    assert_eq!(managed.len(), 3);
    assert!(managed
        .iter()
        .all(|entry| entry.kind == sandbox::SandboxEntryKind::Managed));
    let listed = names(&managed);
    assert_eq!(listed, ["bar", "baz", "foo"]);

    for name in ["foo", "bar", "baz"] {
        let report = sandbox::verify(&host_config, home.path(), &healthy, name).expect("verify");
        assert_eq!(
            report.status,
            SandboxVerificationStatus::Healthy,
            "{}",
            report.human_readable()
        );
    }

    let state = store.read().expect("read state").expect("state");
    assert!(state
        .sandboxes
        .iter()
        .all(|record| record.transaction_phase == TransactionPhase::Complete));

    drop(fixture);
}

#[test]
fn rename_then_recreate_preserves_both_exact_instances() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let store = SandboxStateStore::for_home(home.path());
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo-old");

    let old = create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo-old"),
        "old-instance",
        vec![foreign_sandbox()],
    );
    let renamed = sandbox::rename(&store, "foo", "foo-retired").expect("rename");
    assert_eq!(renamed.name, "foo-retired");
    assert_eq!(renamed.instance_id, old.instance_id);

    let replacement = create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo-new"),
        "new-instance",
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "old-instance", "ods-foo-old"),
        ],
    );
    assert_ne!(replacement.managed_id, renamed.managed_id);

    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("replacement").instance_id,
        "new-instance"
    );
    assert_eq!(
        state
            .find_by_name("foo-retired")
            .expect("retired")
            .instance_id,
        "old-instance"
    );

    let healthy = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "old-instance", "ods-foo-old"),
            managed_gateway(&execution, "new-instance", "ods-foo-new"),
        ],
    );
    for name in ["foo", "foo-retired"] {
        let report = sandbox::verify(&host_config, home.path(), &healthy, name).expect("verify");
        assert_eq!(report.status, SandboxVerificationStatus::Healthy);
    }

    drop(fixture);
}

#[test]
fn delete_requires_the_exact_instance_id_and_only_touches_managed_records() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let store = SandboxStateStore::for_home(home.path());
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );
    let healthy_sandboxes = || {
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ]
    };

    let adapter = healthy_adapter(&catalog, &execution, &host_config, healthy_sandboxes());
    sandbox::verify(&host_config, home.path(), &adapter, "foo").expect("verify to complete");

    let adapter = healthy_adapter(&catalog, &execution, &host_config, healthy_sandboxes());
    let error = sandbox::delete(home.path(), &adapter, "foo", "other-instance", false)
        .expect_err("wrong instance ID must fail closed");
    assert!(error.to_string().contains("does not match"), "{error}");
    assert!(store
        .read()
        .expect("read state")
        .expect("state")
        .find_by_name("foo")
        .is_ok());

    let adapter = healthy_adapter(&catalog, &execution, &host_config, healthy_sandboxes());
    let error = sandbox::delete(
        home.path(),
        &adapter,
        FOREIGN_INSTANCE_ID,
        FOREIGN_INSTANCE_ID,
        false,
    )
    .expect_err("foreign sandboxes cannot be deleted by name");
    assert!(error.to_string().contains("is not managed"), "{error}");

    let adapter = healthy_adapter(&catalog, &execution, &host_config, healthy_sandboxes());
    let summary = sandbox::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect("delete exact managed instance");
    assert_eq!(summary.instance_id, "foo-instance");
    assert!(!summary.record_only);
    assert_eq!(adapter.delete_calls(), vec!["foo-instance".to_string()]);

    let state = store.read().expect("read state").expect("state");
    assert!(state.sandboxes.is_empty());
    assert_eq!(
        adapter.list_sandboxes().expect("gateway sandboxes"),
        vec![foreign_sandbox()]
    );

    drop(fixture);
}

#[test]
fn verify_fails_closed_with_install_instruction_when_catalog_is_missing() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    let adapter = mock_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ],
    );
    fs::remove_dir_all(catalog.root()).expect("remove installed catalog");
    let error = sandbox::verify(&host_config, home.path(), &adapter, "foo")
        .expect_err("missing installed catalog must fail closed");
    let message = error.to_string();
    assert!(
        message.contains(&format!(
            "ods catalog install {SOURCE} --git-ref {COMMIT} --alias <alias>"
        )),
        "unexpected error: {message}"
    );

    drop(fixture);
}

#[test]
fn catalog_installed_with_path_records_it_and_reinstalls_exactly() {
    let source = tempfile::tempdir().expect("fixture directory");
    let subdir = source.path().join("sub/dir");
    fs::create_dir_all(&subdir).expect("catalog subdirectory");
    write_catalog_fixture(&subdir);
    let home = tempfile::tempdir().expect("home");
    let catalog = catalog::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        GIT_REF,
        COMMIT,
        Some("sub/dir"),
        ALIAS,
    )
    .expect("install catalog from subdirectory");

    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    let record = SandboxStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .expect("state")
        .find_by_name("foo")
        .expect("record")
        .clone();
    assert_eq!(record.catalog_path.as_deref(), Some("sub/dir"));
    assert_eq!(record.catalog_commit, COMMIT);

    let adapter = mock_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ],
    );
    fs::remove_dir_all(catalog.root()).expect("remove installed catalog");
    let error = sandbox::verify(&host_config, home.path(), &adapter, "foo")
        .expect_err("missing installed catalog must fail closed");
    let message = error.to_string();
    assert!(
        message.contains(&format!(
            "ods catalog install {SOURCE} --git-ref {COMMIT} --path sub/dir --alias <alias>"
        )),
        "unexpected error: {message}"
    );
}

#[test]
fn verify_fails_closed_when_installed_catalog_is_tampered_with() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let digest = catalog.catalog_digest().clone();
    let root = catalog.root().to_path_buf();
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    fs::write(root.join("guest/alpha-mise.toml"), BETA_MISE).expect("tampered mise config");
    let adapter = mock_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ],
    );
    let error = sandbox::verify(&host_config, home.path(), &adapter, "foo")
        .expect_err("tampered installed catalog must fail closed");
    assert!(
        error.to_string().contains("--git-ref"),
        "unexpected error: {error}"
    );

    drop(fixture);
    let _ = digest;
}

#[test]
fn verify_fails_closed_when_recorded_template_digest_does_not_match() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    // Rewrite the state record to pin a mismatched template digest, exercising the
    // template-digest arm of digest-pinned resolution directly.
    let store = SandboxStateStore::for_home(home.path());
    let mut state = store.read().expect("read state").expect("state");
    let manifest = catalog::CatalogManifest::load(catalog.root()).expect("installed catalog");
    let beta_digest = manifest.template_digest("beta").expect("beta digest");
    state.sandboxes[0].template_digest = beta_digest;
    store.try_mutate(|_| Ok(state)).expect("rewrite state");

    let adapter = mock_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ],
    );
    let error = sandbox::verify(&host_config, home.path(), &adapter, "foo")
        .expect_err("template digest mismatch must fail closed");
    let message = error.to_string();
    assert!(message.contains("re-hashes"), "unexpected error: {message}");
    assert!(message.contains("--git-ref"), "unexpected error: {message}");

    drop(fixture);
}

#[test]
fn verify_resolves_installed_content_without_any_alias() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    // Drop every alias from the registry; digest-rooted resolution must not consult it.
    let registry_path = home.path().join(".config/ods/catalogs.yaml");
    fs::write(&registry_path, "schema_version: 1\ncatalogs: {}\n").expect("empty registry");

    let healthy = healthy_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ],
    );
    let report = sandbox::verify(&host_config, home.path(), &healthy, "foo").expect("verify");
    assert_eq!(report.status, SandboxVerificationStatus::Healthy);

    drop(fixture);
}

#[test]
fn create_fails_closed_for_unknown_catalog_alias_and_template() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    let adapter = mock_adapter(&catalog, &execution, &host_config, vec![foreign_sandbox()])
        .with_created_instance_id("foo-instance");
    let error = sandbox::create(
        home.path(),
        "ghost",
        TEMPLATE_NAME,
        "foo",
        Some("ods-foo"),
        &host_config,
        &adapter,
        &adapter,
    )
    .expect_err("unknown alias must fail closed");
    assert!(error.to_string().contains("cannot be resolved"), "{error}");

    let adapter = mock_adapter(&catalog, &execution, &host_config, vec![foreign_sandbox()])
        .with_created_instance_id("foo-instance");
    let error = sandbox::create(
        home.path(),
        ALIAS,
        "ghost",
        "foo",
        Some("ods-foo"),
        &host_config,
        &adapter,
        &adapter,
    )
    .expect_err("unknown template must fail closed");
    assert!(error.to_string().contains("ghost"), "{error}");

    drop(fixture);
}

#[test]
fn foreign_source_is_not_backable_or_deletable_by_name() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "unused-name");

    let adapter = mock_adapter(&catalog, &execution, &host_config, vec![foreign_sandbox()]);
    let error = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Name(FOREIGN_INSTANCE_ID),
        &adapter,
    )
    .expect_err("foreign sources cannot be selected by name");
    assert!(error.to_string().contains("is not managed"), "{error}");

    let error = sandbox::backup(
        home.path(),
        sandbox::SandboxBackupSelector::Name("foreign-name"),
        &adapter,
    )
    .expect_err("unknown names must fail closed");
    assert!(error.to_string().contains("is not managed"), "{error}");

    drop(fixture);
}

#[test]
fn reconcile_rejects_a_drifted_creation_plan() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    // Rewrite the recorded plan hash; reconcile must fail closed rather than re-render it.
    let store = SandboxStateStore::for_home(home.path());
    let mut state = store.read().expect("read state").expect("state");
    state.sandboxes[0].plan_hash =
        Some(manifest::Digest::try_from(format!("sha256:{}", "f".repeat(64))).expect("digest"));
    store.try_mutate(|_| Ok(state)).expect("rewrite state");

    let adapter = mock_adapter(
        &catalog,
        &execution,
        &host_config,
        vec![
            foreign_sandbox(),
            managed_gateway(&execution, "foo-instance", "ods-foo"),
        ],
    );
    let error = sandbox::reconcile(&host_config, home.path(), &adapter, &adapter, "foo")
        .expect_err("drifted creation plan must fail closed");
    assert!(error.to_string().contains("creation plan"), "{error}");

    drop(fixture);
}

#[test]
fn creation_plan_hash_binds_the_pinned_catalog_digest() {
    let fixture = Fixture::new();
    let home = tempfile::tempdir().expect("home");
    let catalog = install_fixture(home.path(), &fixture);
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let execution = execution_manifest(&catalog, TEMPLATE_NAME, "ods-foo");

    create_sandbox(
        &catalog,
        home.path(),
        &host_config,
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_sandbox()],
    );

    let state = SandboxStateStore::for_home(home.path())
        .read()
        .expect("read state")
        .expect("state");
    let record = state.find_by_name("foo").expect("record");
    assert_eq!(
        record.catalog_digest,
        *catalog.catalog_digest(),
        "record pins the installed catalog digest"
    );
    assert_ne!(
        record.catalog_digest.as_ref(),
        record.template_digest.as_ref()
    );
    assert!(record.plan_hash.is_some());
    assert_eq!(
        record.provider_identities.len(),
        execution_manifest_provider_count(&execution)
    );

    drop(fixture);
}

fn execution_manifest_provider_count(manifest: &Manifest) -> usize {
    manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .map(|role| role.providers.len())
        .unwrap_or_default()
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

fn names(entries: &[sandbox::SandboxListEntry]) -> Vec<String> {
    let mut names = entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect::<Vec<_>>();
    names.sort();
    names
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
        if sandbox.id == FOREIGN_INSTANCE_ID {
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
    fs::read_to_string(root.join(path)).expect("policy")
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
    let config = manifest
        .guest_files
        .iter()
        .find(|file| file.destination.as_ref() == "/sandbox/.config/mise/config.toml")
        .expect("mise config guest file");
    let source = config.source.as_ref().trim_start_matches("repo://");
    let config_text = fs::read_to_string(root.join(source)).expect("mise config");
    let parsed: toml::Table = toml::from_str(&config_text).expect("parse mise config");
    let tools = parsed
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

fn foreign_sandbox() -> GatewaySandbox {
    gateway(FOREIGN_INSTANCE_ID, "foreign-physical")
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

fn write_host_config(home: &Path) {
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_directory, fs::Permissions::from_mode(0o700))
            .expect("config directory mode");
    }
    let state_directory = home.join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    let config_path = config_directory.join("config.yaml");
    fs::write(
        &config_path,
        "llm_host: llm.internal.example.test\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n",
    )
    .expect("host config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
            .expect("host config mode");
    }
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

use std::process::Command;
