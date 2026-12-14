use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use ods::{
    host_state::{
        HostState, HostStateStore, Provenance, ProviderIdentity, RoleState, Timestamp,
        TransactionPhase,
    },
    manifest::{Digest, Manifest, Role},
    plan::{self, HostConfig},
    status::{self, GatewayProvider, GatewaySandbox, MockOpenShell, SandboxClassification},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";

#[test]
fn pre_ods_tier1_is_foreign_and_status_is_read_only() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter");

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    assert!(report.ok, "{}", report.human_readable());
    assert_eq!(report.sandboxes.len(), 1);
    assert_eq!(report.sandboxes[0].name, "tier1");
    assert_eq!(
        report.sandboxes[0].classification,
        SandboxClassification::Foreign
    );
    assert!(!home.path().join(".local/state/ods").exists());
}

#[test]
fn test_role_exact_id_does_not_select_the_existing_tier1() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let providers = expected_providers(&repository_root, &manifest, &host_config);
    let state_path = home.path().join(".local/state/ods/state.yaml");
    write_test_role_state(home.path(), &manifest, &providers);
    let state_before = fs::read(&state_path).expect("state before status");

    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![
            GatewaySandbox {
                id: "pre-ods-tier1".to_string(),
                name: "tier1".to_string(),
                image_digest: Some(manifest.image.index_digest.clone()),
                attached_providers: Vec::new(),
            },
            GatewaySandbox {
                id: "test-instance".to_string(),
                name: "ods-tier1-test".to_string(),
                image_digest: Some(manifest.image.index_digest.clone()),
                attached_providers: provider_names(&manifest, Role::Test),
            },
        ]);

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    let tier1 = report
        .sandboxes
        .iter()
        .find(|sandbox| sandbox.name == "tier1")
        .expect("existing tier1");
    let test_sandbox = report
        .sandboxes
        .iter()
        .find(|sandbox| sandbox.id == "test-instance")
        .expect("test sandbox");

    assert!(report.ok, "{}", report.human_readable());
    assert_eq!(tier1.classification, SandboxClassification::Foreign);
    assert_eq!(test_sandbox.classification, SandboxClassification::Test);
    assert_eq!(
        fs::read(&state_path).expect("state after status"),
        state_before
    );
}

#[test]
fn adopted_exact_id_classifies_as_default() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let identities = expected_providers(&repository_root, &manifest, &host_config);
    write_default_role_state(home.path(), &manifest, &identities);

    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![GatewaySandbox {
            id: "pre-ods-tier1".to_string(),
            name: "tier1".to_string(),
            image_digest: Some(manifest.image.index_digest.clone()),
            attached_providers: provider_names(&manifest, Role::Default),
        }]);

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    assert!(report.ok, "{}", report.human_readable());
    assert_eq!(
        report.sandboxes[0].classification,
        SandboxClassification::Default
    );
    assert!(report.host_state_present);
}

#[test]
fn same_name_different_profile_fails_closed() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let mut providers = mock_gateway_providers(&repository_root, &manifest, &host_config);
    providers[0]
        .identity
        .as_mut()
        .expect("mock identity")
        .profile_hash = Digest::try_from(
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    )
    .expect("digest");
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_providers(providers);

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    assert!(!report.ok);
    assert!(
        report
            .providers
            .iter()
            .any(|provider| provider.detail.contains("different profile identity")),
        "{}",
        report.human_readable()
    );
}

#[test]
fn missing_provider_fails_closed() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_providers(Vec::new());

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    assert!(!report.ok);
    assert!(
        report
            .providers
            .iter()
            .any(|provider| provider.detail.contains("missing")),
        "{}",
        report.human_readable()
    );
}

#[test]
fn cli_version_and_gateway_checks_fail_closed() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let base_adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter");

    let version_report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &base_adapter.clone().with_cli_version("0.1.10"),
    )
    .expect("version report");
    let gateway_report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &base_adapter.with_gateway_reachable(false),
    )
    .expect("gateway report");

    assert!(!version_report.ok);
    assert!(!gateway_report.ok);
    assert!(version_report
        .checks
        .iter()
        .any(|check| check.name == "openshell-cli-version" && !check.ok));
    assert!(gateway_report
        .checks
        .iter()
        .any(|check| check.name == "gateway-reachable" && !check.ok));
}

#[test]
fn cli_status_uses_the_real_adapter_and_does_not_write_state() {
    let home = tempfile::tempdir().expect("temporary home");
    let config_directory = home.path().join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(
        &config_directory,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("directory mode");
    let config_path = config_directory.join("config.yaml");
    fs::write(&config_path, format!("llm_host: {LLM_HOST}\n")).expect("config");
    fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("file mode");

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .arg("status")
        .current_dir(REPOSITORY_ROOT)
        .env("HOME", home.path())
        .env(
            "PATH",
            format!(
                "{}:{}",
                PathBuf::from(REPOSITORY_ROOT)
                    .join("tests/fixtures")
                    .display(),
                std::env::var("PATH").expect("PATH")
            ),
        )
        .output()
        .expect("ods status process");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("status output");
    assert!(stdout.contains("pre-ods-tier1"), "{stdout}");
    assert!(stdout.contains("foreign"), "{stdout}");
    assert!(stdout.contains("Status: ok"), "{stdout}");
    assert!(!home.path().join(".local/state/ods").exists());
}

fn repository_fixture() -> (PathBuf, Manifest, HostConfig) {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    (repository_root, manifest, host_config)
}

fn expected_providers(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
) -> Vec<ProviderIdentity> {
    manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers
        .iter()
        .map(|provider| {
            plan::rendered_provider_identity(repository_root, manifest, provider, host_config)
                .expect("provider identity")
        })
        .collect()
}

fn mock_gateway_providers(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
) -> Vec<GatewayProvider> {
    let providers = &manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers;

    expected_providers(repository_root, manifest, host_config)
        .into_iter()
        .zip(providers)
        .map(|(identity, provider)| GatewayProvider {
            id: provider.id.clone(),
            name: provider.provider_name.clone(),
            provider_type: provider.provider_type.clone(),
            identity: Some(identity),
        })
        .collect()
}

fn provider_names(manifest: &Manifest, role: Role) -> Vec<String> {
    manifest
        .roles
        .iter()
        .find(|role_config| role_config.role == role)
        .expect("role")
        .providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect()
}

fn write_test_role_state(home: &Path, manifest: &Manifest, providers: &[ProviderIdentity]) {
    let role_state = RoleState {
        role: Role::Test,
        instance_id: "test-instance".to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: manifest.semantic_digest().expect("manifest digest"),
        plan_hash: Some(
            Digest::try_from(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            )
            .expect("plan hash"),
        ),
        resolved_image_digest: manifest.image.index_digest.clone(),
        provider_identities: providers.to_vec(),
        approved_requests: Vec::new(),
        backup: None,
        created_at: Timestamp {
            unix_seconds: 1,
            nanoseconds: 0,
        },
        updated_at: Timestamp {
            unix_seconds: 1,
            nanoseconds: 0,
        },
    };
    write_state(home, role_state);
}

fn write_default_role_state(home: &Path, manifest: &Manifest, providers: &[ProviderIdentity]) {
    let role_state = RoleState {
        role: Role::Default,
        instance_id: "pre-ods-tier1".to_string(),
        provenance: Provenance::AdoptedAsIs,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: manifest.semantic_digest().expect("manifest digest"),
        plan_hash: None,
        resolved_image_digest: manifest.image.index_digest.clone(),
        provider_identities: providers.to_vec(),
        approved_requests: Vec::new(),
        backup: None,
        created_at: Timestamp {
            unix_seconds: 1,
            nanoseconds: 0,
        },
        updated_at: Timestamp {
            unix_seconds: 1,
            nanoseconds: 0,
        },
    };
    write_state(home, role_state);
}

fn write_state(home: &Path, role_state: RoleState) {
    let state = HostState {
        schema_version: 1,
        roles: vec![role_state],
    };
    HostStateStore::for_home(home)
        .try_mutate(move |_| Ok(state))
        .expect("write host state");
}
