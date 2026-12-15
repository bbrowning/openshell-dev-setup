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
    plan::VmHostConfig,
    plan::{self, HostConfig},
    status::{
        self, GatewayProvider, GatewaySandbox, ImageIdentityStatus, MockOpenShell,
        OpenShellAdapter, ProviderProfileDescription, RealOpenShell, SandboxClassification,
        VmImageIdentity,
    },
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

    let output = report.human_readable();
    assert!(
        output.starts_with("ods status\nStatus: ok\nNext action: No action required.\n\nDetail:\n"),
        "{output}"
    );
    assert!(output.contains("Host state: absent"), "{output}");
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
                phase: "Ready".to_string(),
                attached_providers: Vec::new(),
            },
            GatewaySandbox {
                id: "test-instance".to_string(),
                name: "ods-tier1-test".to_string(),
                phase: "Ready".to_string(),
                attached_providers: provider_names(&manifest, Role::Test),
            },
        ])
        .with_vm_image_identity_for_sandbox("test-instance", expected_vm_image_identity(&manifest));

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
            name: "ods-tier1-default".to_string(),
            phase: "Ready".to_string(),
            attached_providers: provider_names(&manifest, Role::Default),
        }])
        .with_vm_image_identity(expected_vm_image_identity(&manifest));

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
    assert_eq!(
        report.sandboxes[0].image_identity,
        ImageIdentityStatus::Verified
    );
    assert!(report.host_state_present);
}

#[test]
fn vm_image_identity_drift_fails_closed() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let providers = expected_providers(&repository_root, &manifest, &host_config);
    write_default_role_state(home.path(), &manifest, &providers);
    let mut identity = expected_vm_image_identity(&manifest);
    identity
        .image_identity
        .replace_range(identity.image_identity.len() - 1.., "0");

    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![GatewaySandbox {
            id: "pre-ods-tier1".to_string(),
            name: "tier1".to_string(),
            phase: "Ready".to_string(),
            attached_providers: provider_names(&manifest, Role::Default),
        }])
        .with_vm_image_identity(identity);

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    assert!(!report.ok, "{}", report.human_readable());
    assert_eq!(
        report.sandboxes[0].image_identity,
        ImageIdentityStatus::Mismatch
    );
    assert!(report.sandboxes[0]
        .checks
        .iter()
        .any(|check| check.name == "vm-image-identity" && !check.ok));
}

#[test]
fn missing_vm_image_identity_fails_closed() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let providers = expected_providers(&repository_root, &manifest, &host_config);
    write_default_role_state(home.path(), &manifest, &providers);

    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![GatewaySandbox {
            id: "pre-ods-tier1".to_string(),
            name: "tier1".to_string(),
            phase: "Ready".to_string(),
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

    assert!(!report.ok, "{}", report.human_readable());
    assert_eq!(
        report.sandboxes[0].image_identity,
        ImageIdentityStatus::Missing
    );
    assert!(report.sandboxes[0]
        .checks
        .iter()
        .any(|check| check.name == "vm-image-reference" && !check.ok));
}

#[test]
fn non_ready_managed_sandbox_is_unauditable_for_current_boot() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let providers = expected_providers(&repository_root, &manifest, &host_config);
    write_default_role_state(home.path(), &manifest, &providers);

    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![GatewaySandbox {
            id: "pre-ods-tier1".to_string(),
            name: "tier1".to_string(),
            phase: "Stopped".to_string(),
            attached_providers: provider_names(&manifest, Role::Default),
        }])
        .with_vm_image_identity(expected_vm_image_identity(&manifest));

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");

    assert!(!report.ok, "{}", report.human_readable());
    assert_eq!(
        report.sandboxes[0].image_identity,
        ImageIdentityStatus::NotReady
    );
    assert!(report.sandboxes[0]
        .checks
        .iter()
        .any(|check| check.name == "vm-sandbox-ready" && !check.ok));
}

#[test]
fn real_adapter_reads_vm_identity_files_and_rejects_symlinks() {
    let state_directory = tempfile::tempdir().expect("temporary VM state directory");
    let sandbox_directory = state_directory.path().join("sandboxes/test-instance");
    fs::create_dir_all(&sandbox_directory).expect("sandbox state directory");
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let expected = expected_vm_image_identity(&manifest);
    fs::write(
        sandbox_directory.join("image-reference"),
        format!("{}\n", expected.image_reference),
    )
    .expect("image reference");
    fs::write(
        sandbox_directory.join("image-identity"),
        format!("{}\n", expected.image_identity),
    )
    .expect("image identity");
    let adapter = RealOpenShell::with_vm(
        "unused-openshell",
        VmHostConfig {
            state_dir: state_directory.path().to_path_buf(),
            image_account: "image-account".to_string(),
        },
    );

    let actual = adapter
        .read_vm_image_identity("test-instance")
        .expect("VM image identity")
        .expect("identity should exist");
    assert_eq!(actual, expected);

    let unsafe_error = adapter
        .read_vm_image_identity("../escape")
        .expect_err("unsafe sandbox ID should fail");
    assert!(
        unsafe_error.to_string().contains("unsafe sandbox ID"),
        "{unsafe_error}"
    );

    fs::remove_file(sandbox_directory.join("image-identity")).expect("remove identity");
    fs::write(state_directory.path().join("target"), "target\n").expect("symlink target");
    std::os::unix::fs::symlink(
        state_directory.path().join("target"),
        sandbox_directory.join("image-identity"),
    )
    .expect("symlinked identity");
    let error = adapter
        .read_vm_image_identity("test-instance")
        .expect_err("symlink should fail");
    assert!(
        error.to_string().contains("must be a regular file"),
        "{error}"
    );

    fs::remove_file(sandbox_directory.join("image-identity")).expect("remove symlink");
    fs::write(sandbox_directory.join("image-identity"), "bad\nidentity\n")
        .expect("malformed identity");
    let malformed_error = adapter
        .read_vm_image_identity("test-instance")
        .expect_err("embedded newline should fail");
    assert!(
        malformed_error.to_string().contains("control characters"),
        "{malformed_error}"
    );

    fs::write(sandbox_directory.join("image-identity"), "x".repeat(4097))
        .expect("oversized identity");
    let oversized_error = adapter
        .read_vm_image_identity("test-instance")
        .expect_err("oversized identity should fail");
    assert!(
        oversized_error.to_string().contains("exceeds 4096 bytes"),
        "{oversized_error}"
    );
}

#[test]
fn same_name_different_profile_fails_closed() {
    let home = tempfile::tempdir().expect("temporary home");
    let (repository_root, manifest, host_config) = repository_fixture();
    let providers = mock_gateway_providers(&manifest);
    let unexpected_profile = ProviderProfileDescription {
        id: "github".to_string(),
        display_name: "Unexpected GitHub profile".to_string(),
        ..ProviderProfileDescription::default()
    };
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_providers(providers)
        .with_provider_profile(unexpected_profile);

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
            .any(|provider| provider.detail.contains("differs in display name")),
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
    fs::write(&config_path, host_config_text()).expect("config");
    fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("file mode");

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args(["--profile-path", REPOSITORY_ROOT, "status"])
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

fn mock_gateway_providers(manifest: &Manifest) -> Vec<GatewayProvider> {
    let providers = &manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers;

    providers
        .iter()
        .map(|provider| GatewayProvider {
            id: provider.id.clone(),
            name: provider.provider_name.clone(),
            provider_type: provider.provider_type.clone(),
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

fn expected_vm_image_identity(manifest: &Manifest) -> VmImageIdentity {
    VmImageIdentity {
        image_reference: manifest.image_reference(),
        image_identity: status::expected_vm_image_identity(
            &manifest.openshell_cli.version,
            &manifest.image.index_digest,
            "image-account",
        ),
    }
}

fn host_config_text() -> String {
    format!(
        "llm_host: {LLM_HOST}\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n"
    )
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
