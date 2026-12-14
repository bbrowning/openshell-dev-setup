use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

use ods::{
    manifest::Manifest,
    plan::HostConfig,
    status::{self, ImageIdentityStatus, OpenShellAdapter, ProviderIdentityStatus, RealOpenShell},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";

#[test]
fn real_adapter_preflight_is_read_only_and_verifies_profile_identity() {
    let home = tempfile::tempdir().expect("temporary home");
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let executable = repository_root.join("tests/fixtures/openshell");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("status report");
    let repeated_report = status::run_with_manifest(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        &adapter,
    )
    .expect("repeated status report");

    assert!(report.ok, "{}", report.human_readable());
    assert_eq!(report.cli_version, "0.1.11");
    assert_eq!(report, repeated_report);
    assert_eq!(report.providers.len(), 3);
    assert!(report
        .providers
        .iter()
        .all(|provider| provider.identity == ProviderIdentityStatus::Verified));
    assert_eq!(report.sandboxes.len(), 1);
    assert_eq!(report.sandboxes[0].id, "pre-ods-tier1");
    assert_eq!(
        report.sandboxes[0].image_identity,
        ImageIdentityStatus::NotInspected
    );
    assert_eq!(
        report.sandboxes[0].attached_providers,
        vec!["github", "llm", "llm-anthropic"]
    );
    assert!(report
        .human_readable()
        .contains("provider profile identity verified"));
    assert!(!report.human_readable().contains(LLM_HOST));
    assert!(!home.path().join(".local/state/ods").exists());
}

#[test]
fn real_adapter_rejects_unexpected_json() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    fs::write(&executable, "#!/bin/sh\nprintf '%s\\n' 'not-json'\n").expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let error = adapter
        .gateway_reachable()
        .expect_err("invalid JSON should fail");

    assert!(
        error.to_string().contains("returned invalid JSON"),
        "{error}"
    )
}

#[test]
fn test_role_plan_needs_no_openshell_and_writes_no_state() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args(["t1", "plan", "--role", "test"])
        .current_dir(REPOSITORY_ROOT)
        .env("HOME", home.path())
        .env("PATH", "/nonexistent")
        .output()
        .expect("ods plan process");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("plan output");
    assert!(stdout.contains("Role: test"), "{stdout}");
    assert!(stdout.contains("Plan hash: sha256:"), "{stdout}");
    assert!(!home.path().join(".local/state/ods").exists());
}

fn write_host_config(home: &Path) {
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(
        &config_directory,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("config directory mode");
    let config_path = config_directory.join("config.yaml");
    fs::write(&config_path, host_config_text()).expect("config");
    fs::set_permissions(&config_path, PermissionsExt::from_mode(0o600)).expect("config mode");
}

fn host_config_text() -> String {
    format!(
        "llm_host: {LLM_HOST}\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n"
    )
}
