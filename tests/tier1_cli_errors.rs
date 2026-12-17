use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use ods::{
    host_state::{Provenance, Timestamp, TransactionPhase},
    manifest::Digest,
    tier1::{Tier1Sandbox, Tier1State, TIER1_STATE_SCHEMA_VERSION},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");

#[test]
fn tier1_list_without_a_profile_prints_golden_output() {
    let home = tempfile::tempdir().expect("temporary home");
    let gateway = tempfile::tempdir().expect("temporary gateway");
    write_host_config(home.path());
    write_mock_gateway(gateway.path(), false);
    let output = run_ods(home.path(), Some(gateway.path()), ["t1", "list"]);

    assert!(output.status.success(), "{output:?}");
    assert_golden_output(
        "tier1_list_no_profile.stdout",
        "tier1_list_no_profile.stderr",
        &output,
        home.path(),
    );
}

#[test]
fn tier1_list_with_schema_v1_state_prints_golden_stderr() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());
    write_schema_v1_state(home.path());
    let output = run_ods(
        home.path(),
        None,
        ["--profile-path", REPOSITORY_ROOT, "t1", "list"],
    );

    assert!(!output.status.success());
    assert_golden_stderr("tier1_list_schema_v1_state.stderr", &output, home.path());
}

#[test]
fn tier1_show_unknown_name_prints_golden_stderr() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());
    write_state(
        home.path(),
        Tier1State {
            schema_version: TIER1_STATE_SCHEMA_VERSION,
            sandboxes: vec![managed_sandbox("known", "instance-known")],
        },
    );
    let output = run_ods(
        home.path(),
        None,
        [
            "--profile-path",
            REPOSITORY_ROOT,
            "t1",
            "show",
            "--name",
            "missing",
        ],
    );

    assert!(!output.status.success());
    assert_golden_stderr("tier1_show_unknown_name.stderr", &output, home.path());
}

#[test]
fn tier1_show_ambiguous_name_prints_golden_stderr() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());
    write_state(
        home.path(),
        Tier1State {
            schema_version: TIER1_STATE_SCHEMA_VERSION,
            sandboxes: vec![
                managed_sandbox("shared", "instance-one"),
                managed_sandbox("shared", "instance-two"),
            ],
        },
    );
    let output = run_ods(
        home.path(),
        None,
        [
            "--profile-path",
            REPOSITORY_ROOT,
            "t1",
            "show",
            "--name",
            "shared",
        ],
    );

    assert!(!output.status.success());
    assert_golden_stderr("tier1_show_ambiguous_name.stderr", &output, home.path());
}

#[test]
fn tier1_reconcile_unknown_name_prints_golden_stderr() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());
    write_state(
        home.path(),
        Tier1State {
            schema_version: TIER1_STATE_SCHEMA_VERSION,
            sandboxes: vec![managed_sandbox("known", "instance-known")],
        },
    );
    let output = run_ods(
        home.path(),
        None,
        [
            "--profile-path",
            REPOSITORY_ROOT,
            "t1",
            "reconcile",
            "--name",
            "missing",
        ],
    );

    assert!(!output.status.success());
    assert_golden_stderr("tier1_reconcile_unknown_name.stderr", &output, home.path());
}

#[test]
fn tier1_show_without_a_profile_prints_golden_output() {
    let home = tempfile::tempdir().expect("temporary home");
    let gateway = tempfile::tempdir().expect("temporary gateway");
    write_host_config(home.path());
    write_state(
        home.path(),
        Tier1State {
            schema_version: TIER1_STATE_SCHEMA_VERSION,
            sandboxes: vec![managed_sandbox_with_gateway(
                "known",
                "foreign-instance",
                "foreign-sandbox",
            )],
        },
    );
    write_mock_gateway(gateway.path(), false);
    let output = run_ods(
        home.path(),
        Some(gateway.path()),
        ["t1", "show", "--name", "known"],
    );

    assert!(output.status.success(), "{output:?}");
    assert_golden_output(
        "tier1_show_no_profile.stdout",
        "tier1_show_no_profile.stderr",
        &output,
        home.path(),
    );
}

#[test]
fn tier1_rename_without_a_profile_prints_golden_output() {
    let home = tempfile::tempdir().expect("temporary home");
    write_state(
        home.path(),
        Tier1State {
            schema_version: TIER1_STATE_SCHEMA_VERSION,
            sandboxes: vec![managed_sandbox("known", "instance-known")],
        },
    );
    let gateway = tempfile::tempdir().expect("mock gateway");
    write_mock_gateway(gateway.path(), false);
    let output = run_ods(
        home.path(),
        Some(gateway.path()),
        ["t1", "rename", "--name", "known", "--to", "renamed"],
    );

    assert!(output.status.success(), "{output:?}");
    assert_golden_output(
        "tier1_rename_no_profile.stdout",
        "tier1_rename_no_profile.stderr",
        &output,
        home.path(),
    );
}

#[test]
fn profile_list_with_invalid_store_prints_golden_stderr() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());
    write_invalid_profile_store(home.path());
    let output = run_ods(home.path(), None, ["profile", "list"]);

    assert!(!output.status.success());
    assert_golden_stderr("profile_list_invalid_store.stderr", &output, home.path());
}

#[test]
fn profile_validate_with_invalid_manifest_prints_golden_stderr() {
    let home = tempfile::tempdir().expect("temporary home");
    let profile_path = home.path().join("invalid-profile");
    fs::create_dir(&profile_path).expect("profile directory");
    fs::write(
        profile_path.join("ods.lock.yaml"),
        "schema_version: 1\nunknown_field: invalid\n",
    )
    .expect("invalid manifest");
    let profile = profile_path.to_str().expect("profile path");
    let output = run_ods(home.path(), None, ["profile", "validate", profile]);

    assert!(!output.status.success());
    assert_golden_stderr(
        "profile_validate_invalid_manifest.stderr",
        &output,
        home.path(),
    );
}

#[test]
fn tier1_foreign_list_uses_a_mock_gateway() {
    let home = tempfile::tempdir().expect("temporary home");
    let gateway = tempfile::tempdir().expect("temporary gateway");
    write_host_config(home.path());
    write_mock_gateway(gateway.path(), false);
    let output = run_ods(
        home.path(),
        Some(gateway.path()),
        ["--profile-path", REPOSITORY_ROOT, "t1", "list", "--foreign"],
    );

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("foreign list stdout");
    let stderr = String::from_utf8(output.stderr).expect("foreign list stderr");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::write(golden_path("tier1_foreign_list.stdout"), stdout).expect("update stdout golden");
        fs::write(golden_path("tier1_foreign_list.stderr"), stderr).expect("update stderr golden");
        return;
    }
    assert_eq!(stdout, golden("tier1_foreign_list.stdout"));
    assert_eq!(stderr, golden("tier1_foreign_list.stderr"));
}

#[test]
fn tier1_foreign_list_prints_golden_stderr_when_the_mock_gateway_fails() {
    let home = tempfile::tempdir().expect("temporary home");
    let gateway = tempfile::tempdir().expect("temporary gateway");
    write_host_config(home.path());
    write_mock_gateway(gateway.path(), true);
    let output = run_ods(
        home.path(),
        Some(gateway.path()),
        ["--profile-path", REPOSITORY_ROOT, "t1", "list", "--foreign"],
    );

    assert!(!output.status.success());
    assert_golden_stderr(
        "tier1_foreign_list_gateway_error.stderr",
        &output,
        home.path(),
    );
}

fn managed_sandbox(name: &str, instance_id: &str) -> Tier1Sandbox {
    managed_sandbox_with_gateway(name, instance_id, &format!("gateway-{instance_id}"))
}

fn managed_sandbox_with_gateway(name: &str, instance_id: &str, gateway_name: &str) -> Tier1Sandbox {
    let digest = Digest::try_from(
        "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string(),
    )
    .expect("valid digest");
    let timestamp = Timestamp {
        unix_seconds: 1,
        nanoseconds: 0,
    };
    Tier1Sandbox {
        managed_id: format!("t1_{}", sha256_hex(instance_id)),
        name: name.to_string(),
        gateway_name: gateway_name.to_string(),
        instance_id: instance_id.to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: digest.clone(),
        template_name: "tier1".to_string(),
        template_digest: digest.clone(),
        plan_hash: Some(digest.clone()),
        resolved_image_digest: digest,
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        restore: None,
        created_at: timestamp,
        updated_at: timestamp,
    }
}

fn sha256_hex(value: &str) -> String {
    use sha2::{Digest as Sha256Digest, Sha256};
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn write_host_config(home: &Path) {
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    fs::write(
        config_directory.join("config.yaml"),
        "llm_host: llm.internal.example.test\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n",
    )
    .expect("host config");
    fs::set_permissions(
        config_directory.join("config.yaml"),
        PermissionsExt::from_mode(0o600),
    )
    .expect("host config mode");
}

fn write_state(home: &Path, state: Tier1State) {
    let state_directory = home.join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    fs::set_permissions(&state_directory, PermissionsExt::from_mode(0o700))
        .expect("state directory mode");
    let state_path = state_directory.join("state.yaml");
    fs::write(
        &state_path,
        serde_yaml::to_string(&state).expect("state YAML"),
    )
    .expect("state file");
    fs::set_permissions(&state_path, PermissionsExt::from_mode(0o600)).expect("state file mode");
}

fn write_schema_v1_state(home: &Path) {
    let state_directory = home.join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    fs::set_permissions(&state_directory, PermissionsExt::from_mode(0o700))
        .expect("state directory mode");
    let state_path = state_directory.join("state.yaml");
    fs::write(&state_path, "schema_version: 1\nroles: []\n").expect("schema-v1 state");
    fs::set_permissions(&state_path, PermissionsExt::from_mode(0o600)).expect("state file mode");
}

fn write_invalid_profile_store(home: &Path) {
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    let store_path = config_directory.join("profiles.yaml");
    fs::write(&store_path, "schema_version: 1\nunknown_field: invalid\n")
        .expect("invalid profile store");
    fs::set_permissions(&store_path, PermissionsExt::from_mode(0o600)).expect("profile store mode");
}

fn write_mock_gateway(directory: &Path, fail_inventory: bool) {
    let script = if fail_inventory {
        r#"#!/bin/sh
case "$*" in
  "sandbox list"*) echo "mock gateway failure" >&2; exit 2 ;;
  *) echo "unexpected mock gateway arguments: $*" >&2; exit 2 ;;
esac
"#
    } else {
        r#"#!/bin/sh
case "$*" in
  "sandbox list"*) echo '{"sandboxes":[{"id":"foreign-instance","name":"foreign-sandbox","workspace":"default","phase":"Ready"}],"next_page_token":""}' ;;
  "sandbox provider list"*) echo '{"providers":[],"next_page_token":""}' ;;
  "sandbox ssh-config "*)
    gw=$(printf '%s' "$*" | awk '{print $3}')
    printf 'Host openshell-%s.default\n    User sandbox\n    ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --gateway-name openshell --name %s --workspace default --known-hosts /tmp/kh\n' "$gw" "$gw"
    ;;
  *) echo "unexpected mock gateway arguments: $*" >&2; exit 2 ;;
esac
"#
    };
    let executable = directory.join("openshell");
    fs::write(&executable, script).expect("mock gateway");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755)).expect("mock gateway mode");
}

fn run_ods<'a>(
    home: &Path,
    gateway_path: Option<&Path>,
    args: impl IntoIterator<Item = &'a str>,
) -> Output {
    let working_directory = tempfile::tempdir().expect("working directory");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ods"));
    command
        .args(args)
        .env("HOME", home)
        .env_remove("ODS_PROFILE")
        .current_dir(working_directory.path());
    if let Some(gateway_path) = gateway_path {
        command.env(
            "PATH",
            format!(
                "{}:{}",
                gateway_path.display(),
                std::env::var("PATH").expect("PATH")
            ),
        );
    }
    command.output().expect("ods process")
}

fn assert_golden_stderr(file_name: &str, output: &Output, home: &Path) {
    let stderr = String::from_utf8(output.stderr.clone()).expect("ods stderr");
    let actual = normalize_paths(&stderr, home);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::write(golden_path(file_name), actual).expect("update golden file");
        return;
    }
    assert_eq!(actual, golden(file_name));
}

fn assert_golden_output(
    stdout_file_name: &str,
    stderr_file_name: &str,
    output: &Output,
    home: &Path,
) {
    let stdout = String::from_utf8(output.stdout.clone()).expect("ods stdout");
    let stderr = String::from_utf8(output.stderr.clone()).expect("ods stderr");
    let stdout = normalize_paths(&stdout, home);
    let stderr = normalize_paths(&stderr, home);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::write(golden_path(stdout_file_name), stdout).expect("update stdout golden");
        fs::write(golden_path(stderr_file_name), stderr).expect("update stderr golden");
        return;
    }
    assert_eq!(stdout, golden(stdout_file_name));
    assert_eq!(stderr, golden(stderr_file_name));
}

fn golden(file_name: &str) -> String {
    fs::read_to_string(golden_path(file_name)).expect("golden file")
}

fn golden_path(file_name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(file_name)
}

fn normalize_paths(value: &str, home: &Path) -> String {
    value
        .replace(home.display().to_string().as_str(), "<HOME>")
        .replace(REPOSITORY_ROOT, "<REPOSITORY_ROOT>")
}
