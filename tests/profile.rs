use ods::{
    manifest::Manifest,
    profile::{self, ProfileStore},
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const SOURCE: &str = "https://github.com/example/ods-profile.git";
const COMMIT: &str = "0000000000000000000000000000000000000000";

#[test]
fn installs_a_content_addressed_profile_without_overwriting_it() {
    let home = tempfile::tempdir().expect("temporary home");
    let source = tempfile::tempdir().expect("temporary source profile");
    write_profile_fixture(source.path());
    fs::write(source.path().join("profile-marker"), "first").expect("first marker");

    let installed = profile::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        "main",
        COMMIT,
        None,
        "daily",
    )
    .expect("profile install");

    assert_eq!(installed.alias(), "daily");
    assert_eq!(installed.record().expect("record").source(), SOURCE);
    assert!(installed.root().join("ods.lock.yaml").is_file());
    assert_eq!(
        fs::read_to_string(installed.root().join("profile-marker")).expect("marker"),
        "first"
    );

    fs::write(source.path().join("profile-marker"), "second").expect("second marker");
    let reinstalled = profile::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        "main",
        COMMIT,
        None,
        "daily",
    )
    .expect("profile reinstall");

    assert_eq!(
        fs::read_to_string(reinstalled.root().join("profile-marker")).expect("marker"),
        "first"
    );
    assert!(home.path().join(".config/ods/profiles.yaml").is_file());
    assert_eq!(
        fs::metadata(home.path().join(".config/ods/profiles.yaml"))
            .expect("profiles metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn profile_store_rejects_unknown_fields_and_wrong_modes() {
    let home = tempfile::tempdir().expect("temporary home");
    let config_directory = home.path().join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    let store_path = config_directory.join("profiles.yaml");
    fs::write(
        &store_path,
        "schema_version: 1\nunexpected: true\nprofiles: {}\n",
    )
    .expect("profiles store");
    fs::set_permissions(&store_path, PermissionsExt::from_mode(0o600)).expect("store mode");

    let error = ProfileStore::load(home.path()).expect_err("unknown fields must fail");
    assert!(error.to_string().contains("unknown field"), "{error}");

    fs::set_permissions(&store_path, PermissionsExt::from_mode(0o644)).expect("unsafe mode");
    fs::write(&store_path, "schema_version: 1\nprofiles: {}\n").expect("profiles store");
    let error = ProfileStore::load(home.path()).expect_err("unsafe mode must fail");
    assert!(error.to_string().contains("must use mode 0600"), "{error}");
}

#[test]
fn profile_selection_is_explicit_and_alias_resolution_uses_the_install_root() {
    let home = tempfile::tempdir().expect("temporary home");
    let source = tempfile::tempdir().expect("temporary source profile");
    write_profile_fixture(source.path());
    profile::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        "main",
        COMMIT,
        None,
        "daily",
    )
    .expect("profile install");

    let arbitrary_directory = tempfile::tempdir().expect("arbitrary cwd");
    let no_selection = Command::new(env!("CARGO_BIN_EXE_ods"))
        .arg("profile")
        .arg("validate")
        .current_dir(arbitrary_directory.path())
        .env("HOME", home.path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods without selection");
    assert!(!no_selection.status.success());
    let stderr = String::from_utf8(no_selection.stderr).expect("error output");
    assert!(stderr.contains("no profile selected"), "{stderr}");

    let installed_selection = Command::new(env!("CARGO_BIN_EXE_ods"))
        .arg("profile")
        .arg("validate")
        .current_dir(arbitrary_directory.path())
        .env("HOME", home.path())
        .env("ODS_PROFILE", "daily")
        .output()
        .expect("ods alias selection");
    assert!(installed_selection.status.success());
    let stdout = String::from_utf8(installed_selection.stdout).expect("profile output");
    assert!(stdout.contains("Profile valid."), "{stdout}");
}

#[test]
fn external_openshell_runs_in_the_selected_profile_root() {
    let home = tempfile::tempdir().expect("temporary home");
    write_host_config(home.path());
    let arbitrary_directory = tempfile::tempdir().expect("arbitrary cwd");
    let cwd_file = arbitrary_directory.path().join("openshell-cwd");

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args(["--profile-path", REPOSITORY_ROOT, "status"])
        .current_dir(arbitrary_directory.path())
        .env("HOME", home.path())
        .env("ODS_CWD_FILE", &cwd_file)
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
    assert!(stdout.contains("Status: ok"), "{stdout}");
    let observed_cwd = fs::read_to_string(&cwd_file).expect("OpenShell working directory");
    assert_eq!(
        Path::new(observed_cwd.trim()),
        PathBuf::from(REPOSITORY_ROOT).canonicalize().expect("root")
    );
}

#[test]
fn install_rejects_non_https_sources_before_running_git() {
    let home = tempfile::tempdir().expect("temporary home");
    let error = profile::install(
        home.path(),
        "http://github.com/example/ods-profile.git",
        "main",
        None,
        "daily",
    )
    .expect_err("non-HTTPS source");

    assert!(error.to_string().contains("must use HTTPS"), "{error}");
}

fn write_profile_fixture(destination: &Path) {
    fs::copy(
        Path::new(REPOSITORY_ROOT).join("ods.lock.yaml"),
        destination.join("ods.lock.yaml"),
    )
    .expect("manifest copy");
    let manifest_text = fs::read_to_string(Path::new(REPOSITORY_ROOT).join("ods.lock.yaml"))
        .expect("repository manifest");
    for line in manifest_text.lines() {
        let Some(path) = line
            .split("repo://")
            .nth(1)
            .and_then(|value| value.split_whitespace().next())
        else {
            continue;
        };
        let source = Path::new(REPOSITORY_ROOT).join(path);
        let target = destination.join(path);
        fs::create_dir_all(target.parent().expect("parent")).expect("parent directory");
        fs::copy(source, target).expect("profile artifact copy");
    }

    Manifest::load(destination).expect("fixture manifest should validate");
}

fn write_host_config(home: &Path) {
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    let config_path = config_directory.join("config.yaml");
    fs::write(
        &config_path,
        "llm_host: llm.internal.example.test\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n",
    )
    .expect("config");
    fs::set_permissions(&config_path, PermissionsExt::from_mode(0o600)).expect("config mode");
}
