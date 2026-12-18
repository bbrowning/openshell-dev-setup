use ods::{catalog, manifest};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

const SOURCE: &str = "https://github.com/example/openshell-sandbox-catalog.git";
const COMMIT: &str = "0000000000000000000000000000000000000000";
const BASE_POLICY: &str = "version: 1\nfilesystem:\n  include_workdir: true\n";
const ALPHA_POLICY: &str = "version: 1\nname: alpha\n";
const ADAPTER: &str = "print(\"adapter\")\n";
const ALPHA_MISE: &str = "[tools]\nalpha = \"1.0.0\"\n";
const GITHUB_PROFILE: &str = "id: github\ncategory: source_control\ncredentials:\n  - env_vars: [GITHUB_TOKEN, GH_TOKEN]\n    auth_style: bearer\n    header_name: authorization\nendpoints:\n  - host: api.github.com\n    port: 443\n    protocol: rest\n    access: read-only\n";

#[test]
fn installs_a_content_addressed_catalog_without_overwriting_it() {
    let home = tempfile::tempdir().expect("temporary home");
    let source = tempfile::tempdir().expect("temporary source catalog");
    write_catalog_fixture(source.path());
    fs::write(source.path().join("catalog-marker"), "first").expect("first marker");

    let installed = catalog::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        "main",
        COMMIT,
        None,
        "daily",
    )
    .expect("catalog install");

    assert_eq!(installed.alias(), "daily");
    let record = installed.record().expect("record");
    assert_eq!(record.source(), SOURCE);
    assert_eq!(record.git_ref(), "main");
    assert_eq!(record.commit(), COMMIT);
    assert!(installed.root().join("ods.lock.yaml").is_file());
    assert!(installed
        .root()
        .starts_with(home.path().join(".local/share/ods/catalogs")));
    assert_eq!(
        installed
            .root()
            .file_name()
            .and_then(|value| value.to_str()),
        Some(installed.catalog_digest().as_ref())
    );
    assert!(!home.path().join(".local/share/ods/profiles").exists());
    assert_eq!(
        fs::read_to_string(installed.root().join("catalog-marker")).expect("marker"),
        "first"
    );

    fs::write(source.path().join("catalog-marker"), "second").expect("second marker");
    let reinstalled = catalog::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        "main",
        COMMIT,
        None,
        "daily",
    )
    .expect("catalog reinstall");

    assert_eq!(
        fs::read_to_string(reinstalled.root().join("catalog-marker")).expect("marker"),
        "first"
    );
    let registry_path = home.path().join(".config/ods/catalogs.yaml");
    assert!(registry_path.is_file());
    assert_eq!(
        fs::metadata(&registry_path)
            .expect("registry metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn catalog_registry_rejects_unknown_fields_and_wrong_modes() {
    let home = tempfile::tempdir().expect("temporary home");
    let config_directory = home.path().join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    let registry_path = config_directory.join("catalogs.yaml");
    fs::write(
        &registry_path,
        "schema_version: 1\nunexpected: true\ncatalogs: {}\n",
    )
    .expect("registry store");
    fs::set_permissions(&registry_path, PermissionsExt::from_mode(0o600)).expect("registry mode");

    let error = catalog::CatalogStore::load(home.path()).expect_err("unknown fields must fail");
    assert!(error.to_string().contains("unknown field"), "{error}");

    fs::write(&registry_path, "schema_version: 1\ncatalogs: {}\n").expect("registry store");
    fs::set_permissions(&registry_path, PermissionsExt::from_mode(0o644)).expect("unsafe mode");
    let error = catalog::CatalogStore::load(home.path()).expect_err("unsafe mode must fail");
    assert!(error.to_string().contains("must use mode 0600"), "{error}");
}

#[test]
fn installed_catalog_is_verified_against_the_catalog_digest() {
    let home = tempfile::tempdir().expect("temporary home");
    let source = tempfile::tempdir().expect("temporary source catalog");
    write_catalog_fixture(source.path());
    let installed = catalog::install_from_checkout(
        home.path(),
        source.path(),
        SOURCE,
        "main",
        COMMIT,
        None,
        "daily",
    )
    .expect("catalog install");

    let manifest_path = installed.root().join("ods.lock.yaml");
    let text = fs::read_to_string(&manifest_path).expect("installed manifest");
    fs::write(&manifest_path, text.replace("vcpus: 4", "vcpus: 8")).expect("tampered manifest");

    let store = catalog::CatalogStore::load(home.path()).expect_err("tampering must fail closed");
    assert!(
        store
            .to_string()
            .contains("does not match its recorded catalog digest"),
        "{store}"
    );
}

#[test]
fn catalog_validate_defaults_to_the_current_directory() {
    let home = tempfile::tempdir().expect("temporary home");
    let source = tempfile::tempdir().expect("temporary source catalog");
    write_catalog_fixture(source.path());

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .arg("catalog")
        .arg("validate")
        .current_dir(source.path())
        .env("HOME", home.path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods catalog validate");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("validate output");
    assert!(stdout.contains("Catalog valid."), "{stdout}");
    assert!(stdout.contains("Templates: alpha"), "{stdout}");
}

#[test]
fn catalog_validate_accepts_an_explicit_path_and_rejects_an_invalid_checkout() {
    let home = tempfile::tempdir().expect("temporary home");
    let source = tempfile::tempdir().expect("temporary source catalog");
    write_catalog_fixture(source.path());

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args(["catalog", "validate"])
        .arg(source.path())
        .env("HOME", home.path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods catalog validate");
    assert!(output.status.success());

    fs::write(source.path().join("ods.lock.yaml"), "schema_version: 2\n").expect("broken manifest");
    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args(["catalog", "validate"])
        .arg(source.path())
        .env("HOME", home.path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods catalog validate");
    assert!(!output.status.success());
}

#[test]
fn catalog_list_reports_an_empty_registry() {
    let home = tempfile::tempdir().expect("temporary home");

    let output = Command::new(env!("CARGO_BIN_EXE_ods"))
        .args(["catalog", "list"])
        .env("HOME", home.path())
        .env_remove("ODS_PROFILE")
        .output()
        .expect("ods catalog list");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("list output");
    assert!(stdout.contains("No catalogs installed."), "{stdout}");
}

#[test]
fn install_rejects_non_https_sources_before_running_git() {
    let home = tempfile::tempdir().expect("temporary home");
    let error = catalog::install(
        home.path(),
        "http://github.com/example/openshell-sandbox-catalog.git",
        "main",
        None,
        "daily",
    )
    .expect_err("non-HTTPS source");

    assert!(error.to_string().contains("must use HTTPS"), "{error}");
}

fn write_catalog_fixture(destination: &Path) {
    fs::create_dir_all(destination.join("policies")).expect("policy directory");
    fs::create_dir_all(destination.join("guest")).expect("guest directory");
    fs::create_dir_all(destination.join("providers")).expect("provider directory");
    fs::write(destination.join("policies/base.yaml"), BASE_POLICY).expect("base policy");
    fs::write(destination.join("policies/alpha.yaml"), ALPHA_POLICY).expect("alpha policy");
    fs::write(destination.join("guest/adapter.py"), ADAPTER).expect("adapter");
    fs::write(destination.join("guest/alpha-mise.toml"), ALPHA_MISE).expect("mise config");
    fs::write(
        destination.join("providers/github.profile.yaml"),
        GITHUB_PROFILE,
    )
    .expect("github provider profile");

    let base_hash = manifest::policy_semantic_hash(&destination.join("policies/base.yaml"))
        .expect("base policy hash");
    let alpha_hash = manifest::policy_semantic_hash(&destination.join("policies/alpha.yaml"))
        .expect("alpha policy hash");
    let adapter_hash = sha256_file(&destination.join("guest/adapter.py"));
    let mise_hash = sha256_file(&destination.join("guest/alpha-mise.toml"));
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
      repository: example/dev-base
      index_digest: sha256:{index}
      platform_digests:
        - architecture: amd64
          digest: sha256:{amd64}
        - architecture: arm64
          digest: sha256:{arm64}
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
        hash: {mise_hash}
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
"#,
        index = "a".repeat(64),
        amd64 = "b".repeat(64),
        arm64 = "c".repeat(64),
    );
    fs::write(destination.join("ods.lock.yaml"), text).expect("catalog manifest");
    catalog::CatalogManifest::load(destination).expect("fixture catalog should validate");
}

fn sha256_file(path: &Path) -> String {
    use sha2::{Digest as _, Sha256};

    let bytes = fs::read(path).expect("read fixture file");
    format!("sha256:{:x}", Sha256::digest(bytes))
}
