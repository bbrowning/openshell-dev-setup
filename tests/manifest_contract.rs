use std::{
    fs,
    path::{Path, PathBuf},
};

use ods::{
    catalog,
    manifest::{image_reference, policy_semantic_hash},
};

const BASE_POLICY: &str = "version: 1\nfilesystem:\n  include_workdir: true\n";
const ALPHA_POLICY: &str = "version: 1\nname: alpha\n";
const ADAPTER: &str = "print(\"adapter\")\n";
const ALPHA_MISE: &str = "[tools]\nalpha = \"1.0.0\"\n";
const GITHUB_PROFILE: &str = "id: github\ncategory: source_control\ncredentials:\n  - env_vars: [GITHUB_TOKEN, GH_TOKEN]\n    auth_style: bearer\n    header_name: authorization\nendpoints:\n  - host: api.github.com\n    port: 443\n    protocol: rest\n    access: read-only\n";

#[test]
fn valid_catalog_fixture_parses_and_validates() {
    let fixture = Fixture::new();

    let manifest = catalog::CatalogManifest::load(fixture.path()).expect("valid catalog");
    let template = manifest.template("alpha").expect("alpha template");

    assert_eq!(template.guest_files.len(), 1);
    assert_eq!(template.providers.len(), 1);
    assert_eq!(
        image_reference(&template.image),
        format!("ghcr.io/example/dev-base@sha256:{}", "a".repeat(64))
    );
}

#[test]
fn unknown_fields_are_rejected() {
    let error = parse_invalid_catalog(&|text| format!("{text}\nunexpected: true\n"));

    assert!(error.contains("unknown field `unexpected`"), "{error}");
}

#[test]
fn mutable_image_tags_are_rejected() {
    let error = parse_invalid_catalog(&|text| {
        text.replace(
            "repository: example/dev-base",
            "repository: example/dev-base:45",
        )
    });

    assert!(
        error.contains("image repository must not contain a tag"),
        "{error}"
    );
}

#[test]
fn relative_host_paths_are_rejected() {
    let error = parse_invalid_catalog(&|text| {
        text.replace(
            "source: repo://policies/base.yaml",
            "source: policies/base.yaml",
        )
    });

    assert!(
        error.contains("repository artifact must use repo://"),
        "{error}"
    );
}

#[test]
fn absolute_host_paths_are_rejected() {
    let error = parse_invalid_catalog(&|text| {
        text.replace("source: repo://policies/base.yaml", "source: /etc/hosts")
    });

    assert!(
        error.contains("repository artifact must use repo://"),
        "{error}"
    );
}

#[test]
fn symlinks_in_repository_artifacts_are_rejected() {
    let fixture = Fixture::new();
    let root = fixture.path();
    std::os::unix::fs::symlink(root.join("policies/base.yaml"), root.join("linked.yaml"))
        .expect("symlink");
    let manifest_path = root.join("ods.lock.yaml");
    let manifest_text = fs::read_to_string(&manifest_path).expect("catalog manifest");
    fs::write(
        &manifest_path,
        manifest_text.replace("repo://policies/base.yaml", "repo://linked.yaml"),
    )
    .expect("catalog manifest");

    let error = catalog::CatalogManifest::load(root).expect_err("symlink must fail closed");

    assert!(error.to_string().contains("traverses a symlink"), "{error}");
}

#[test]
fn secret_shaped_values_are_rejected() {
    let error = parse_invalid_catalog(&|text| text.replace("\"0.1.11\"", "ghp_example_token"));

    assert!(error.contains("secret-shaped value"), "{error}");
}

#[test]
fn oversized_strings_are_rejected() {
    let oversized = "x".repeat(5000);
    let error = parse_invalid_catalog(&|text| text.replace("\"0.1.11\"", &oversized));

    assert!(error.contains("string exceeds 4096 bytes"), "{error}");
}

#[test]
fn policy_semantic_hash_is_stable_across_key_ordering() {
    let directory = tempfile::tempdir().expect("temporary policy directory");
    let first = directory.path().join("first.yaml");
    let second = directory.path().join("second.yaml");
    fs::write(
        &first,
        "version: 1\nfilesystem:\n  include_workdir: true\n  paths:\n    - /tmp\n",
    )
    .expect("first policy");
    fs::write(
        &second,
        "filesystem:\n  paths:\n    - /tmp\n  include_workdir: true\nversion: 1\n",
    )
    .expect("second policy");

    let first_hash = policy_semantic_hash(&first).expect("first hash");
    let second_hash = policy_semantic_hash(&second).expect("second hash");

    assert_eq!(first_hash, second_hash);
}

struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("temporary catalog");
        write_catalog_fixture(directory.path());
        Self { directory }
    }

    fn path(&self) -> &Path {
        self.directory.path()
    }
}

fn parse_invalid_catalog(mutate: &dyn Fn(&str) -> String) -> String {
    let fixture = Fixture::new();
    let manifest_path = fixture.path().join("ods.lock.yaml");
    let manifest_text = fs::read_to_string(&manifest_path).expect("catalog manifest");
    fs::write(&manifest_path, mutate(&manifest_text)).expect("catalog manifest");

    catalog::CatalogManifest::load(fixture.path())
        .expect_err("invalid catalog must fail closed")
        .to_string()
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

    let base_hash =
        policy_semantic_hash(&destination.join("policies/base.yaml")).expect("base policy hash");
    let alpha_hash =
        policy_semantic_hash(&destination.join("policies/alpha.yaml")).expect("alpha policy hash");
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

fn sha256_file(path: &PathBuf) -> String {
    use sha2::{Digest as Sha256Digest, Sha256};

    let bytes = fs::read(path).expect("read fixture file");
    format!("sha256:{:x}", Sha256::digest(bytes))
}
