use std::{
    fs,
    path::{Path, PathBuf},
};

use ods::manifest::{policy_semantic_hash, Manifest, ManifestError, Role};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");

#[test]
fn valid_manifest_fixture_parses_and_validates() {
    let manifest = parse_valid_manifest().expect("valid manifest should validate");

    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.roles.len(), 2);
    assert_eq!(manifest.guest_files.len(), 1);
}

#[test]
fn unknown_fields_are_rejected() {
    let error = parse_invalid_manifest(&format!("{}\nunexpected: true\n", valid_manifest_text()));

    assert!(error.contains("unknown field `unexpected`"), "{error}");
}

#[test]
fn mutable_image_tags_are_rejected() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("repository: fedora", "repository: fedora:45"),
    );

    assert!(
        error.contains("image repository must not contain a tag"),
        "{error}"
    );
}

#[test]
fn relative_host_paths_are_rejected() {
    let error = parse_invalid_manifest(&valid_manifest_text().replace(
        "source: repo://policies/base.yaml",
        "source: policies/base.yaml",
    ));

    assert!(
        error.contains("repository artifact must use repo://"),
        "{error}"
    );
}

#[test]
fn absolute_host_paths_are_rejected() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("source: repo://policies/base.yaml", "source: /etc/hosts"),
    );

    assert!(
        error.contains("repository artifact must use repo://"),
        "{error}"
    );
}

#[test]
fn symlinks_in_repository_artifacts_are_rejected() {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_path = repository.path();
    fs::create_dir_all(repository_path.join("policies")).expect("policy directory");
    fs::write(repository_path.join("policies/base.yaml"), "version: 1\n").expect("base policy");
    fs::write(repository_path.join("policies/tier1.yaml"), "version: 1\n").expect("tier1 policy");
    fs::create_dir_all(repository_path.join("guest")).expect("guest directory");
    fs::write(repository_path.join("guest/adapter.txt"), "adapter\n").expect("guest adapter");
    std::os::unix::fs::symlink(
        repository_path.join("policies/base.yaml"),
        repository_path.join("linked.yaml"),
    )
    .expect("symlink");

    let base_hash =
        policy_semantic_hash(&repository_path.join("policies/base.yaml")).expect("base hash");
    let tier1_hash =
        policy_semantic_hash(&repository_path.join("policies/tier1.yaml")).expect("tier1 hash");
    let guest_hash = sha256_file(&repository_path.join("guest/adapter.txt"));
    let manifest_text = minimal_manifest_text(base_hash.as_ref(), tier1_hash.as_ref(), &guest_hash)
        .replace("repo://policies/base.yaml", "repo://linked.yaml");

    let error = validation_error(&manifest_text, repository_path);

    assert!(error.contains("traverses a symlink"), "{error}");
}

#[test]
fn secret_shaped_values_are_rejected() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("version: 0.1.0", "version: ghp_example_token"),
    );

    assert!(error.contains("secret-shaped value"), "{error}");
}

#[test]
fn duplicate_roles_are_rejected() {
    let manifest_text = valid_manifest_text();
    let default_block_start = manifest_text
        .find("  - role: default")
        .expect("default role block");
    let default_block_end = manifest_text[default_block_start..]
        .find("  - role: test")
        .expect("test role marker")
        + default_block_start;
    let duplicated = format!(
        "{}{}",
        &manifest_text[..default_block_end],
        &manifest_text[default_block_start..]
    );
    let error = parse_invalid_manifest(&duplicated);

    assert!(error.contains("duplicate role 'default'"), "{error}");
}

#[test]
fn oversized_strings_are_rejected() {
    let oversized = "x".repeat(5000);
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("version: 0.1.0", &format!("version: {oversized}")),
    );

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

#[test]
fn named_policy_variants_resolve_for_roles() {
    let manifest_text = named_variant_manifest_text();
    let manifest = Manifest::parse(&manifest_text).expect("named policy variant manifest");
    manifest
        .validate(&PathBuf::from(REPOSITORY_ROOT))
        .expect("named policy variant manifest should validate");

    assert_eq!(manifest.policy_variants.len(), 1);
    assert_eq!(manifest.policy_variants[0].name, "tier1");
    assert_eq!(
        manifest.role_policy(Role::Default).expect("default policy"),
        manifest.role_policy(Role::Test).expect("test policy")
    );
}

#[test]
fn unknown_policy_variants_are_rejected() {
    let manifest_text = named_variant_manifest_text()
        .replace("    policy_variant: tier1", "    policy_variant: missing");
    let error = parse_invalid_manifest(&manifest_text);

    assert!(
        error.contains("references unknown policy variant 'missing'"),
        "{error}"
    );
}

#[test]
fn unsafe_policy_variant_names_are_rejected() {
    let manifest_text =
        named_variant_manifest_text().replace("  - name: tier1", "  - name: Tier 1");
    let error = parse_invalid_manifest(&manifest_text);

    assert!(
        error.contains("policy variant name must be 1-128 lowercase name characters"),
        "{error}"
    );
}

#[test]
fn roles_must_select_a_policy_or_variant() {
    let manifest_text = named_variant_manifest_text()
        .replace("    policy_variant: tier1", "    policy_variant: null");
    let error = parse_invalid_manifest(&manifest_text);

    assert!(
        error.contains("must define either a policy or policy_variant"),
        "{error}"
    );
}

#[test]
fn duplicate_policy_variant_names_are_rejected() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let tier1_hash = policy_semantic_hash(&repository_root.join("policies/tier1.yaml"))
        .expect("tier1 policy hash");
    let manifest_text = named_variant_manifest_text().replace(
        "roles:\n  - role: default",
        format!(
            "  - name: tier1\n    policy:\n      source: repo://policies/tier1.yaml\n      semantic_hash: {tier1_hash}\nroles:\n  - role: default"
        )
        .as_str(),
    );
    let error = parse_invalid_manifest(&manifest_text);

    assert!(
        error.contains("duplicate policy variant 'tier1'"),
        "{error}"
    );
}

#[test]
fn roles_cannot_mix_inline_and_named_policies() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let tier1_hash = policy_semantic_hash(&repository_root.join("policies/tier1.yaml"))
        .expect("tier1 policy hash");
    let manifest_text = named_variant_manifest_text().replace(
        "    policy_variant: tier1",
        format!(
            "    policy_variant: tier1\n    policy:\n      source: repo://policies/tier1.yaml\n      semantic_hash: {tier1_hash}"
        )
        .as_str(),
    );
    let error = parse_invalid_manifest(&manifest_text);

    assert!(
        error.contains("defines both a policy and policy_variant"),
        "{error}"
    );
}

#[test]
fn provider_hash_and_identity_are_validated() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("host: api.github.com", "host: example.invalid"),
    );

    assert!(error.contains("provider endpoint mismatch"), "{error}");
}

#[test]
fn provider_type_must_match_the_profile_id() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("provider_type: github", "provider_type: incorrect"),
    );

    assert!(error.contains("provider type mismatch"), "{error}");
}

#[test]
fn guest_file_hashes_are_validated() {
    let error = parse_invalid_manifest(&valid_manifest_text().replace(
        "source: repo://guest/mise/config.toml",
        "source: repo://guest/dotfiles/.bashrc",
    ));

    assert!(error.contains("guest file hash mismatch"), "{error}");
}

#[test]
fn malformed_digests_are_rejected() {
    let error = parse_invalid_manifest(&valid_manifest_text().replace(
        "index_digest: sha256:e47224dc2e5474e008d24ee460bd85cc94ff0c1d746504b9e55fa5de5c34767b",
        "index_digest: latest",
    ));

    assert!(
        error.contains("digest must use the sha256 algorithm"),
        "{error}"
    );
}

#[test]
fn ambiguous_openshell_versions_are_rejected() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("version: 0.1.0", "version: 0.1.0:custom"),
    );

    assert!(error.contains("OpenShell CLI version"), "{error}");
}

#[test]
fn unsupported_schema_versions_are_rejected() {
    let error = parse_invalid_manifest(
        &valid_manifest_text().replace("schema_version: 1", "schema_version: 2"),
    );

    assert!(
        error.contains("unsupported manifest schema version 2"),
        "{error}"
    );
}

#[test]
fn physical_name_templates_must_be_names_not_paths() {
    let error = parse_invalid_manifest(&valid_manifest_text().replace(
        "physical_name_template: tier1",
        "physical_name_template: ../tier1",
    ));

    assert!(error.contains("invalid physical name"), "{error}");
}

fn parse_valid_manifest() -> Result<Manifest, ManifestError> {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::parse(&valid_manifest_text())?;
    manifest.validate(&repository_root)?;
    Ok(manifest)
}

fn parse_invalid_manifest(text: &str) -> String {
    validation_error(text, &PathBuf::from(REPOSITORY_ROOT))
}

fn validation_error(text: &str, repository_root: &Path) -> String {
    let error = Manifest::parse(text)
        .and_then(|manifest| manifest.validate(repository_root))
        .expect_err("manifest should be invalid");
    error.to_string()
}

fn valid_manifest_text() -> String {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let base_hash = policy_semantic_hash(&repository_root.join("policies/base.yaml"))
        .expect("base policy hash");
    let tier1_hash = policy_semantic_hash(&repository_root.join("policies/tier1.yaml"))
        .expect("tier1 policy hash");
    let adapter_hash = sha256_file(&repository_root.join("guest/llm-scrubd.py"));
    let mise_hash = sha256_file(&repository_root.join("guest/mise/config.toml"));
    let github_hash = sha256_file(&repository_root.join("providers/github.profile.yaml"));

    format!(
        r#"---
schema_version: 1
openshell_cli:
  version: 0.1.0
image:
  registry: registry.fedoraproject.org
  repository: fedora
  index_digest: sha256:e47224dc2e5474e008d24ee460bd85cc94ff0c1d746504b9e55fa5de5c34767b
  platform_digests:
    - architecture: amd64
      digest: sha256:fbd187fe2847cc3e73d11ef1eb942a658efba9d3a934197c6b92c58ea96fd0f4
    - architecture: arm64
      digest: sha256:19941bf85328f1c3acc79c0293d73503917aced1c95687796386578113194564
resources:
  vcpus: 4
  memory_mib: 8192
  overlay_disk_mib: 65536
base_policy:
  source: repo://policies/base.yaml
  semantic_hash: {base_hash}
guest_adapter:
  source: repo://guest/llm-scrubd.py
  destination: /sandbox/.local/bin/llm-scrubd.py
  hash: {adapter_hash}
  mode: "0755"
guest_files:
  - source: repo://guest/mise/config.toml
    destination: /sandbox/.config/mise/config.toml
    hash: {mise_hash}
    mode: "0644"
host_substitutions: []
policy_variants: []
roles:
  - role: default
    physical_name_template: tier1
    deletion_policy: never
    policy:
      source: repo://policies/tier1.yaml
      semantic_hash: {tier1_hash}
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
          - host: api.github.com
            port: 443
            protocol: graphql
            access: read-only
          - host: github.com
            port: 443
            protocol: rest
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
  - role: test
    physical_name_template: ods-tier1-test
    deletion_policy: test_role_only
    policy:
      source: repo://policies/tier1.yaml
      semantic_hash: {tier1_hash}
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
          - host: api.github.com
            port: 443
            protocol: graphql
            access: read-only
          - host: github.com
            port: 443
            protocol: rest
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
"#
    )
}

fn named_variant_manifest_text() -> String {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let tier1_hash = policy_semantic_hash(&repository_root.join("policies/tier1.yaml"))
        .expect("tier1 policy hash");
    let inline_policy = format!(
        "    policy:\n      source: repo://policies/tier1.yaml\n      semantic_hash: {tier1_hash}"
    );
    let variant = format!(
        "policy_variants:\n  - name: tier1\n    policy:\n      source: repo://policies/tier1.yaml\n      semantic_hash: {tier1_hash}"
    );

    valid_manifest_text()
        .replace(&inline_policy, "    policy_variant: tier1")
        .replace("policy_variants: []", &variant)
}

fn minimal_manifest_text(base_hash: &str, tier1_hash: &str, guest_hash: &str) -> String {
    format!(
        r#"---
schema_version: 1
openshell_cli:
  version: 0.1.0
image:
  registry: registry.fedoraproject.org
  repository: fedora
  index_digest: sha256:e47224dc2e5474e008d24ee460bd85cc94ff0c1d746504b9e55fa5de5c34767b
  platform_digests:
    - architecture: amd64
      digest: sha256:fbd187fe2847cc3e73d11ef1eb942a658efba9d3a934197c6b92c58ea96fd0f4
    - architecture: arm64
      digest: sha256:19941bf85328f1c3acc79c0293d73503917aced1c95687796386578113194564
resources:
  vcpus: 4
  memory_mib: 8192
  overlay_disk_mib: 65536
base_policy:
  source: repo://policies/base.yaml
  semantic_hash: {base_hash}
guest_adapter:
  source: repo://guest/adapter.txt
  destination: /sandbox/adapter.txt
  hash: {guest_hash}
  mode: "0644"
guest_files: []
host_substitutions: []
policy_variants: []
roles:
  - role: default
    physical_name_template: tier1
    deletion_policy: never
    policy:
      source: repo://policies/tier1.yaml
      semantic_hash: {tier1_hash}
    providers: []
  - role: test
    physical_name_template: ods-tier1-test
    deletion_policy: test_role_only
    policy:
      source: repo://policies/tier1.yaml
      semantic_hash: {tier1_hash}
    providers: []
"#
    )
}

fn sha256_file(path: &Path) -> String {
    use sha2::{Digest as Sha256Digest, Sha256};

    let mut digest = Sha256::new();
    digest.update(fs::read(path).expect("file contents"));
    format!("sha256:{:x}", digest.finalize())
}
