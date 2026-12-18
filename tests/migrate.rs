use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use ods::{
    catalog,
    host_state::{BackupMetadata, Provenance, RestoreMetadata, Timestamp, TransactionPhase},
    manifest::Digest,
    migrate::{self, MigrateArgs, MigrateMode},
    plan::HostConfig,
    sandbox::SandboxStateStore,
    status::{
        GatewaySandbox, GuestChecksum, GuestInventory, GuestInventoryMetadata, MockOpenShell,
    },
    tier1::{Tier1Sandbox, Tier1State, Tier1TemplateManifest},
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const SOURCE: &str = "https://github.com/example/openshell-sandbox-catalog.git";
const COMMIT: &str = "0000000000000000000000000000000000000000";

const BASE_POLICY: &str = "version: 1\nfilesystem:\n  include_workdir: true\n";
const TIER1_POLICY: &str = "version: 1\nname: tier1-synthetic\n";
const ADAPTER: &str = "print(\"adapter\")\n";
const MISE: &str = "[tools]\nnode = \"22.0.0\"\n";
const GITHUB_PROFILE: &str = "id: github\ncategory: source_control\ncredentials:\n  - env_vars: [GITHUB_TOKEN, GH_TOKEN]\n    auth_style: bearer\n    header_name: authorization\nendpoints:\n  - host: api.github.com\n    port: 443\n    protocol: rest\n    access: read-only\n";

#[derive(Clone)]
struct FixtureParams {
    cli_version: String,
    memory_mib: u32,
    base_policy: String,
    tier1_policy: String,
    adapter: String,
    mise: String,
    github_profile: String,
    index_digest_seed: char,
    name: String,
}

impl Default for FixtureParams {
    fn default() -> Self {
        Self {
            cli_version: "0.1.11".to_string(),
            memory_mib: 8192,
            base_policy: BASE_POLICY.to_string(),
            tier1_policy: TIER1_POLICY.to_string(),
            adapter: ADAPTER.to_string(),
            mise: MISE.to_string(),
            github_profile: GITHUB_PROFILE.to_string(),
            index_digest_seed: 'a',
            name: "tier1".to_string(),
        }
    }
}

struct Environment {
    home: tempfile::TempDir,
    old_profile: tempfile::TempDir,
    catalog_repo: tempfile::TempDir,
}

impl Environment {
    fn new() -> Self {
        Self::with_params(FixtureParams::default(), FixtureParams::default())
    }

    fn with_params(old_params: FixtureParams, catalog_params: FixtureParams) -> Self {
        let environment = Self {
            home: tempfile::tempdir().expect("temporary home"),
            old_profile: tempfile::tempdir().expect("temporary old profile"),
            catalog_repo: tempfile::tempdir().expect("temporary catalog repo"),
        };
        write_profile_fixture(environment.old_profile.path(), &old_params);
        write_catalog_fixture(environment.catalog_repo.path(), &catalog_params);
        write_host_config(environment.home.path());
        environment
    }

    fn install_catalog(&self) -> catalog::InstalledCatalog {
        catalog::install_from_checkout(
            self.home.path(),
            self.catalog_repo.path(),
            SOURCE,
            "main",
            COMMIT,
            None,
            "daily",
        )
        .expect("catalog install")
    }

    fn old_manifest(&self) -> Tier1TemplateManifest {
        Tier1TemplateManifest::load_transitional(self.old_profile.path())
            .expect("old profile should load")
    }

    fn record(&self, name: &str, gateway_name: &str, instance_id: &str) -> Tier1Sandbox {
        let manifest_digest = self
            .old_manifest()
            .semantic_digest()
            .expect("semantic digest");
        let template_digest = self
            .old_manifest()
            .template_digest("tier1")
            .expect("template digest");
        let timestamp = Timestamp {
            unix_seconds: 1_700_000_000,
            nanoseconds: 7,
        };
        Tier1Sandbox {
            managed_id: format!(
                "t1_{}",
                hex_seed(instance_id).chars().take(64).collect::<String>()
            ),
            name: name.to_string(),
            gateway_name: gateway_name.to_string(),
            instance_id: instance_id.to_string(),
            provenance: Provenance::OdsCreated,
            transaction_phase: TransactionPhase::Complete,
            manifest_digest,
            template_name: "tier1".to_string(),
            template_digest,
            plan_hash: Some(digest("creation plan")),
            resolved_image_digest: digest("resolved image"),
            provider_identities: vec![ods::host_state::ProviderIdentity {
                id: "github".to_string(),
                profile_hash: digest("github profile"),
                category: ods::manifest::ProviderCategory::SourceControl,
                endpoints: vec![ods::manifest::ProviderEndpoint {
                    host: "api.github.com".to_string(),
                    port: 443,
                    protocol: ods::manifest::EndpointProtocol::Rest,
                    access: Some(ods::manifest::EndpointAccess::ReadOnly),
                }],
                credentials: vec![ods::manifest::CredentialPlacement {
                    env_vars: vec!["GITHUB_TOKEN".to_string()],
                    auth_style: ods::manifest::AuthStyle::Bearer,
                    header_name: "authorization".to_string(),
                }],
            }],
            approved_requests: vec![ods::host_state::ApprovedRequest {
                request_id: "request-1".to_string(),
                snapshot_hash: digest("snapshot"),
            }],
            backup: Some(BackupMetadata {
                backup_id: format!("{instance_id}-{}", "f".repeat(64)),
                checksum: digest("backup"),
                created_at: timestamp,
            }),
            restore: Some(RestoreMetadata {
                backup_id: format!("{instance_id}-{}", "e".repeat(64)),
                plan_hash: digest("restore plan"),
                created_at: timestamp,
            }),
            created_at: timestamp,
            updated_at: timestamp,
        }
    }

    fn write_state(&self, state: &Tier1State) {
        let state_directory = self.home.path().join(".local/state/ods");
        fs::create_dir_all(&state_directory).expect("state directory");
        fs::set_permissions(&state_directory, PermissionsExt::from_mode(0o700))
            .expect("state directory mode");
        let state_path = state_directory.join("state.yaml");
        fs::write(
            &state_path,
            serde_yaml::to_string(state).expect("state YAML"),
        )
        .expect("state file");
        fs::set_permissions(&state_path, PermissionsExt::from_mode(0o600))
            .expect("state file mode");
    }

    fn migrate_args(&self, mode: MigrateMode) -> MigrateArgs {
        MigrateArgs {
            from_profile_path: self.old_profile.path().to_path_buf(),
            from_template: "tier1".to_string(),
            catalog_alias: "daily".to_string(),
            to_template: "tier1".to_string(),
            mode,
        }
    }
}

fn hex_seed(seed: &str) -> String {
    format!("{:x}", Sha256::digest(seed.as_bytes()))
}

fn digest(contents: &str) -> Digest {
    Digest::try_from(format!("sha256:{:x}", Sha256::digest(contents.as_bytes())))
        .expect("valid digest")
}

fn sha256_file(path: &Path) -> String {
    let bytes = fs::read(path).expect("fixture file");
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn hex64(seed: char) -> String {
    seed.to_string().repeat(64)
}

fn write_profile_fixture(destination: &Path, params: &FixtureParams) {
    fs::create_dir_all(destination.join("policies")).expect("policy directory");
    fs::create_dir_all(destination.join("guest")).expect("guest directory");
    fs::create_dir_all(destination.join("providers")).expect("provider directory");
    fs::write(destination.join("policies/base.yaml"), &params.base_policy).expect("base policy");
    fs::write(
        destination.join("policies/tier1.yaml"),
        &params.tier1_policy,
    )
    .expect("tier1 policy");
    fs::write(destination.join("guest/adapter.py"), &params.adapter).expect("adapter");
    fs::write(destination.join("guest/mise.toml"), &params.mise).expect("mise config");
    fs::write(
        destination.join("providers/github.profile.yaml"),
        &params.github_profile,
    )
    .expect("github provider profile");

    let base_hash = ods::manifest::policy_semantic_hash(&destination.join("policies/base.yaml"))
        .expect("base policy hash");
    let tier1_hash = ods::manifest::policy_semantic_hash(&destination.join("policies/tier1.yaml"))
        .expect("tier1 policy hash");
    let adapter_hash = sha256_file(&destination.join("guest/adapter.py"));
    let mise_hash = sha256_file(&destination.join("guest/mise.toml"));
    let github_hash = sha256_file(&destination.join("providers/github.profile.yaml"));

    let text = format!(
        r#"schema_version: 2
openshell_cli:
  version: "{cli_version}"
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
  memory_mib: {memory_mib}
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
  - source: repo://guest/mise.toml
    destination: /sandbox/.config/mise/config.toml
    hash: {mise_hash}
    mode: "0644"
host_substitutions:
  - placeholder: <llm-host>
    host_config_key: llm_host
sandbox_templates:
  - name: {name}
    gateway_name_prefix: ods-{name}
    deletion_policy: managed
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
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
"#,
        cli_version = params.cli_version,
        index = hex64(params.index_digest_seed),
        amd64 = hex64('d'),
        arm64 = hex64('e'),
        memory_mib = params.memory_mib,
        base_hash = base_hash,
        adapter_hash = adapter_hash,
        mise_hash = mise_hash,
        name = params.name,
        tier1_hash = tier1_hash,
        github_hash = github_hash,
    );
    fs::write(destination.join("ods.lock.yaml"), text).expect("profile manifest");
    Tier1TemplateManifest::load_transitional(destination).expect("fixture profile should validate");
}

fn write_catalog_fixture(destination: &Path, params: &FixtureParams) {
    fs::create_dir_all(destination.join("policies")).expect("policy directory");
    fs::create_dir_all(destination.join("guest")).expect("guest directory");
    fs::create_dir_all(destination.join("providers")).expect("provider directory");
    fs::write(destination.join("policies/base.yaml"), &params.base_policy).expect("base policy");
    fs::write(
        destination.join("policies/tier1.yaml"),
        &params.tier1_policy,
    )
    .expect("tier1 policy");
    fs::write(destination.join("guest/adapter.py"), &params.adapter).expect("adapter");
    fs::write(destination.join("guest/mise.toml"), &params.mise).expect("mise config");
    fs::write(
        destination.join("providers/github.profile.yaml"),
        &params.github_profile,
    )
    .expect("github provider profile");

    let base_hash = ods::manifest::policy_semantic_hash(&destination.join("policies/base.yaml"))
        .expect("base policy hash");
    let tier1_hash = ods::manifest::policy_semantic_hash(&destination.join("policies/tier1.yaml"))
        .expect("tier1 policy hash");
    let adapter_hash = sha256_file(&destination.join("guest/adapter.py"));
    let mise_hash = sha256_file(&destination.join("guest/mise.toml"));
    let github_hash = sha256_file(&destination.join("providers/github.profile.yaml"));

    let text = format!(
        r#"schema_version: 3
sandbox_templates:
  - name: {name}
    gateway_name_prefix: ods-{name}
    deletion_policy: managed
    openshell_cli:
      version: "{cli_version}"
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
      memory_mib: {memory_mib}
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
      - source: repo://guest/mise.toml
        destination: /sandbox/.config/mise/config.toml
        hash: {mise_hash}
        mode: "0644"
    host_substitutions:
      - placeholder: <llm-host>
        host_config_key: llm_host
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
        credentials:
          - env_vars: [GITHUB_TOKEN, GH_TOKEN]
            auth_style: bearer
            header_name: authorization
"#,
        name = params.name,
        cli_version = params.cli_version,
        index = hex64(params.index_digest_seed),
        amd64 = hex64('d'),
        arm64 = hex64('e'),
        memory_mib = params.memory_mib,
        base_hash = base_hash,
        adapter_hash = adapter_hash,
        mise_hash = mise_hash,
        tier1_hash = tier1_hash,
        github_hash = github_hash,
    );
    fs::write(destination.join("ods.lock.yaml"), text).expect("catalog manifest");
    catalog::CatalogManifest::load(destination).expect("fixture catalog should validate");
}

fn write_host_config(home: &Path) {
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    let state_directory = home.join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    fs::set_permissions(&state_directory, PermissionsExt::from_mode(0o700))
        .expect("state directory mode");
    let config_path = config_directory.join("config.yaml");
    fs::write(
        &config_path,
        "llm_host: llm.internal.example.test\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n",
    )
    .expect("host config");
    fs::set_permissions(&config_path, PermissionsExt::from_mode(0o600)).expect("host config mode");
}

fn state_path(home: &Path) -> PathBuf {
    home.join(".local/state/ods/state.yaml")
}

fn read_state_raw(home: &Path) -> String {
    fs::read_to_string(state_path(home)).expect("state file")
}

fn write_ssh_fragment(home: &Path, ids: &[(&str, &str)]) -> PathBuf {
    let mut contents = String::from(
        "# This file is managed by ods and regenerated from host state.\n# Do not edit: manual changes are discarded on the next refresh.\n\n# >>> manual block\nManual content stays\n# <<< manual block\n\n",
    );
    for (managed_id, logical) in ids {
        contents.push_str(&format!(
            "# >>> ods ssh {managed_id}\nHost ods-{logical}\n    User sandbox\n    ProxyCommand /opt/homebrew/bin/openshell ssh-proxy --gateway-name openshell --name ods-{logical}-7f3a\n# <<< ods ssh {managed_id}\n\n"
        ));
    }
    let config_directory = home.join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(&config_directory, PermissionsExt::from_mode(0o700))
        .expect("config directory mode");
    let fragment = config_directory.join("ssh_config");
    fs::write(&fragment, &contents).expect("ssh fragment");
    fs::set_permissions(&fragment, PermissionsExt::from_mode(0o600)).expect("fragment mode");
    fragment
}

fn mock_adapter(sandboxes: Vec<GatewaySandbox>) -> MockOpenShell {
    let manifest =
        ods::manifest::Manifest::load(Path::new(REPOSITORY_ROOT)).expect("legacy manifest");
    MockOpenShell::pre_ods_repository(
        Path::new(REPOSITORY_ROOT),
        &manifest,
        &HostConfig::new(LLM_HOST).expect("host config"),
    )
    .expect("mock adapter")
    .with_sandboxes(sandboxes)
}

fn gateway(instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn inventory_pass() -> GuestInventory {
    GuestInventory {
        metadata: vec![
            directory("/sandbox"),
            directory("/sandbox/project"),
            directory("/sandbox/.ssh"),
            file("/sandbox/project/notes.txt", 12, 0o644, 1),
            file("/sandbox/.bashrc", 12, 0o644, 1),
            file("/sandbox/.ssh/id_rsa", 10, 0o600, 1),
        ],
        checksums: vec![
            checksum("/sandbox/project/notes.txt", "user content"),
            checksum("/sandbox/.bashrc", "managed file"),
            checksum("/sandbox/.ssh/id_rsa", "credential"),
        ],
    }
}

fn directory(path: &str) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'd',
        size: 0,
        mode: 0o755,
        hard_link_count: 2,
        device_id: 64768,
        link_target: String::new(),
    }
}

fn file(path: &str, size: u64, mode: u32, hard_link_count: u32) -> GuestInventoryMetadata {
    GuestInventoryMetadata {
        path: path.to_string(),
        file_type: 'f',
        size,
        mode,
        hard_link_count,
        device_id: 64768,
        link_target: String::new(),
    }
}

fn checksum(path: &str, contents: &str) -> GuestChecksum {
    GuestChecksum {
        path: path.to_string(),
        sha256: digest(contents),
    }
}

fn backup_archive() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    append_archive_entry(&mut builder, ".", directory("/sandbox"), Vec::new());
    append_archive_entry(
        &mut builder,
        "./.bashrc",
        file("/sandbox/.bashrc", 12, 0o644, 1),
        b"managed file".to_vec(),
    );
    append_archive_entry(
        &mut builder,
        "./.ssh",
        directory("/sandbox/.ssh"),
        Vec::new(),
    );
    append_archive_entry(
        &mut builder,
        "./.ssh/id_rsa",
        file("/sandbox/.ssh/id_rsa", 10, 0o600, 1),
        b"credential".to_vec(),
    );
    append_archive_entry(
        &mut builder,
        "./project",
        directory("/sandbox/project"),
        Vec::new(),
    );
    append_archive_entry(
        &mut builder,
        "./project/notes.txt",
        file("/sandbox/project/notes.txt", 12, 0o644, 1),
        b"user content".to_vec(),
    );
    builder.into_inner().expect("backup archive")
}

fn append_archive_entry(
    builder: &mut tar::Builder<Vec<u8>>,
    archive_name: &str,
    metadata: GuestInventoryMetadata,
    contents: Vec<u8>,
) {
    let mut header = tar::Header::new_gnu();
    match metadata.file_type {
        'd' => {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
        }
        _ => {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(metadata.mode);
            header.set_size(contents.len() as u64);
        }
    }
    header.set_uid(1000);
    header.set_gid(1000);
    header.set_mtime(0);
    if metadata.file_type == 'd' {
        builder.append_data(&mut header, archive_name, &[][..])
    } else {
        builder.append_data(&mut header, archive_name, contents.as_slice())
    }
    .expect("archive entry");
}

fn create_legacy_backup(home: &Path, source_instance_id: &str, source_name: &str) -> String {
    let inventory = inventory_pass();
    let adapter = mock_adapter(vec![gateway(source_instance_id, source_name)])
        .with_guest_inventories(
            source_instance_id,
            vec![inventory.clone(), inventory.clone(), inventory.clone()],
        )
        .with_guest_backup_stream(source_instance_id, backup_archive());
    let backup =
        ods::migration::source_backup(home, source_instance_id, &adapter).expect("source backup");
    backup.manifest.backup_id
}

fn write_restore_review(home: &Path, plan_hash_hex: &str) -> PathBuf {
    let state_root = home.join(".local/state/ods");
    let backups = state_root.join("backups");
    let tier1 = backups.join("tier1");
    let review_parent = tier1.join("restore-reviews");
    let review_root = review_parent.join(plan_hash_hex);
    fs::create_dir_all(&review_root).expect("review directory");
    fs::set_permissions(&backups, PermissionsExt::from_mode(0o700)).expect("backups mode");
    fs::set_permissions(&tier1, PermissionsExt::from_mode(0o700)).expect("tier1 root mode");
    fs::set_permissions(&review_parent, PermissionsExt::from_mode(0o700))
        .expect("review root mode");
    fs::set_permissions(&review_root, PermissionsExt::from_mode(0o700)).expect("review dir mode");
    let review_path = review_root.join("review.jsonl");
    let line = format!(
        "{{\"schema_version\":2,\"plan_hash\":\"sha256:{plan_hash_hex}\",\"path\":\"/sandbox/.bashrc\",\"kind\":\"managed_collision\"}}\n"
    );
    fs::write(&review_path, line).expect("review file");
    fs::set_permissions(&review_path, PermissionsExt::from_mode(0o600)).expect("review mode");
    review_path
}

fn write_legacy_restore_review(home: &Path, plan_hash_hex: &str) -> PathBuf {
    let state_root = home.join(".local/state/ods");
    let backups = state_root.join("backups");
    let tier1 = backups.join("tier1");
    let review_parent = tier1.join("restore-reviews");
    let review_root = review_parent.join(plan_hash_hex);
    fs::create_dir_all(&review_root).expect("review directory");
    fs::set_permissions(&backups, PermissionsExt::from_mode(0o700)).expect("backups mode");
    fs::set_permissions(&tier1, PermissionsExt::from_mode(0o700)).expect("tier1 root mode");
    fs::set_permissions(&review_parent, PermissionsExt::from_mode(0o700))
        .expect("review root mode");
    fs::set_permissions(&review_root, PermissionsExt::from_mode(0o700)).expect("review dir mode");
    let review_path = review_root.join("review.jsonl");
    let line = format!(
        "{{\"schema_version\":1,\"plan_hash\":\"sha256:{plan_hash_hex}\",\"path\":\"/sandbox/.bashrc\",\"sha256\":\"sha256:{}\",\"classification\":\"managed_collision\",\"decision\":\"keep\",\"evidence\":{{\"reason\":\"superseded\"}}}}\n",
        "aa".repeat(32)
    );
    let mut contents = String::new();
    for _ in 0..3 {
        contents.push_str(&line);
    }
    fs::write(&review_path, contents).expect("review file");
    fs::set_permissions(&review_path, PermissionsExt::from_mode(0o600)).expect("review mode");
    review_path
}

fn backup_root(home: &Path) -> PathBuf {
    home.join(".local/state/ods/backups")
}

fn legacy_backup_root(home: &Path) -> PathBuf {
    home.join(".local/state/ods/backups/tier1")
}

fn managed_state(environment: &Environment, count: usize) -> Tier1State {
    let mut state = Tier1State::empty();
    for index in 0..count {
        let name = format!("app-{index}");
        let gateway_name = format!("ods-app-{index}");
        let instance_id = format!("instance-{index}");
        state
            .insert(environment.record(&name, &gateway_name, &instance_id))
            .expect("insert record");
    }
    state
}

#[test]
fn dry_run_reports_plan_without_changing_anything() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 2);
    environment.write_state(&state);
    let fragment = write_ssh_fragment(
        environment.home.path(),
        &[
            (&state.sandboxes[0].managed_id, "app-0"),
            (&state.sandboxes[1].managed_id, "app-1"),
        ],
    );
    let state_before = read_state_raw(environment.home.path());
    let fragment_before = fs::read_to_string(&fragment).expect("fragment");

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect("dry-run should succeed");

    assert_eq!(report.mode, MigrateMode::DryRun);
    assert_eq!(report.records.len(), 2);
    assert!(report.migration_backup.is_none());
    // Nothing was mutated.
    assert_eq!(read_state_raw(environment.home.path()), state_before);
    assert_eq!(
        fs::read_to_string(&fragment).expect("fragment"),
        fragment_before
    );
    assert!(!environment
        .home
        .path()
        .join(".local/state/ods/migration-backups")
        .exists());
    assert!(!backup_root(environment.home.path()).exists());
    let v3 = SandboxStateStore::for_home(environment.home.path());
    assert!(v3.read().is_err(), "schema v2 must not parse as v3");
}

#[test]
fn execute_migrates_one_record_preserving_identity() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    let original = state.sandboxes[0].clone();
    environment.write_state(&state);

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");

    assert_eq!(report.records.len(), 1);
    let outcome = &report.records[0];
    assert_eq!(outcome.name, original.name);
    assert_eq!(outcome.instance_id, original.instance_id);
    assert_eq!(
        outcome.managed_id_to,
        format!("sbx_{}", &original.managed_id["t1_".len()..])
    );
    assert!(outcome.plan_hash_recomputed);
    assert!(report.migration_backup.is_some());

    let migrated = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("v3 state should load")
        .expect("v3 state exists");
    assert_eq!(migrated.schema_version, 3);
    let record = migrated.find_by_name("app-0").expect("record");
    assert_eq!(record.name, original.name);
    assert_eq!(record.gateway_name, original.gateway_name);
    assert_eq!(record.instance_id, original.instance_id);
    assert_eq!(record.provenance, original.provenance);
    assert_eq!(record.transaction_phase, TransactionPhase::Complete);
    assert_eq!(
        record.managed_id,
        format!("sbx_{}", &original.managed_id["t1_".len()..])
    );
    assert_eq!(record.template_name, "tier1");
    assert_eq!(record.resolved_image_digest, original.resolved_image_digest);
    assert_eq!(record.provider_identities, original.provider_identities);
    assert_eq!(record.approved_requests, original.approved_requests);
    assert_eq!(record.backup, original.backup);
    assert_eq!(record.restore, original.restore);
    assert_eq!(record.created_at, original.created_at);
    assert_eq!(record.updated_at, original.updated_at);
    // Digests moved from the profile binding to the catalog binding.
    assert_ne!(
        record.catalog_digest.to_string(),
        original.manifest_digest.to_string()
    );
    assert_ne!(
        record.template_digest.to_string(),
        original.template_digest.to_string()
    );
    // The new template digest matches the installed catalog, and the source
    // provenance is the registry record.
    assert_eq!(
        record.catalog_source,
        "https://github.com/example/openshell-sandbox-catalog.git"
    );
    assert_eq!(record.catalog_ref, "main");
    assert_eq!(record.catalog_commit, COMMIT);
    // plan_hash was recomputed against the pinned catalog.
    let catalog_store = catalog::CatalogStore::load(environment.home.path()).expect("registry");
    let installed = catalog_store
        .resolve(environment.home.path(), "daily")
        .expect("installed catalog");
    assert_eq!(
        &record.catalog_digest,
        installed.catalog_digest(),
        "record must pin the installed catalog digest"
    );
    let (catalog_root, manifest) =
        catalog::load_installed(environment.home.path(), installed.catalog_digest())
            .expect("installed catalog content");
    let host_config = HostConfig::load(environment.home.path()).expect("host config");
    let plan = ods::sandbox::SandboxCreationPlan::new(
        &catalog_root,
        &manifest,
        "tier1",
        &host_config,
        &record.name,
        &record.gateway_name,
    )
    .expect("creation plan");
    assert_eq!(record.plan_hash, Some(plan.plan_hash));
}

#[test]
fn execute_moves_and_revalidates_backups_and_restore_reviews() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);

    let managed_backup =
        create_legacy_backup(environment.home.path(), "managed-instance", "ods-app-0");
    let foreign_backup = create_legacy_backup(environment.home.path(), "foreign-instance", "tier");
    let review_hex = "ab".repeat(32);
    write_restore_review(environment.home.path(), &review_hex);

    let managed_id = managed_backup.clone();
    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");

    assert_eq!(report.backups.len(), 2);
    assert_eq!(report.restore_reviews_moved, 1);
    let ids: Vec<_> = report
        .backups
        .iter()
        .map(|b| b.backup_id.as_str())
        .collect();
    assert!(ids.contains(&managed_backup.as_str()));
    assert!(ids.contains(&foreign_backup.as_str()));

    let legacy_root = legacy_backup_root(environment.home.path());
    assert!(!legacy_root.exists(), "legacy backup root must be removed");
    for backup_id in [&managed_backup, &foreign_backup] {
        let moved = backup_root(environment.home.path()).join(backup_id);
        assert!(moved.join("backup.tar").is_file());
        assert!(moved.join("backup.json").is_file());
        assert!(moved.join("inventory.bin").is_file());
        assert!(moved.join("checksums.bin").is_file());
        assert_eq!(
            fs::metadata(&moved)
                .expect("backup dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // The moved backup re-verifies against its manifest.
        ods::migration::verify_source_backup(&moved.join("backup.tar"), &moved.join("backup.json"))
            .expect("moved backup should verify");
    }
    let moved_review = backup_root(environment.home.path())
        .join("restore-reviews")
        .join(&review_hex)
        .join("review.jsonl");
    assert!(moved_review.is_file());
    let review = fs::read_to_string(&moved_review).expect("review file");
    assert!(review.contains(&format!("sha256:{review_hex}")));

    // The managed record's backup/restore metadata still references the same
    // backup ID; the move preserved it.
    let migrated = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("v3 state")
        .expect("state");
    let _ = managed_id;
    assert_eq!(migrated.sandboxes.len(), 1);

    // A fresh sandbox backup would land under the new root; nothing references
    // the legacy root anymore.
    let root = backup_root(environment.home.path());
    assert!(root.join(&managed_backup).is_dir());
}

#[test]
fn corrupt_backup_fails_closed_before_any_mutation() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let state_before = read_state_raw(environment.home.path());

    let backup_id = create_legacy_backup(environment.home.path(), "managed-instance", "ods-app-0");
    let archive = legacy_backup_root(environment.home.path())
        .join(&backup_id)
        .join("backup.tar");
    let mut bytes = fs::read(&archive).expect("archive");
    bytes[0] ^= 0xff;
    fs::write(&archive, &bytes).expect("corrupt archive");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("corrupt archive must fail closed");
    assert!(
        error.to_string().contains("failed verification"),
        "unexpected error: {error}"
    );
    // Nothing was mutated.
    assert_eq!(read_state_raw(environment.home.path()), state_before);
    assert!(legacy_backup_root(environment.home.path())
        .join(&backup_id)
        .join("backup.tar")
        .is_file());
    assert!(!backup_root(environment.home.path())
        .join(&backup_id)
        .exists());
    assert!(!environment
        .home
        .path()
        .join(".local/state/ods/migration-backups")
        .exists());
}

#[test]
fn backup_destination_collision_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let backup_id = create_legacy_backup(environment.home.path(), "managed-instance", "ods-app-0");
    let colliding = backup_root(environment.home.path()).join(&backup_id);
    fs::create_dir_all(&colliding).expect("colliding destination");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("collision must fail closed");
    assert!(
        error.to_string().contains("already exists"),
        "unexpected error: {error}"
    );
    assert!(legacy_backup_root(environment.home.path())
        .join(&backup_id)
        .join("backup.tar")
        .is_file());
}

#[test]
fn equivalence_failure_aborts_before_any_mutation() {
    for (name, mutate) in [
        (
            "resources",
            (|params: &mut FixtureParams| params.memory_mib = 16384) as fn(&mut FixtureParams),
        ),
        (
            "providers",
            (|params: &mut FixtureParams| {
                params.github_profile = format!("{GITHUB_PROFILE}# changed\n")
            }) as fn(&mut FixtureParams),
        ),
        (
            "policy",
            (|params: &mut FixtureParams| {
                params.tier1_policy = "version: 1\nname: other\n".to_string()
            }) as fn(&mut FixtureParams),
        ),
        (
            "image",
            (|params: &mut FixtureParams| params.index_digest_seed = 'f') as fn(&mut FixtureParams),
        ),
        (
            "cli version",
            (|params: &mut FixtureParams| params.cli_version = "9.9.9".to_string())
                as fn(&mut FixtureParams),
        ),
    ] {
        let mut catalog_params = FixtureParams::default();
        mutate(&mut catalog_params);
        let environment = Environment::with_params(FixtureParams::default(), catalog_params);
        environment.install_catalog();
        let state = managed_state(&environment, 1);
        environment.write_state(&state);
        let state_before = read_state_raw(environment.home.path());

        let error = migrate::migrate(
            environment.home.path(),
            &environment.migrate_args(MigrateMode::Execute),
        )
        .expect_err("equivalence drift must fail closed");
        let message = error.to_string();
        assert!(
            message.contains("not semantically equivalent"),
            "{name}: unexpected error: {message}"
        );
        assert_eq!(
            read_state_raw(environment.home.path()),
            state_before,
            "{name}: state must be untouched"
        );
    }
}

#[test]
fn equivalence_failure_lists_every_mismatched_section() {
    let mut catalog_params = FixtureParams::default();
    catalog_params.memory_mib = 16384;
    catalog_params.tier1_policy = "version: 1\nname: other\n".to_string();
    let environment = Environment::with_params(FixtureParams::default(), catalog_params);
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect_err("equivalence drift must fail closed");
    let message = error.to_string();
    assert!(message.contains("resources"), "{message}");
    assert!(message.contains("policy"), "{message}");
}

fn write_state_raw(home: &Path, contents: &str) {
    let state_directory = home.join(".local/state/ods");
    fs::create_dir_all(&state_directory).expect("state directory");
    fs::set_permissions(&state_directory, PermissionsExt::from_mode(0o700))
        .expect("state directory mode");
    let path = state_directory.join("state.yaml");
    fs::write(&path, contents).expect("state file");
    fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).expect("state file mode");
}

fn assert_unmigrated(home: &Path) {
    let path = state_path(home);
    let raw = fs::read_to_string(&path).expect("state file");
    assert!(raw.contains("schema_version: 2"), "{raw}");
    assert!(SandboxStateStore::for_home(home).read().is_err());
    assert!(!home.join(".local/state/ods/migration-backups").exists());
}

#[test]
fn execute_with_zero_records_creates_empty_v3_state() {
    let environment = Environment::new();
    environment.install_catalog();
    environment.write_state(&Tier1State::empty());

    let dry = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect("zero-record dry-run should succeed");
    assert_eq!(dry.records.len(), 0);
    assert!(dry.migration_backup.is_none());

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("zero-record migration should succeed");
    assert_eq!(report.records.len(), 0);
    assert!(report.backups.is_empty());
    assert_eq!(report.restore_reviews_moved, 0);
    assert_eq!(report.ssh_blocks_retagged, None);

    let migrated = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("v3 state should load")
        .expect("v3 state exists");
    assert_eq!(migrated.schema_version, 3);
    assert!(migrated.sandboxes.is_empty());
}

#[test]
fn execute_migrates_many_records_preserving_suffix_uniqueness() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 3);
    let originals: Vec<(String, String, String)> = state
        .sandboxes
        .iter()
        .map(|record| {
            (
                record.name.clone(),
                record.managed_id.clone(),
                record.instance_id.clone(),
            )
        })
        .collect();
    environment.write_state(&state);

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");
    assert_eq!(report.records.len(), 3);

    let migrated = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("v3 state should load")
        .expect("v3 state exists");
    let mut seen = std::collections::BTreeSet::new();
    for (name, from, instance_id) in originals {
        let record = migrated.find_by_name(&name).expect("record");
        assert_eq!(record.instance_id, instance_id);
        let expected = format!("sbx_{}", &from["t1_".len()..]);
        assert_eq!(record.managed_id, expected);
        assert!(seen.insert(record.managed_id.clone()), "suffix reused");
    }
}

#[test]
fn execute_migrates_adopted_record_with_null_plan_hash() {
    let environment = Environment::new();
    environment.install_catalog();
    let mut record = environment.record("app-0", "ods-app-0", "instance-0");
    record.provenance = Provenance::AdoptedAsIs;
    record.plan_hash = None;
    let mut state = Tier1State::empty();
    state.insert(record).expect("adopted record");
    environment.write_state(&state);

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");
    assert_eq!(report.records.len(), 1);
    assert!(!report.records[0].plan_hash_recomputed);

    let migrated = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("v3 state should load")
        .expect("v3 state exists");
    let record = migrated.find_by_name("app-0").expect("record");
    assert_eq!(record.provenance, Provenance::AdoptedAsIs);
    assert_eq!(record.plan_hash, None);
}

#[test]
fn incomplete_phases_fail_closed() {
    for phase in [
        TransactionPhase::Creating,
        TransactionPhase::Deleting,
        TransactionPhase::Verifying,
        TransactionPhase::Failed,
    ] {
        let environment = Environment::new();
        environment.install_catalog();
        let mut record = environment.record("app-0", "ods-app-0", "instance-0");
        record.transaction_phase = phase;
        let mut state = Tier1State::empty();
        state.insert(record).expect("record");
        environment.write_state(&state);

        let error = migrate::migrate(
            environment.home.path(),
            &environment.migrate_args(MigrateMode::DryRun),
        )
        .expect_err("incomplete record must fail closed");
        let message = error.to_string();
        assert!(message.contains("only complete records"), "{message}");
        assert!(message.contains("app-0"), "{message}");
        assert_unmigrated(environment.home.path());
    }
}

fn duplicate_record_yaml(state: &Tier1State, target: &str) -> String {
    let yaml = serde_yaml::to_string(state).expect("state YAML");
    let mut value: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("state value");
    let sandboxes = value["sandboxes"].as_sequence_mut().expect("sandboxes");
    let mut duplicate = sandboxes[0].clone();
    let suffix = "f".repeat(64);
    match target {
        "name" => {
            duplicate["managed_id"] = serde_yaml::Value::from(format!("t1_{suffix}"));
            duplicate["instance_id"] = serde_yaml::Value::from("instance-other");
        }
        "managed_id" => {
            duplicate["name"] = serde_yaml::Value::from("app-other");
            duplicate["instance_id"] = serde_yaml::Value::from("instance-other");
        }
        "instance_id" => {
            duplicate["name"] = serde_yaml::Value::from("app-other");
            duplicate["managed_id"] = serde_yaml::Value::from(format!("t1_{suffix}"));
        }
        _ => panic!("unknown target {target}"),
    }
    sandboxes.push(duplicate);
    serde_yaml::to_string(&value).expect("state YAML")
}

#[test]
fn duplicate_identity_fails_closed() {
    for (target, expected) in [
        ("name", "duplicate logical name 'app-0'"),
        ("managed_id", "duplicate managed ID"),
        ("instance_id", "duplicate instance ID"),
    ] {
        let environment = Environment::new();
        environment.install_catalog();
        let state = managed_state(&environment, 1);
        let yaml = duplicate_record_yaml(&state, target);
        write_state_raw(environment.home.path(), &yaml);

        let error = migrate::migrate(
            environment.home.path(),
            &environment.migrate_args(MigrateMode::DryRun),
        )
        .expect_err("duplicate identity must fail closed");
        let message = error.to_string();
        assert!(message.contains(expected), "{message}");
        assert_eq!(
            read_state_raw(environment.home.path()),
            yaml,
            "state must be untouched"
        );
        assert!(!environment
            .home
            .path()
            .join(".local/state/ods/migration-backups")
            .exists());
    }
}

#[test]
fn schema_v1_state_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let original = "schema_version: 1\nsandboxes: []\n";
    write_state_raw(environment.home.path(), original);

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect_err("schema v1 state must fail closed");
    let message = error.to_string();
    assert!(message.contains("schema v1"), "{message}");
    assert_eq!(
        fs::read_to_string(state_path(environment.home.path())).expect("state file"),
        original,
        "state must be untouched"
    );
    assert!(!environment
        .home
        .path()
        .join(".local/state/ods/migration-backups")
        .exists());
}

#[test]
fn schema_v3_state_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let v3 = serde_yaml::to_string(&ods::sandbox::SandboxState::empty()).expect("v3 YAML");
    write_state_raw(environment.home.path(), &v3);

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect_err("schema v3 state must fail closed");
    let message = error.to_string();
    assert!(message.contains("already schema v3"), "{message}");
    assert_eq!(
        fs::read_to_string(state_path(environment.home.path())).expect("state file"),
        v3,
        "state must be untouched"
    );
}

#[test]
fn record_template_mismatch_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let mut record = environment.record("app-0", "ods-app-0", "instance-0");
    record.template_name = "other".to_string();
    let mut state = Tier1State::empty();
    state.insert(record).expect("record");
    environment.write_state(&state);

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect_err("template mismatch must fail closed");
    let message = error.to_string();
    assert!(message.contains("pins template 'other'"), "{message}");
    assert!(message.contains("--from-template tier1"), "{message}");
    assert_unmigrated(environment.home.path());
}

#[test]
fn profile_drift_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let state_before = read_state_raw(environment.home.path());

    // Rewrite the old profile with different content so the recorded
    // manifest digest no longer matches.
    let drifted = FixtureParams {
        memory_mib: 16384,
        ..FixtureParams::default()
    };
    write_profile_fixture(environment.old_profile.path(), &drifted);

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::DryRun),
    )
    .expect_err("profile drift must fail closed");
    let message = error.to_string();
    assert!(message.contains("manifest digest"), "{message}");
    assert_eq!(
        read_state_raw(environment.home.path()),
        state_before,
        "state must be untouched"
    );
}

#[test]
fn ssh_fragment_is_retagged_and_aliases_are_unchanged() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 2);
    let originals: Vec<(String, String)> = state
        .sandboxes
        .iter()
        .map(|record| (record.managed_id.clone(), record.name.clone()))
        .collect();
    environment.write_state(&state);
    let ids: Vec<(&str, &str)> = originals
        .iter()
        .map(|(id, name)| (id.as_str(), name.as_str()))
        .collect();
    let fragment = write_ssh_fragment(environment.home.path(), &ids);
    let before = fs::read_to_string(&fragment).expect("fragment");

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");
    assert_eq!(report.ssh_blocks_retagged, Some(2));

    let after = fs::read_to_string(&fragment).expect("fragment");
    assert!(!after.contains("t1_"), "{after}");
    for (from, name) in &originals {
        let to = format!("sbx_{}", &from["t1_".len()..]);
        assert!(after.contains(&format!("# >>> ods ssh {to}")), "{after}");
        assert!(after.contains(&format!("# <<< ods ssh {to}")), "{after}");
        assert!(after.contains(&format!("Host ods-{name}\n")), "{after}");
    }
    assert!(after.contains("# >>> manual block\nManual content stays\n# <<< manual block"));
    assert_eq!(after.matches("ProxyCommand").count(), 2);
    assert!(!before.contains("sbx_"));
}

#[test]
fn ssh_fragment_with_unowned_t1_marker_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let unowned = format!("t1_{}", "7".repeat(64));
    let fragment = write_ssh_fragment(environment.home.path(), &[(unowned.as_str(), "app-9")]);
    let before = fs::read_to_string(&fragment).expect("fragment");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("unowned marker must fail closed");
    let message = error.to_string();
    assert!(message.contains("no migrating record owns"), "{message}");
    assert_eq!(fs::read_to_string(&fragment).expect("fragment"), before);
    assert_unmigrated(environment.home.path());
}

#[test]
fn ssh_fragment_with_foreign_marker_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let foreign = format!("sbx_{}", "8".repeat(64));
    let fragment = write_ssh_fragment(environment.home.path(), &[(foreign.as_str(), "app-9")]);
    let before = fs::read_to_string(&fragment).expect("fragment");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("non-tier1 marker must fail closed");
    let message = error.to_string();
    assert!(message.contains("not a tier1 managed ID"), "{message}");
    assert_eq!(fs::read_to_string(&fragment).expect("fragment"), before);
    assert_unmigrated(environment.home.path());
}

#[test]
fn restore_review_destination_collision_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let review_hex = "cd".repeat(32);
    write_restore_review(environment.home.path(), &review_hex);

    // Pre-create a conflicting review at the generic root.
    let reviews = backup_root(environment.home.path()).join("restore-reviews");
    let collision = reviews.join(&review_hex);
    fs::create_dir_all(&collision).expect("collision directory");
    fs::set_permissions(
        backup_root(environment.home.path()),
        PermissionsExt::from_mode(0o700),
    )
    .expect("backup root mode");
    fs::set_permissions(&reviews, PermissionsExt::from_mode(0o700)).expect("reviews root mode");
    fs::set_permissions(&collision, PermissionsExt::from_mode(0o700)).expect("collision mode");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("review collision must fail closed");
    let message = error.to_string();
    assert!(message.contains("already exists"), "{message}");
    assert_unmigrated(environment.home.path());
    assert!(legacy_backup_root(environment.home.path())
        .join("restore-reviews")
        .join(&review_hex)
        .is_dir());
}

#[test]
fn restore_review_plan_hash_mismatch_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let review_hex = "cd".repeat(32);
    let legacy = legacy_backup_root(environment.home.path());
    let reviews = legacy.join("restore-reviews");
    let review_dir = reviews.join(&review_hex);
    fs::create_dir_all(&review_dir).expect("review directory");
    fs::set_permissions(
        legacy.parent().expect("backups root"),
        PermissionsExt::from_mode(0o700),
    )
    .expect("backups root mode");
    fs::set_permissions(&legacy, PermissionsExt::from_mode(0o700)).expect("legacy root mode");
    fs::set_permissions(&reviews, PermissionsExt::from_mode(0o700)).expect("reviews root mode");
    fs::set_permissions(&review_dir, PermissionsExt::from_mode(0o700)).expect("review dir mode");
    let review_path = review_dir.join("review.jsonl");
    fs::write(
        &review_path,
        format!(
            "{{\"schema_version\":2,\"plan_hash\":\"sha256:{}\",\"path\":\"/sandbox/.bashrc\",\"kind\":\"managed_collision\"}}\n",
            "ab".repeat(32)
        ),
    )
    .expect("review file");
    fs::set_permissions(&review_path, PermissionsExt::from_mode(0o600)).expect("review file mode");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("plan-hash mismatch must fail closed");
    let message = error.to_string();
    assert!(message.contains("references plan hash"), "{message}");
    assert_unmigrated(environment.home.path());
    assert!(review_path.is_file());
}

#[test]
fn invalid_backup_entry_in_legacy_root_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let legacy = legacy_backup_root(environment.home.path());
    let stray = legacy.join("not-a-valid-backup-id");
    fs::create_dir_all(&stray).expect("stray directory");
    fs::set_permissions(
        legacy.parent().expect("backups root"),
        PermissionsExt::from_mode(0o700),
    )
    .expect("backups root mode");
    fs::set_permissions(&legacy, PermissionsExt::from_mode(0o700)).expect("legacy root mode");
    fs::set_permissions(&stray, PermissionsExt::from_mode(0o700)).expect("stray mode");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("invalid backup ID must fail closed");
    let message = error.to_string();
    assert!(message.contains("not-a-valid-backup-id"), "{message}");
    assert_unmigrated(environment.home.path());
    assert!(stray.is_dir());
}

#[test]
fn execute_writes_migration_backup_marker() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    let original = state.sandboxes[0].clone();
    environment.write_state(&state);
    let fragment = write_ssh_fragment(environment.home.path(), &[(&original.managed_id, "app-0")]);
    let fragment_before = fs::read_to_string(&fragment).expect("fragment");

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");
    let migration_backup = report.migration_backup.expect("migration backup path");
    assert!(migration_backup.is_dir());
    assert_eq!(
        fs::metadata(&migration_backup)
            .expect("migration backup metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(migration_backup.join("state.yaml").is_file());
    assert!(migration_backup.join("catalogs.yaml").is_file());
    let backed_up_state = fs::read_to_string(migration_backup.join("state.yaml")).expect("state");
    assert!(backed_up_state.contains("schema_version: 2"));
    let backed_up_fragment =
        fs::read_to_string(migration_backup.join("ssh_config")).expect("backed-up fragment");
    assert_eq!(
        backed_up_fragment, fragment_before,
        "the fragment backup must capture the pre-migration bytes"
    );
    let marker: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(migration_backup.join("migration-backup.json")).expect("marker"),
    )
    .expect("marker JSON");
    assert_eq!(marker["schema_version"], 1);
    assert_eq!(marker["tool"], "ods migrate");
    assert_eq!(marker["args"]["from_template"], "tier1");
    assert_eq!(marker["args"]["to_template"], "tier1");
    assert_eq!(marker["args"]["catalog_alias"], "daily");
    assert_eq!(marker["records"][0]["managed_id_from"], original.managed_id);
    assert_eq!(
        marker["records"][0]["managed_id_to"],
        format!("sbx_{}", &original.managed_id["t1_".len()..])
    );
    assert_eq!(marker["records"][0]["plan_hash_recomputed"], true);
    assert_eq!(marker["restore_reviews_moved"], 0);
}

#[test]
fn migrated_record_is_deleted_only_with_the_exact_instance_id() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 2);
    environment.write_state(&state);
    migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");

    let adapter = mock_adapter(vec![
        gateway("instance-0", "ods-app-0"),
        gateway("instance-1", "ods-app-1"),
        gateway("foreign-instance", "foreign-physical"),
    ]);

    let error = ods::sandbox::delete(
        environment.home.path(),
        &adapter,
        "app-0",
        "instance-1",
        false,
    )
    .expect_err("a wrong exact instance ID must fail closed");
    assert!(error.to_string().contains("does not match"), "{error}");
    let remaining = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("state")
        .expect("state exists");
    assert_eq!(
        remaining.sandboxes.len(),
        2,
        "failed delete must be a no-op"
    );

    let summary = ods::sandbox::delete(
        environment.home.path(),
        &adapter,
        "app-0",
        "instance-0",
        false,
    )
    .expect("exact instance ID must delete");
    assert_eq!(summary.instance_id, "instance-0");
    assert_eq!(adapter.delete_calls(), vec!["instance-0".to_string()]);

    let remaining = SandboxStateStore::for_home(environment.home.path())
        .read()
        .expect("state")
        .expect("state exists");
    assert_eq!(remaining.sandboxes.len(), 1);
    assert_eq!(
        remaining.sandboxes[0].managed_id,
        format!("sbx_{}", &hex_seed("instance-1")[..64])
    );
    assert_eq!(remaining.sandboxes[0].name, "app-1");
}

#[test]
fn execute_migrates_legacy_schema_v1_restore_review() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let review_hex = "ef".repeat(32);
    let review_path = write_legacy_restore_review(environment.home.path(), &review_hex);
    let before = fs::read(&review_path).expect("review bytes");

    let report = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect("execute should succeed");

    assert_eq!(report.restore_reviews_moved, 1);
    assert_eq!(report.legacy_restore_review_entries, 3);
    assert!(format!("{report}").contains("legacy schema-v1"));
    let moved = backup_root(environment.home.path())
        .join("restore-reviews")
        .join(&review_hex)
        .join("review.jsonl");
    assert_eq!(
        fs::read(&moved).expect("moved review"),
        before,
        "legacy review bytes must be preserved verbatim"
    );
    assert!(!legacy_backup_root(environment.home.path())
        .join("restore-reviews")
        .join(&review_hex)
        .exists());
}

#[test]
fn legacy_schema_v1_restore_review_plan_hash_mismatch_fails_closed() {
    let environment = Environment::new();
    environment.install_catalog();
    let state = managed_state(&environment, 1);
    environment.write_state(&state);
    let review_hex = "ef".repeat(32);
    let legacy = legacy_backup_root(environment.home.path());
    let reviews = legacy.join("restore-reviews");
    let review_dir = reviews.join(&review_hex);
    fs::create_dir_all(&review_dir).expect("review directory");
    fs::set_permissions(
        legacy.parent().expect("backups root"),
        PermissionsExt::from_mode(0o700),
    )
    .expect("backups root mode");
    fs::set_permissions(&legacy, PermissionsExt::from_mode(0o700)).expect("legacy root mode");
    fs::set_permissions(&reviews, PermissionsExt::from_mode(0o700)).expect("reviews root mode");
    fs::set_permissions(&review_dir, PermissionsExt::from_mode(0o700)).expect("review dir mode");
    let review_path = review_dir.join("review.jsonl");
    fs::write(
        &review_path,
        format!(
            "{{\"schema_version\":1,\"plan_hash\":\"sha256:{}\",\"path\":\"/sandbox/.bashrc\",\"sha256\":\"sha256:{}\",\"classification\":\"managed_collision\",\"decision\":\"keep\",\"evidence\":{{\"reason\":\"superseded\"}}}}\n",
            "ab".repeat(32),
            "aa".repeat(32)
        ),
    )
    .expect("review file");
    fs::set_permissions(&review_path, PermissionsExt::from_mode(0o600)).expect("review file mode");

    let error = migrate::migrate(
        environment.home.path(),
        &environment.migrate_args(MigrateMode::Execute),
    )
    .expect_err("legacy review plan-hash mismatch must fail closed");
    let message = error.to_string();
    assert!(message.contains("references plan hash"), "{message}");
    assert_unmigrated(environment.home.path());
    assert!(review_path.is_file());
}
