use std::{fs, path::PathBuf};

use ods::{
    manifest::{Manifest, Role},
    plan::{self, HostConfig, PlanCommand},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";

#[test]
fn repository_manifest_loads_and_renders_typed_plans() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    assert_eq!(manifest.openshell_cli.version, "0.1.11");
    assert_eq!(manifest.roles[0].providers.len(), 3);

    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let default_plan = plan::render(&repository_root, &manifest, Role::Default, &host_config)
        .expect("default plan");
    let test_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("test plan");

    assert_eq!(default_plan.role, Role::Default);
    assert_eq!(test_plan.role, Role::Test);
    assert_ne!(default_plan.plan_hash, test_plan.plan_hash);
    assert_eq!(default_plan.image_reference, "ghcr.io/bbrowning/openshell-dev-base@sha256:42ea2d10bbab1fb0d74fe2ef1fbf8ad499efb06e723723095be109f14a1de79d");
    assert!(default_plan
        .human_readable()
        .contains("Providers: github, llm, llm-anthropic"));
    assert!(test_plan.human_readable().contains("Guest files: 6"));
}

#[test]
fn plan_is_deterministic_and_role_specific() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let first =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("first plan");
    let second =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("second plan");

    assert_eq!(first.commands, second.commands);
    assert_eq!(first.plan_hash, second.plan_hash);

    let sandbox_create = first
        .commands
        .iter()
        .find_map(|command| match command {
            PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .expect("sandbox create command");
    assert_eq!(sandbox_create, "ods-tier1-test");
}

#[test]
fn named_policy_variant_is_previewed() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");

    assert_eq!(rendered_plan.policy_variant.as_deref(), Some("tier1"));
    assert!(rendered_plan
        .human_readable()
        .contains("Policy variant: tier1"));
}

#[test]
fn plans_compare_typed_commands_and_exact_argv() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let rendered_plan = plan::render(&repository_root, &manifest, Role::Default, &host_config)
        .expect("rendered plan");

    let sandbox_create = rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            command @ PlanCommand::SandboxCreate { .. } => Some(command.clone()),
            _ => None,
        })
        .expect("sandbox create command");

    assert_eq!(
        sandbox_create.argv(),
        Some(vec![
            "openshell".to_string(),
            "sandbox".to_string(),
            "create".to_string(),
            "-o".to_string(),
            "json".to_string(),
            "--name".to_string(),
            "ods-tier1-default".to_string(),
            "--detach".to_string(),
            "--policy".to_string(),
            "policies/tier1.yaml".to_string(),
            "--from".to_string(),
            "ghcr.io/bbrowning/openshell-dev-base@sha256:42ea2d10bbab1fb0d74fe2ef1fbf8ad499efb06e723723095be109f14a1de79d".to_string(),
        ])
    );

    let make_directories = rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            command @ PlanCommand::MakeDirectories { .. } => Some(command.clone()),
            _ => None,
        })
        .expect("make directories command");
    assert_eq!(
        make_directories.argv(),
        Some(vec![
            "openshell".to_string(),
            "sandbox".to_string(),
            "exec".to_string(),
            "-n".to_string(),
            "ods-tier1-default".to_string(),
            "--".to_string(),
            "mkdir".to_string(),
            "-p".to_string(),
            "/sandbox/.config/mise".to_string(),
            "/sandbox/.local/bin".to_string(),
        ])
    );
}

#[test]
fn llm_host_is_bound_to_plan_hash_but_not_previewed() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let first_host = HostConfig::new(LLM_HOST).expect("first host");
    let second_host = HostConfig::new("other.example.internal").expect("second host");
    let first_plan =
        plan::render(&repository_root, &manifest, Role::Default, &first_host).expect("first plan");
    let second_plan = plan::render(&repository_root, &manifest, Role::Default, &second_host)
        .expect("second plan");

    assert_ne!(first_plan.plan_hash, second_plan.plan_hash);
    let preview = first_plan.human_readable();
    assert!(!preview.contains(LLM_HOST), "{preview}");
    assert!(!preview.contains("<llm-host>"), "{preview}");
    assert!(
        preview.contains("render guest environment: .llm.env -> /sandbox/.llm.env"),
        "{preview}"
    );
    let environment_upload = first_plan
        .commands
        .iter()
        .find_map(|command| match command {
            PlanCommand::UploadRenderedFile {
                sandbox,
                source,
                destination,
            } => Some(PlanCommand::UploadRenderedFile {
                sandbox: sandbox.clone(),
                source: source.clone(),
                destination: destination.clone(),
            }),
            _ => None,
        })
        .expect("environment upload");
    assert_eq!(
        environment_upload.argv(),
        Some(vec![
            "openshell".to_string(),
            "sandbox".to_string(),
            "upload".to_string(),
            "ods-tier1-default".to_string(),
            ".llm.env".to_string(),
            "/sandbox/.llm.env".to_string(),
            "--no-git-ignore".to_string(),
        ])
    );
}

#[test]
fn tracked_guest_file_uploads_use_unfiltered_exact_file_semantics() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");

    let uploads = rendered_plan
        .commands
        .iter()
        .filter_map(|command| match command {
            PlanCommand::UploadGuestFile {
                sandbox,
                source,
                destination,
            } => Some(PlanCommand::UploadGuestFile {
                sandbox: sandbox.clone(),
                source: source.clone(),
                destination: destination.clone(),
            }),
            _ => None,
        })
        .collect::<Vec<_>>();

    let expected = [
        ("guest/llm-scrubd.py", "/sandbox/.local/bin/llm-scrubd.py"),
        (
            "guest/mise/config.toml",
            "/sandbox/.config/mise/config.toml",
        ),
        ("guest/dotfiles/.bashrc", "/sandbox/.bashrc"),
        ("guest/dotfiles/.bash_profile", "/sandbox/.bash_profile"),
        ("guest/dotfiles/.tmux.conf", "/sandbox/.tmux.conf"),
    ];

    assert_eq!(uploads.len(), expected.len());
    for (upload, (source, destination)) in uploads.iter().zip(expected) {
        let argv = upload.argv().expect("guest upload argv");
        assert_eq!(
            argv,
            vec![
                "openshell".to_string(),
                "sandbox".to_string(),
                "upload".to_string(),
                "ods-tier1-test".to_string(),
                source.to_string(),
                destination.to_string(),
                "--no-git-ignore".to_string(),
            ]
        );
    }
}

#[test]
fn internal_render_commands_have_no_argv_and_external_commands_do() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");

    for command in &rendered_plan.commands {
        match command {
            PlanCommand::RenderProviderProfile { .. }
            | PlanCommand::RenderGuestEnvironment { .. } => assert_eq!(command.argv(), None),
            _ => assert!(command.argv().is_some()),
        }
    }
}

#[test]
fn host_config_is_strict_and_requires_restricted_modes() {
    let home = tempfile::tempdir().expect("temporary home");
    let config_directory = home.path().join(".config/ods");
    fs::create_dir_all(&config_directory).expect("config directory");
    fs::set_permissions(
        &config_directory,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("directory mode");
    let config_path = config_directory.join("config.yaml");
    fs::write(&config_path, host_config_text()).expect("config file");
    fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("file mode");

    let host_config = HostConfig::load(home.path()).expect("host config");
    assert_eq!(host_config.llm_host, LLM_HOST);

    fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .expect("permissive mode");
    let error = HostConfig::load(home.path()).expect_err("mode should fail");
    assert!(error.to_string().contains("mode 0600"), "{error}");
}

fn host_config_text() -> String {
    format!(
        "llm_host: {LLM_HOST}\nvm:\n  state_dir: /opt/homebrew/var/openshell/vm-driver\n  image_account: image-account\n"
    )
}

#[test]
fn vm_host_configuration_fails_closed_on_unsupported_paths_and_accounts() {
    let relative_error = HostConfig::with_vm(
        LLM_HOST,
        PathBuf::from("relative/vm-state"),
        "image-account",
    )
    .expect_err("relative state directory should fail");
    let account_error = HostConfig::with_vm(
        LLM_HOST,
        PathBuf::from("/opt/homebrew/var/openshell/vm-driver"),
        "configured-1000-1000",
    )
    .expect_err("configured account should fail");

    assert!(
        relative_error
            .to_string()
            .contains("absolute, normalized path"),
        "{relative_error}"
    );
    assert!(
        account_error.to_string().contains("image-account"),
        "{account_error}"
    );
}
