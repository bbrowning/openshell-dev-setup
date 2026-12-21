use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

use ods::{
    catalog::{DeletionPolicy, SandboxTemplate},
    execution::{ExecutionContext, ExecutionOutcome, PlanExecutor},
    manifest::{
        Architecture, Digest, GuestFile, GuestPath, Image, OpenShellCli, PlatformDigest,
        PolicyArtifact, RepoArtifact, Resources,
    },
    plan::{HostConfig, PlanCommand},
    status::{GuestChecksum, OpenShellAdapter, RealOpenShell},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";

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
fn real_executor_does_not_duplicate_the_openshell_program() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let record_path = directory.path().join("argv");
    fs::write(
        &executable,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n",
            record_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");

    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let template = fixture_template();
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let command = PlanCommand::ProfileLint {
        profile: "repo://profiles/sandbox.profile.yaml".to_string(),
        profile_hash: Digest::try_from(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        )
        .expect("digest"),
    };
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let outcome = adapter
        .execute(
            &command,
            ExecutionContext {
                repository_root: &repository_root,
                template: &template,
                host_config: &host_config,
            },
        )
        .expect("execute profile lint");

    assert_eq!(outcome, ExecutionOutcome::Completed);
    let recorded = fs::read_to_string(&record_path).expect("recorded argv");
    let expected = command.argv().expect("planned argv")[1..].join("\n");
    assert_eq!(recorded.trim_end(), expected);
}

#[test]
fn real_executor_runs_planned_commands_in_the_pinned_repository_root() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let record_path = directory.path().join("pwd");
    fs::write(
        &executable,
        format!(
            "#!/bin/sh\ntest -f providers/pinned.profile.yaml\nprintf '%s\n' \"$PWD\" > {}\n",
            record_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");

    let repository_root = directory.path().join("catalog");
    fs::create_dir_all(repository_root.join("providers")).expect("catalog root");
    fs::write(
        repository_root
            .join("providers")
            .join("pinned.profile.yaml"),
        "id: pinned\n",
    )
    .expect("pinned provider profile");

    let template = fixture_template();
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    let command = PlanCommand::ProfileLint {
        profile: "providers/pinned.profile.yaml".to_string(),
        profile_hash: Digest::try_from(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        )
        .expect("digest"),
    };
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let outcome = adapter
        .execute(
            &command,
            ExecutionContext {
                repository_root: &repository_root,
                template: &template,
                host_config: &host_config,
            },
        )
        .expect("execute profile lint");

    assert_eq!(outcome, ExecutionOutcome::Completed);
    let recorded = fs::read_to_string(&record_path).expect("recorded working directory");
    assert_eq!(
        recorded.trim_end(),
        repository_root.to_str().expect("utf-8 root")
    );
}

#[test]
fn real_adapter_reads_base_and_effective_policy_payloads() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    fs::write(
        &executable,
        r#"#!/bin/sh
case " $* " in
  *" --base "*)
    printf '%s\n' '{"active_version":1,"policy":{"network_policies":{},"version":1}}'
    ;;
  *" --full "*)
    printf '%s\n' '{"active_version":1,"policy":{"network_policies":{"provider":{}},"version":1}}'
    ;;
  *)
    printf '%s\n' 'metadata only' >&2
    exit 2
    ;;
esac
"#,
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let base_policy = adapter.read_base_policy("ods-test").expect("base policy");
    let effective_policy = adapter
        .read_effective_policy("ods-test")
        .expect("effective policy");

    assert_eq!(
        base_policy,
        "network_policies: {}\nversion: 1\n".to_string()
    );
    assert_eq!(
        effective_policy,
        "network_policies:\n  provider: {}\nversion: 1\n".to_string()
    );
}

#[test]
fn real_adapter_translates_the_exact_id_to_the_unique_physical_name() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let command_path = directory.path().join("commands");
    fs::write(
        &executable,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$@" >> {}
case "$*" in
  "sandbox list -o json --page-size 100 --workspace default --color never")
    printf '%s\n' '{{"sandboxes":[{{"id":"00000000-0000-0000-0000-000000000001","name":"vm-physical","workspace":"default","phase":"Ready"}}],"next_page_token":""}}'
    ;;
  *"/bin/sh -c"*)
    printf '%s  %s\0' 0000000000000000000000000000000000000000000000000000000000000000 /sandbox/user.txt
    ;;
  *"find"*)
    printf '%s\0%s\0%s\0%s\0%s\0%s\0\0' d 4096 755 2 64768 /sandbox
    ;;
  *"sha256sum"*)
    printf '%s  %s\0' 0000000000000000000000000000000000000000000000000000000000000000 /sandbox/user.txt
    ;;
  *)
    exit 2
    ;;
esac
"#,
            command_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let metadata = adapter
        .read_guest_inventory_metadata("00000000-0000-0000-0000-000000000001")
        .expect("inventory metadata");
    let path = GuestPath::try_from("/sandbox/user.txt".to_string()).expect("guest path");
    let checksums = adapter
        .read_guest_file_checksums("00000000-0000-0000-0000-000000000001", &[path], &[])
        .expect("guest checksums");

    assert_eq!(metadata.len(), 1);
    assert_eq!(metadata[0].path, "/sandbox");
    assert_eq!(
        checksums,
        vec![GuestChecksum {
            path: "/sandbox/user.txt".to_string(),
            sha256: ods::manifest::Digest::try_from(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            )
            .expect("digest"),
        }]
    );
    let commands = fs::read_to_string(command_path).expect("recorded commands");
    let command_lines = commands.lines().collect::<Vec<_>>();
    assert!(!command_lines.contains(&"00000000-0000-0000-0000-000000000001"));
    for (index, line) in command_lines.iter().enumerate() {
        if *line == "vm-physical" {
            assert_eq!(command_lines[index - 1], "-n");
            assert_eq!(command_lines[index + 1], "--no-tty");
            assert_eq!(command_lines[index + 2], "--no-login-shell");
            assert_eq!(command_lines[index + 3], "--");
        }
    }
    assert!(
        command_lines
            .windows(2)
            .any(|window| window == ["sandbox", "list"]),
        "{commands}"
    );
    assert!(
        !command_lines
            .windows(3)
            .any(|window| window == ["sandbox", "provider", "list"]),
        "{commands}"
    );
    assert_eq!(
        command_lines
            .iter()
            .filter(|line| **line == "/bin/sh")
            .count(),
        1,
        "{commands}"
    );
}

#[test]
fn real_adapter_uses_one_guest_stream_for_large_checksum_sets() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let command_path = directory.path().join("commands");
    let paths = (0..5_000)
        .map(|index| GuestPath::try_from(format!("/sandbox/file-{index}")).expect("guest path"))
        .collect::<Vec<_>>();
    fs::write(
        &executable,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$@" >> {}
case "$*" in
  "sandbox list -o json --page-size 100 --workspace default --color never")
    printf '%s\n' '{{"sandboxes":[{{"id":"00000000-0000-0000-0000-000000000001","name":"sandbox","workspace":"default","phase":"Ready"}}],"next_page_token":""}}'
    ;;
  *"sha256sum"*)
    printf '%s  %s\0' 0000000000000000000000000000000000000000000000000000000000000000 /sandbox/file-0
    ;;
  *)
    exit 2
    ;;
esac
"#,
            command_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let checksums = adapter
        .read_guest_file_checksums("00000000-0000-0000-0000-000000000001", &paths, &[])
        .expect("guest checksums");

    assert_eq!(checksums.len(), 1);
    let commands = fs::read_to_string(command_path).expect("recorded commands");
    let command_lines = commands.lines().collect::<Vec<_>>();
    assert_eq!(
        command_lines
            .iter()
            .filter(|line| **line == "/bin/sh")
            .count(),
        1,
        "{commands}"
    );
}

#[test]
fn real_adapter_accepts_the_observed_mac_inventory_size() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let inventory_path = directory.path().join("inventory");
    let mut inventory = String::with_capacity(22 * 1024 * 1024);
    for index in 0..166_956 {
        inventory.push_str(&inventory_record([
            "d",
            "4096",
            "755",
            "2",
            "64768",
            &format!("/sandbox/{index}"),
        ]));
    }
    fs::write(&inventory_path, inventory).expect("inventory fixture");
    fs::write(
        &executable,
        format!(
            r#"#!/bin/sh
case "$*" in
  "sandbox list -o json --page-size 100 --workspace default --color never")
    printf '%s\n' '{{"sandboxes":[{{"id":"00000000-0000-0000-0000-000000000001","name":"sandbox","workspace":"default","phase":"Ready"}}],"next_page_token":""}}'
    ;;
  *"find"*)
    cat {}
    ;;
  *)
    exit 2
    ;;
esac
"#,
            inventory_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let metadata = adapter
        .read_guest_inventory_metadata("00000000-0000-0000-0000-000000000001")
        .expect("real-sized inventory");

    assert_eq!(metadata.len(), 166_956);
    assert_eq!(metadata[0].path, "/sandbox/0");
    assert_eq!(metadata.last().unwrap().path, "/sandbox/166955");
}

#[test]
fn real_adapter_reports_inventory_record_count_for_malformed_output() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    fs::write(
        &executable,
        r#"#!/bin/sh
case "$*" in
  "sandbox list -o json --page-size 100 --workspace default --color never")
    printf '%s\n' '{"sandboxes":[{"id":"00000000-0000-0000-0000-000000000001","name":"sandbox","workspace":"default","phase":"Ready"}],"next_page_token":""}'
    ;;
  *"find"*)
    printf '%s\0%s\0%s\0%s\0%s\0%s\0' d 4096 755 2 64768 /sandbox
    ;;
  *)
    exit 2
    ;;
esac
"#,
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let error = adapter
        .read_guest_inventory_metadata("00000000-0000-0000-0000-000000000001")
        .expect_err("malformed inventory output");

    assert!(
        error
            .to_string()
            .contains("guest inventory metadata has an invalid record count: 6 fields (remainder 6), output length 28 bytes"),
        "{error}"
    );
}

#[test]
fn real_adapter_reports_the_seven_field_inventory_capacity() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let inventory_path = directory.path().join("inventory");
    let mut inventory = String::with_capacity(4 * 1024 * 1024);
    for _ in 0..250_001 {
        inventory.push_str(&inventory_record(["f", "0", "0", "1", "0", "/s"]));
    }
    fs::write(&inventory_path, inventory).expect("inventory fixture");
    fs::write(
        &executable,
        format!(
            r#"#!/bin/sh
case "$*" in
  "sandbox list -o json --page-size 100 --workspace default --color never")
    printf '%s\n' '{{"sandboxes":[{{"id":"00000000-0000-0000-0000-000000000001","name":"sandbox","workspace":"default","phase":"Ready"}}],"next_page_token":""}}'
    ;;
  *"find"*)
    cat {}
    ;;
  *)
    exit 2
    ;;
esac
"#,
            inventory_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let error = adapter
        .read_guest_inventory_metadata("00000000-0000-0000-0000-000000000001")
        .expect_err("inventory capacity should fail");

    assert!(
        error
            .to_string()
            .contains("guest inventory metadata exceeds 250000 entries: 250001 entries"),
        "{error}"
    );
}

#[test]
fn real_adapter_fails_closed_when_the_exact_id_has_an_ambiguous_name() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    let command_path = directory.path().join("commands");
    fs::write(
        &executable,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$@" >> {}
case "$*" in
  "sandbox list -o json --page-size 100 --workspace default --color never")
    printf '%s\n' '{{"sandboxes":[{{"id":"00000000-0000-0000-0000-000000000001","name":"sandbox","workspace":"default","phase":"Ready"}},{{"id":"other-instance","name":"sandbox","workspace":"default","phase":"Ready"}}],"next_page_token":""}}'
    ;;
  *)
    exit 2
    ;;
esac
"#,
            command_path.display()
        ),
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());

    let error = adapter
        .read_guest_inventory_metadata("00000000-0000-0000-0000-000000000001")
        .expect_err("duplicate physical names must fail closed");

    assert!(
        error.to_string().contains("duplicate sandbox name"),
        "{error}"
    );
    let commands = fs::read_to_string(command_path).expect("recorded commands");
    assert!(!commands.contains("sandbox exec"), "{commands}");
}

#[test]
fn real_adapter_preserves_openshell_stderr_when_a_command_fails() {
    let directory = tempfile::tempdir().expect("temporary executable directory");
    let executable = directory.path().join("openshell");
    fs::write(
        &executable,
        "#!/bin/sh\nprintf '%s\\n' 'sandbox not found' >&2\nexit 7\n",
    )
    .expect("fixture executable");
    fs::set_permissions(&executable, PermissionsExt::from_mode(0o755))
        .expect("fixture executable mode");
    let adapter = RealOpenShell::new(executable.to_string_lossy().into_owned());
    let path = GuestPath::try_from("/sandbox/file".to_string()).expect("guest path");

    let error = adapter
        .read_guest_file_hash("sandbox", &path)
        .expect_err("failed command");

    assert!(
        error
            .to_string()
            .contains("failed with status 7: sandbox not found"),
        "{error}"
    );
}

fn inventory_record(fields: [&str; 6]) -> String {
    let mut record = String::new();
    for field in fields {
        record.push_str(field);
        record.push('\0');
    }
    record.push('\0');
    record
}
fn digest(fill: char) -> Digest {
    Digest::try_from(format!("sha256:{}", fill.to_string().repeat(64))).expect("digest")
}

fn artifact(path: &str) -> RepoArtifact {
    RepoArtifact::try_from(format!("repo://{path}")).expect("repo artifact")
}

fn fixture_template() -> SandboxTemplate {
    let adapter_file = GuestFile {
        source: artifact("guest/adapter.py"),
        destination: GuestPath::try_from("/sandbox/.local/bin/adapter.py".to_string())
            .expect("guest path"),
        hash: digest('c'),
        mode: ods::manifest::FileMode::try_from("0755".to_string()).expect("file mode"),
    };
    SandboxTemplate {
        name: "alpha".to_string(),
        gateway_name_prefix: "ods-alpha".to_string(),
        deletion_policy: DeletionPolicy::Managed,
        openshell_cli: OpenShellCli {
            version: "0.1.11".to_string(),
        },
        image: Image {
            registry: "ghcr.io".to_string(),
            repository: "example/dev-base".to_string(),
            index_digest: digest('a'),
            platform_digests: vec![PlatformDigest {
                architecture: Architecture::Amd64,
                digest: digest('b'),
            }],
        },
        resources: Resources {
            vcpus: 4,
            memory_mib: 8192,
            overlay_disk_mib: 65536,
        },
        base_policy: PolicyArtifact {
            source: artifact("policies/base.yaml"),
            semantic_hash: digest('d'),
        },
        guest_adapter: adapter_file,
        guest_files: Vec::new(),
        guest_environment: None,
        host_substitutions: Vec::new(),
        policy: PolicyArtifact {
            source: artifact("policies/alpha.yaml"),
            semantic_hash: digest('e'),
        },
        providers: Vec::new(),
    }
}
