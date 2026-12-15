use clap::{Parser, Subcommand};
use ods::{
    lifecycle,
    manifest::{Manifest, Role as ManifestRole},
    plan, status, verify,
};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "ods",
    version,
    about = "Host-side OpenShell provisioning manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show sandbox and provider status
    Status,
    /// Tier1 lifecycle commands
    T1 {
        #[command(subcommand)]
        command: Tier1Command,
    },
}

#[derive(Debug, Subcommand)]
enum Tier1Command {
    /// Render the typed tier1 command plan
    Plan {
        /// Logical sandbox role
        #[arg(long, value_enum, default_value_t = Role::Default)]
        role: Role,
    },
    /// Create a tier1 sandbox
    Create {
        /// Logical sandbox role
        #[arg(long, value_enum)]
        role: Role,
    },
    /// Resume an incomplete tier1 creation
    Resume {
        /// Logical sandbox role
        #[arg(long, value_enum)]
        role: Role,
    },
    /// Verify a tier1 sandbox
    Verify {
        /// Logical sandbox role
        #[arg(long, value_enum)]
        role: Role,
    },
    /// Delete an exact managed tier1 test sandbox
    Delete {
        /// Logical sandbox role
        #[arg(long, value_enum)]
        role: Role,
        /// Exact gateway sandbox instance ID
        #[arg(long)]
        instance: String,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum, PartialEq, Eq)]
enum Role {
    Default,
    Test,
}

fn main() {
    let cli = Cli::parse();

    if let Err(message) = run(cli.command) {
        eprintln!("error: {message}");
        std::process::exit(1);
    }
}

fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Status => run_status().map(|output| print!("{output}")),
        Command::T1 { command } => match command {
            Tier1Command::Plan { role } => render_plan(role).map(|output| print!("{output}")),
            Tier1Command::Create { role } => run_create(role).map(|output| print!("{output}")),
            Tier1Command::Resume { role } => run_resume(role).map(|output| print!("{output}")),
            Tier1Command::Verify { role } => run_verify(role).map(|output| print!("{output}")),
            Tier1Command::Delete { role, instance } => {
                run_delete(role, &instance).map(|output| print!("{output}"))
            }
        },
    }
}

fn run_create(role: Role) -> Result<String, String> {
    ensure_test_role(role)?;
    let (repository_root, manifest, home, host_config) = mutation_context()?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let summary = lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        &home,
        &adapter,
        &adapter,
    )
    .map_err(|error| error.to_string())?;

    Ok(format!(
        "Tier1 test create reached the verifying phase.\nInstance ID: {}\nPlan hash: {}\nNext: ods t1 verify --role test\n",
        summary.instance_id, summary.plan_hash
    ))
}

fn run_resume(role: Role) -> Result<String, String> {
    ensure_test_role(role)?;
    let (repository_root, manifest, home, host_config) = mutation_context()?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let summary = lifecycle::resume(
        &repository_root,
        &manifest,
        &host_config,
        &home,
        &adapter,
        &adapter,
    )
    .map_err(|error| error.to_string())?;

    Ok(format!(
        "Tier1 test resume reached the verifying phase.\nInstance ID: {}\nPlan hash: {}\nNext: ods t1 verify --role test\n",
        summary.instance_id, summary.plan_hash
    ))
}

fn run_verify(role: Role) -> Result<String, String> {
    ensure_test_role(role)?;
    let (repository_root, manifest, home, host_config) = mutation_context()?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let report = verify::run(&repository_root, &manifest, &host_config, &home, &adapter)
        .map_err(|error| error.to_string())?;
    let output = report.human_readable();

    if report.status != verify::VerificationStatus::Healthy {
        return Err(output);
    }

    Ok(output)
}

fn run_delete(role: Role, instance_id: &str) -> Result<String, String> {
    ensure_test_role(role)?;
    let (repository_root, manifest, home, host_config) = mutation_context()?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let lifecycle_role = match role {
        Role::Default => ManifestRole::Default,
        Role::Test => ManifestRole::Test,
    };
    let target = lifecycle::DeletionTarget {
        role: lifecycle_role,
        instance_id: instance_id.to_string(),
    };
    let summary = lifecycle::delete(
        &repository_root,
        &manifest,
        &host_config,
        &home,
        target,
        &adapter,
        &adapter,
    )
    .map_err(|error| error.to_string())?;

    Ok(format!(
        "Tier1 test deletion complete.\nInstance ID: {}\nPhysical name: {}\nCreation plan hash: {}\nDeletion plan hash: {}\n",
        summary.instance_id,
        summary.physical_name,
        summary.creation_plan_hash,
        summary.deletion_plan_hash
    ))
}

fn ensure_test_role(role: Role) -> Result<(), String> {
    if role == Role::Test {
        Ok(())
    } else {
        Err("M2.3 supports only --role test".to_string())
    }
}

fn mutation_context() -> Result<(PathBuf, Manifest, PathBuf, plan::HostConfig), String> {
    let repository_root = find_repository_root()?;
    let manifest = Manifest::load(&repository_root).map_err(|error| error.to_string())?;
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|error| error.to_string())?;

    Ok((repository_root, manifest, home, host_config))
}

fn run_status() -> Result<String, String> {
    let repository_root = find_repository_root()?;
    let manifest = Manifest::load(&repository_root).map_err(|error| error.to_string())?;
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|error| error.to_string())?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let report =
        status::run_with_manifest(&repository_root, &manifest, &host_config, &home, &adapter)
            .map_err(|error| error.to_string())?;
    let output = report.human_readable();

    if !report.ok {
        return Err(output);
    }

    Ok(output)
}

fn render_plan(role: Role) -> Result<String, String> {
    let repository_root = find_repository_root()?;
    let manifest = Manifest::load(&repository_root).map_err(|error| error.to_string())?;
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|error| error.to_string())?;
    let rendered_plan = plan::render(
        &repository_root,
        &manifest,
        match role {
            Role::Default => ManifestRole::Default,
            Role::Test => ManifestRole::Test,
        },
        &host_config,
    )
    .map_err(|error| error.to_string())?;

    Ok(rendered_plan.human_readable())
}

fn find_repository_root() -> Result<PathBuf, String> {
    let mut directory = std::env::current_dir().map_err(|error| error.to_string())?;

    loop {
        if directory.join("ods.lock.yaml").is_file() {
            return Ok(directory);
        }

        if !directory.pop() {
            return Err("could not find ods.lock.yaml in any parent directory".to_string());
        }
    }
}

fn home_directory() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn status_parses() {
        let cli = Cli::try_parse_from(["ods", "status"]).expect("status command should parse");

        assert!(matches!(cli.command, Command::Status));
    }

    #[test]
    fn plan_defaults_to_default_role() {
        let cli = Cli::try_parse_from(["ods", "t1", "plan"]).expect("plan command should parse");
        let Command::T1 {
            command: Tier1Command::Plan { role },
        } = cli.command
        else {
            panic!("expected tier1 plan command");
        };

        assert_eq!(role, Role::Default);
    }

    #[test]
    fn plan_accepts_test_role() {
        let cli = Cli::try_parse_from(["ods", "t1", "plan", "--role", "test"])
            .expect("test role should parse");
        let Command::T1 {
            command: Tier1Command::Plan { role },
        } = cli.command
        else {
            panic!("expected tier1 plan command");
        };

        assert_eq!(role, Role::Test);
    }

    #[test]
    fn create_and_resume_require_a_test_role() {
        let create_error =
            Cli::try_parse_from(["ods", "t1", "create"]).expect_err("create role is required");
        let resume_error =
            Cli::try_parse_from(["ods", "t1", "resume"]).expect_err("resume role is required");
        let delete_error =
            Cli::try_parse_from(["ods", "t1", "delete"]).expect_err("delete role is required");

        assert_eq!(
            create_error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            resume_error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            delete_error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );

        assert!(ensure_test_role(Role::Default).is_err());
        assert!(ensure_test_role(Role::Test).is_ok());
    }

    #[test]
    fn create_and_resume_parse_the_test_role() {
        for command in ["create", "resume", "verify"] {
            let cli = Cli::try_parse_from(["ods", "t1", command, "--role", "test"])
                .unwrap_or_else(|error| panic!("{command} should parse: {error}"));
            let Command::T1 {
                command: parsed_command,
            } = cli.command
            else {
                panic!("expected tier1 command");
            };

            let role = match parsed_command {
                Tier1Command::Create { role }
                | Tier1Command::Resume { role }
                | Tier1Command::Verify { role } => role,
                _ => panic!("expected {command} command"),
            };
            assert_eq!(role, Role::Test);
        }
    }

    #[test]
    fn delete_parses_the_exact_instance_id() {
        let cli = Cli::try_parse_from([
            "ods",
            "t1",
            "delete",
            "--role",
            "test",
            "--instance",
            "exact-instance-id",
        ])
        .expect("delete command should parse");
        let Command::T1 {
            command: Tier1Command::Delete { role, instance },
        } = cli.command
        else {
            panic!("expected tier1 delete command");
        };

        assert_eq!(role, Role::Test);
        assert_eq!(instance, "exact-instance-id");
    }

    #[test]
    fn delete_has_no_all_selector() {
        let error = Cli::try_parse_from(["ods", "t1", "delete", "--role", "test", "--all"])
            .expect_err("--all must not exist");

        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn commands_fail_closed_without_required_host_input() {
        assert!(run(Command::Status).is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Create {
                role: Role::Default
            }
        })
        .is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Verify {
                role: Role::Default
            }
        })
        .is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Delete {
                role: Role::Default,
                instance: "exact-instance-id".to_string(),
            }
        })
        .is_err());
    }
}
