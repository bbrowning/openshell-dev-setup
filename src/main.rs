use clap::{Parser, Subcommand};
use ods::{
    manifest::{Manifest, Role as ManifestRole},
    plan, status,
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
        },
    }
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
    fn mutating_tier1_commands_are_not_available() {
        let create_error = Cli::try_parse_from(["ods", "t1", "create"])
            .expect_err("create command should not exist");
        let resume_error = Cli::try_parse_from(["ods", "t1", "resume"])
            .expect_err("resume command should not exist");

        assert_eq!(
            create_error.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        );
        assert_eq!(
            resume_error.kind(),
            clap::error::ErrorKind::InvalidSubcommand
        );
    }

    #[test]
    fn commands_fail_closed_without_required_host_input() {
        assert!(run(Command::Status).is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Plan {
                role: Role::Default
            }
        })
        .is_err());
    }
}
