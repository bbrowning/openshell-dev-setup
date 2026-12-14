use clap::{Parser, Subcommand};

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
        Command::Status => Err("`ods status` is not implemented yet".to_string()),
        Command::T1 { command } => match command {
            Tier1Command::Plan { role } => Err(format!(
                "`ods t1 plan --role {role:?}` is not implemented yet"
            )),
        },
    }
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
        let error = Cli::try_parse_from(["ods", "t1", "create"])
            .expect_err("create command should not exist");

        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }

    #[test]
    fn unimplemented_commands_fail_closed() {
        assert!(run(Command::Status).is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Plan {
                role: Role::Default
            }
        })
        .is_err());
    }
}
