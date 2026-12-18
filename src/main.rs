use clap::{Parser, Subcommand};
use ods::{
    catalog, execution,
    host_state::HostStateError,
    manifest::{Digest, Manifest, ManifestError},
    migrate, migration, plan, profile, sandbox,
    sandbox::SandboxError,
    ssh_config, status, tier1,
    tier1::Tier1Error,
};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "ods",
    version,
    about = "Host-side OpenShell provisioning manager"
)]
struct Cli {
    /// Installed profile alias
    #[arg(
        long,
        global = true,
        env = "ODS_PROFILE",
        conflicts_with = "profile_path"
    )]
    profile: Option<String>,

    /// Development profile directory
    #[arg(long, global = true, value_name = "DIRECTORY")]
    profile_path: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Profile management commands
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
    /// Catalog management commands
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
    /// Show sandbox and provider status
    Status,
    /// Sandbox lifecycle commands
    Sandbox {
        #[command(subcommand)]
        command: SandboxCommand,
    },
    /// Tier1 lifecycle commands
    T1 {
        #[command(subcommand)]
        command: Tier1Command,
    },
    /// One-time host migration from schema-v2 tier1 state to the
    /// schema-v3 catalog/sandbox model
    Migrate {
        /// Checkout of the pre-migration profile (schema-v2 manifest, or a
        /// schema-v1 manifest that rolls up to one)
        #[arg(long, value_name = "DIRECTORY")]
        from_profile_path: PathBuf,
        /// Template in the old profile that the managed records pin
        #[arg(long, value_name = "NAME")]
        from_template: String,
        /// Alias of the installed catalog supplying the target template
        /// (see 'ods catalog list')
        #[arg(long, value_name = "ALIAS")]
        catalog: String,
        /// Template in the catalog the old template maps onto
        #[arg(long, value_name = "NAME")]
        to_template: String,
        /// Verify everything and print the plan without changing anything
        #[arg(long, conflicts_with = "execute")]
        dry_run: bool,
        /// Perform the migration, backing up host state first
        #[arg(long, conflicts_with = "dry_run")]
        execute: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    /// Install a complete profile from an HTTPS Git source
    Install {
        /// HTTPS Git repository URL
        git_url: String,
        /// Tag or branch that resolves to an exact commit
        #[arg(long)]
        git_ref: String,
        /// Profile directory inside the repository
        #[arg(long)]
        path: Option<String>,
        /// Friendly profile alias
        #[arg(long)]
        alias: String,
    },
    /// List installed profiles
    List,
    /// Validate a profile
    Validate {
        /// Optional development profile directory
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum CatalogCommand {
    /// Install a catalog from an HTTPS Git source
    Install {
        /// HTTPS Git repository URL
        git_url: String,
        /// Git ref (tag, branch, or commit SHA) that resolves to an exact commit
        #[arg(long)]
        git_ref: String,
        /// Catalog directory inside the repository
        #[arg(long)]
        path: Option<String>,
        /// Friendly catalog alias
        #[arg(long)]
        alias: String,
    },
    /// List installed catalogs
    List,
    /// Validate a catalog
    Validate {
        /// Optional catalog directory (defaults to the current directory)
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum Tier1Command {
    /// List managed and foreign tier1 sandboxes
    List {
        /// List only ODS-managed tier1 sandboxes
        #[arg(long, conflicts_with = "foreign")]
        managed: bool,
        /// List only foreign tier1 sandboxes
        #[arg(long)]
        foreign: bool,
    },
    /// Show one ODS-managed tier1 sandbox
    Show {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
    },
    /// Create a tier1 sandbox
    Create {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
        /// Optional immutable gateway physical name
        #[arg(long)]
        gateway_name: Option<String>,
    },
    /// Rename one managed tier1 sandbox
    Rename {
        /// Exact current logical sandbox name
        #[arg(long)]
        name: String,
        /// New logical sandbox name
        #[arg(long)]
        to: String,
    },
    /// Verify a tier1 sandbox
    Verify {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
    },
    /// Explicitly reconcile tier1 policy and pinned guest files
    Reconcile {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
    },
    /// Delete an exact managed tier1 sandbox and its state record
    Delete {
        /// Exact current logical sandbox name
        #[arg(long)]
        name: String,
        /// Exact gateway sandbox instance ID
        #[arg(long)]
        instance: String,
        /// Retire a stale managed record whose gateway sandbox is already gone
        #[arg(long)]
        retire_stale_record: bool,
    },
    /// Create and verify a target-independent tier1 source backup
    Backup {
        /// Exact ODS-managed logical sandbox name
        #[arg(long)]
        name: Option<String>,
        /// Exact foreign gateway sandbox instance ID
        #[arg(long)]
        instance: Option<String>,
    },
    /// Review a source backup and exact managed restore target
    Preflight {
        /// Exact source backup ID
        #[arg(long)]
        backup: String,
        /// Exact managed logical sandbox name
        #[arg(long)]
        target_name: String,
    },
    /// Restore a source backup into the exact managed restore target
    Restore {
        /// Exact source backup ID
        #[arg(long)]
        backup: String,
        /// Exact managed logical sandbox name
        #[arg(long)]
        target_name: String,
        /// Operator-accepted plan hash from 'ods t1 preflight'
        #[arg(long)]
        plan_hash: String,
    },
    /// Print the managed ssh config block, or refresh the managed fragment
    SshConfig {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
        /// Regenerate ~/.config/ods/ssh_config from host state
        #[arg(long)]
        write: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SandboxCommand {
    /// List managed and foreign sandboxes
    List {
        /// List only ODS-managed sandboxes
        #[arg(long, conflicts_with = "foreign")]
        managed: bool,
        /// List only foreign sandboxes
        #[arg(long)]
        foreign: bool,
    },
    /// Show one ODS-managed sandbox
    Show {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
    },
    /// Create a sandbox from an installed catalog template
    Create {
        /// Alias of the installed catalog to create from
        #[arg(long)]
        catalog: String,
        /// Name of the template inside the catalog
        #[arg(long)]
        template: String,
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
        /// Optional immutable gateway physical name
        #[arg(long)]
        gateway_name: Option<String>,
    },
    /// Rename one managed sandbox
    Rename {
        /// Exact current logical sandbox name
        #[arg(long)]
        name: String,
        /// New logical sandbox name
        #[arg(long)]
        to: String,
    },
    /// Verify a sandbox
    Verify {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
    },
    /// Explicitly reconcile sandbox policy and pinned guest files
    Reconcile {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
    },
    /// Delete an exact managed sandbox and its state record
    Delete {
        /// Exact current logical sandbox name
        #[arg(long)]
        name: String,
        /// Exact gateway sandbox instance ID
        #[arg(long)]
        instance: String,
        /// Retire a stale managed record whose gateway sandbox is already gone
        #[arg(long)]
        retire_stale_record: bool,
    },
    /// Create and verify a target-independent source backup
    Backup {
        /// Exact ODS-managed logical sandbox name
        #[arg(long)]
        name: Option<String>,
        /// Exact foreign gateway sandbox instance ID
        #[arg(long)]
        instance: Option<String>,
    },
    /// Review a source backup against the exact managed restore target
    Preflight {
        /// Exact backup ID from 'ods sandbox backup'
        #[arg(long)]
        backup: String,
        /// Exact managed logical sandbox name to restore into
        #[arg(long)]
        target_name: String,
    },
    /// Restore a source backup into the exact managed restore target
    Restore {
        /// Exact backup ID from 'ods sandbox backup'
        #[arg(long)]
        backup: String,
        /// Exact managed logical sandbox name to restore into
        #[arg(long)]
        target_name: String,
        /// Operator-accepted plan hash from 'ods sandbox preflight'
        #[arg(long)]
        plan_hash: String,
    },
    /// Print the managed ssh config block, or refresh the managed fragment
    SshConfig {
        /// Exact logical sandbox name
        #[arg(long)]
        name: String,
        /// Regenerate ~/.config/ods/ssh_config from host state
        #[arg(long)]
        write: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    if let Err(message) = run(cli) {
        if message.starts_with("ods tier1 verify\n")
            || message.starts_with("ods tier1 restore\n")
            || message.starts_with("ods sandbox verify\n")
            || message.starts_with("ods sandbox restore\n")
        {
            eprint!("{message}");
            std::process::exit(1);
        }
        eprintln!("error: {message}");
        std::process::exit(1);
    }
}

struct ProfileSelection {
    profile: Option<String>,
    profile_path: Option<PathBuf>,
}

fn profile_selection_error(
    selection: &ProfileSelection,
    home: &std::path::Path,
    _error: profile::ProfileError,
) -> String {
    let requested = if let Some(path) = &selection.profile_path {
        format!("--profile-path {}", path.display())
    } else if let Some(alias) = &selection.profile {
        format!("--profile {alias}")
    } else {
        "no --profile, --profile-path, or ODS_PROFILE".to_string()
    };
    let reason = if selection.profile_path.is_none() && selection.profile.is_none() {
        "no profile selected".to_string()
    } else {
        "the selected profile could not be loaded or validated".to_string()
    };
    let fix = if selection.profile_path.is_none() && selection.profile.is_none() {
        "set ODS_PROFILE or pass --profile <alias> for installed work; use --profile-path <directory> only for a development profile".to_string()
    } else if selection.profile_path.is_some() {
        format!(
            "run 'ods profile validate {}' and fix the development profile",
            selection
                .profile_path
                .as_ref()
                .expect("checked profile path")
                .display()
        )
    } else {
        "run 'ods profile list' and pass --profile <alias>".to_string()
    };
    let path = selection
        .profile_path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| home.join(".config/ods/profiles.yaml").display().to_string());

    format!(
        "Failed to select an ODS profile.\nRequested: {requested}\nPath: {path}\nReason: {reason}\nFix: {fix}\n"
    )
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "/_.-@:+".contains(ch))
    {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn profile_selection_args(selection: &ProfileSelection) -> String {
    if let Some(path) = &selection.profile_path {
        format!(
            " --profile-path {}",
            shell_quote(&path.display().to_string())
        )
    } else if let Some(alias) = &selection.profile {
        format!(" --profile {}", shell_quote(alias))
    } else {
        String::new()
    }
}

fn host_config_error(home: &std::path::Path) -> String {
    let path = home.join(".config/ods/config.yaml");
    format!(
        "Failed to load the ODS host configuration.\nPath: {}\nReason: the configuration is missing, unreadable, or invalid.\nFix: create the file with directory mode 0700 and file mode 0600, then rerun the command.\n",
        path.display()
    )
}

fn profile_failure(
    operation: &str,
    path: &std::path::Path,
    error: profile::ProfileError,
) -> String {
    let reason = match &error {
        profile::ProfileError::Io(_) => {
            "an I/O operation failed while reading, installing, or saving the profile".to_string()
        }
        profile::ProfileError::Store(_) => {
            "profiles.yaml is missing, unreadable, or invalid".to_string()
        }
        profile::ProfileError::Manifest(ManifestError::Yaml(_)) => {
            "the profile manifest is not valid YAML".to_string()
        }
        profile::ProfileError::Manifest(ManifestError::Json(_)) => {
            "the profile manifest data is not valid JSON".to_string()
        }
        profile::ProfileError::Manifest(ManifestError::Io(_)) => {
            "the profile manifest could not be read".to_string()
        }
        error => error.to_string(),
    };
    let fix = match &error {
        profile::ProfileError::Store(_) => {
            "fix profiles.yaml and rerun 'ods profile list'".to_string()
        }
        profile::ProfileError::Git { .. } => {
            "correct --git-url or --git-ref and rerun 'ods profile install'".to_string()
        }
        _ => format!(
            "run 'ods profile validate {}' and fix the reported profile issue",
            path.display()
        ),
    };

    format!(
        "Failed to {operation}.\nPath: {}\nReason: {reason}\nFix: {fix}\n",
        path.display()
    )
}

fn catalog_failure(
    operation: &str,
    path: &std::path::Path,
    error: catalog::CatalogError,
) -> String {
    let reason = match &error {
        catalog::CatalogError::Io(_) => {
            "an I/O operation failed while reading, installing, or saving the catalog".to_string()
        }
        catalog::CatalogError::Yaml(_) => {
            "the catalog YAML is missing, unreadable, or invalid".to_string()
        }
        catalog::CatalogError::Json(_) => "the catalog manifest data is not valid JSON".to_string(),
        catalog::CatalogError::Manifest(_) => {
            "the catalog manifest could not be read or validated".to_string()
        }
        error => error.to_string(),
    };
    let fix = match &error {
        catalog::CatalogError::Git { .. } => {
            "correct --git-url or --git-ref and rerun 'ods catalog install'".to_string()
        }
        catalog::CatalogError::Yaml(_) | catalog::CatalogError::Io(_)
            if path.ends_with("catalogs.yaml") =>
        {
            "fix the reported issue in catalogs.yaml (back it up first) and rerun the command"
                .to_string()
        }
        _ if operation == "validate the catalog" => format!(
            "fix the reported issue in the catalog at {} and rerun 'ods catalog validate {}'",
            path.display(),
            path.display()
        ),
        _ => "fix the reported issue; if an installed catalog no longer matches its recorded catalog digest, reinstall it with 'ods catalog install <git-url> --git-ref <ref> --alias <alias>'".to_string(),
    };

    format!(
        "Failed to {operation}.\nPath: {}\nReason: {reason}\nFix: {fix}\n",
        path.display()
    )
}

fn home_directory_error() -> String {
    "Failed to locate the user home directory.\nReason: HOME is not set.\nFix: set HOME to the user's home directory and rerun the command.\n".to_string()
}

fn tier1_failure(
    operation: &str,
    repository_root: &std::path::Path,
    home: &std::path::Path,
    error: Tier1Error,
) -> String {
    let state_path = home.join(".local/state/ods/state.yaml");
    let reason = match &error {
        Tier1Error::NameNotFound { name } => {
            format!("no managed tier1 sandbox has logical name '{name}'")
        }
        Tier1Error::NameAmbiguous { name } => {
            format!("more than one managed tier1 sandbox has logical name '{name}'")
        }
        Tier1Error::HostState(HostStateError::Yaml(_)) => {
            "the tier1 state file is not valid YAML".to_string()
        }
        Tier1Error::HostState(HostStateError::Json(_)) => {
            "the tier1 state data is not valid JSON".to_string()
        }
        Tier1Error::Status(status::StatusError::Manifest(_)) => {
            "the tier1 template manifest is invalid".to_string()
        }
        Tier1Error::Status(status::StatusError::Plan(_)) => {
            "the tier1 creation plan is invalid".to_string()
        }
        Tier1Error::Status(status::StatusError::HostState(HostStateError::Yaml(_))) => {
            "the tier1 state file is not valid YAML".to_string()
        }
        Tier1Error::Status(status::StatusError::HostState(HostStateError::Json(_))) => {
            "the tier1 state data is not valid JSON".to_string()
        }
        Tier1Error::Execution(execution::ExecutionError::Plan(_)) => {
            "the tier1 execution plan is invalid".to_string()
        }
        Tier1Error::Execution(execution::ExecutionError::Json(_)) => {
            "the tier1 execution data is not valid JSON".to_string()
        }
        Tier1Error::Yaml(_) => "the tier1 template manifest is not valid YAML".to_string(),
        Tier1Error::Json(_) => "the tier1 template or plan data is not valid JSON".to_string(),
        Tier1Error::Toml(_) => "the tier1 pinned mise configuration is not valid TOML".to_string(),
        Tier1Error::Manifest(_) => "the tier1 template manifest is invalid".to_string(),
        Tier1Error::Plan(_) => "the tier1 creation plan is invalid".to_string(),
        error => error.to_string(),
    };
    let fix = match &error {
        Tier1Error::NameNotFound { .. } => {
            "run 'ods t1 list --profile <alias>' and pass an existing exact --name".to_string()
        }
        Tier1Error::NameAmbiguous { .. } => {
            "run 'ods t1 list --profile <alias>' and repair the state so every logical name is unique".to_string()
        }
        Tier1Error::HostState(HostStateError::Yaml(_)) => {
            format!("inspect {}; remove it only if it has no surviving managed records, then rerun 'ods t1 list --profile <alias>'", state_path.display())
        }
        Tier1Error::Status(status::StatusError::HostState(HostStateError::Yaml(_)))
        | Tier1Error::Status(status::StatusError::HostState(HostStateError::Json(_))) => {
            format!("inspect {}; remove it only if it has no surviving managed records, then rerun 'ods t1 list --profile <alias>'", state_path.display())
        }
        Tier1Error::Status(status::StatusError::Manifest(_))
        | Tier1Error::Status(status::StatusError::Plan(_)) => {
            format!("run 'ods profile validate {}' and fix the tier1 template manifest", repository_root.display())
        }
        Tier1Error::Execution(execution::ExecutionError::Plan(_))
        | Tier1Error::Execution(execution::ExecutionError::Json(_)) => {
            format!("run 'ods profile validate {}' and fix the tier1 execution data", repository_root.display())
        }
        Tier1Error::Yaml(_) => format!(
            "run 'ods profile validate {}' and fix the tier1 template manifest",
            repository_root.display()
        ),
        Tier1Error::State { message } if message.contains("schema v1") => {
            format!("remove {} only if it has no surviving managed records, then rerun 'ods t1 list --profile <alias>'", state_path.display())
        }
        Tier1Error::State { message } if message.contains("duplicate logical name") => {
            "repair the state so every logical name is unique, then rerun 'ods t1 list --profile <alias>'".to_string()
        }
        _ => "run 'ods t1 list --profile <alias>' and resolve the reported profile or state issue".to_string(),
    };

    format!(
        "Failed to {operation}.\nProfile: {}\nState: {}\nReason: {reason}\nFix: {fix}\n",
        repository_root.display(),
        state_path.display()
    )
}

fn sandbox_failure(operation: &str, home: &std::path::Path, error: SandboxError) -> String {
    let state_path = home.join(".local/state/ods/state.yaml");
    let reason = match &error {
        SandboxError::NameNotFound { name } => {
            format!("no managed sandbox has logical name '{name}'")
        }
        SandboxError::NameAmbiguous { name } => {
            format!("more than one managed sandbox has logical name '{name}'")
        }
        SandboxError::HostState(HostStateError::Yaml(_)) => {
            "the sandbox state file is not valid YAML".to_string()
        }
        SandboxError::HostState(HostStateError::Json(_)) => {
            "the sandbox state data is not valid JSON".to_string()
        }
        SandboxError::CatalogContent { .. } | SandboxError::Catalog(_) => error.to_string(),
        SandboxError::Yaml(_) => "the catalog content is not valid YAML".to_string(),
        SandboxError::Toml(_) => "the pinned mise configuration is not valid TOML".to_string(),
        SandboxError::Manifest(_) => "the catalog content is invalid".to_string(),
        SandboxError::Plan(_) => "the creation plan is invalid".to_string(),
        SandboxError::Execution(execution::ExecutionError::Plan(_))
        | SandboxError::Execution(execution::ExecutionError::Json(_)) => {
            "the execution plan or execution data is invalid".to_string()
        }
        error => error.to_string(),
    };
    let fix = match &error {
        SandboxError::NameNotFound { .. } => {
            "run 'ods sandbox list' and pass an existing exact --name".to_string()
        }
        SandboxError::NameAmbiguous { .. } => {
            "run 'ods sandbox list' and repair the state so every logical name is unique"
                .to_string()
        }
        SandboxError::HostState(HostStateError::Yaml(_))
        | SandboxError::HostState(HostStateError::Json(_)) => {
            format!(
                "inspect {}; remove it only if it has no surviving managed records, then rerun the command",
                state_path.display()
            )
        }
        SandboxError::CatalogContent { .. } | SandboxError::Catalog(_) => {
            "install the pinned catalog content as instructed above, then rerun the command"
                .to_string()
        }
        SandboxError::State { message } if message.contains("schema v2") => {
            "run 'ods migrate --dry-run' (see 'ods migrate --help') to verify the host migration, then 'ods migrate --execute'".to_string()
        }
        SandboxError::State { message } if message.contains("schema v1") => {
            "there is no automatic rewrite; the one-time 'ods migrate' command is required (see 'ods migrate --help')".to_string()
        }
        SandboxError::State { message } if message.contains("duplicate logical name") => {
            "repair the state so every logical name is unique, then rerun the command".to_string()
        }
        _ => "run 'ods sandbox list' and resolve the reported catalog or state issue".to_string(),
    };

    format!(
        "Failed to {operation}.\nState: {}\nReason: {reason}\nFix: {fix}\n",
        state_path.display()
    )
}

fn run(cli: Cli) -> Result<(), String> {
    let command = cli.command;
    let selection = ProfileSelection {
        profile: cli.profile,
        profile_path: cli.profile_path,
    };

    match command {
        Command::Profile { command } => {
            run_profile(command, &selection).map(|output| print!("{output}"))
        }
        Command::Catalog { command } => run_catalog(command).map(|output| print!("{output}")),
        Command::Status => run_status(&selection).map(|output| print!("{output}")),
        Command::Sandbox { command } => match command {
            SandboxCommand::List { managed, foreign } => {
                run_sandbox_list(managed, foreign).map(|output| print!("{output}"))
            }
            SandboxCommand::Show { name } => {
                run_sandbox_show(&name).map(|output| print!("{output}"))
            }
            SandboxCommand::Create {
                catalog,
                template,
                name,
                gateway_name,
            } => run_sandbox_create(&catalog, &template, &name, gateway_name.as_deref())
                .map(|output| print!("{output}")),
            SandboxCommand::Rename { name, to } => {
                run_sandbox_rename(&name, &to).map(|output| print!("{output}"))
            }
            SandboxCommand::Verify { name } => {
                run_sandbox_verify(&name).map(|output| print!("{output}"))
            }
            SandboxCommand::Reconcile { name } => {
                run_sandbox_reconcile(&name).map(|output| print!("{output}"))
            }
            SandboxCommand::Delete {
                name,
                instance,
                retire_stale_record,
            } => run_sandbox_delete(&name, &instance, retire_stale_record)
                .map(|output| print!("{output}")),
            SandboxCommand::Backup { name, instance } => {
                run_sandbox_backup(name.as_deref(), instance.as_deref())
                    .map(|output| print!("{output}"))
            }
            SandboxCommand::Preflight {
                backup,
                target_name,
            } => run_sandbox_preflight(&backup, &target_name).map(|output| print!("{output}")),
            SandboxCommand::Restore {
                backup,
                target_name,
                plan_hash,
            } => run_sandbox_restore(&backup, &target_name, &plan_hash)
                .map(|output| print!("{output}")),
            SandboxCommand::SshConfig { name, write } => {
                run_sandbox_ssh_config(&name, write).map(|output| print!("{output}"))
            }
        },
        Command::Migrate {
            from_profile_path,
            from_template,
            catalog,
            to_template,
            dry_run,
            execute,
        } => run_migrate(
            &from_profile_path,
            &from_template,
            &catalog,
            &to_template,
            dry_run,
            execute,
        )
        .map(|output| print!("{output}")),
        Command::T1 { command } => match command {
            Tier1Command::List { managed, foreign } => {
                run_tier1_list(&selection, managed, foreign).map(|output| print!("{output}"))
            }
            Tier1Command::Show { name } => {
                run_tier1_show(&selection, &name).map(|output| print!("{output}"))
            }
            Tier1Command::Create { name, gateway_name } => {
                run_tier1_create(&selection, &name, gateway_name.as_deref())
                    .map(|output| print!("{output}"))
            }
            Tier1Command::Rename { name, to } => {
                run_tier1_rename(&name, &to).map(|output| print!("{output}"))
            }
            Tier1Command::Verify { name } => {
                run_tier1_verify(&selection, &name).map(|output| print!("{output}"))
            }
            Tier1Command::Reconcile { name } => {
                run_tier1_reconcile(&selection, &name).map(|output| print!("{output}"))
            }
            Tier1Command::Delete {
                name,
                instance,
                retire_stale_record,
            } => run_delete(&name, &instance, retire_stale_record).map(|output| print!("{output}")),
            Tier1Command::Backup { name, instance } => {
                run_backup(name.as_deref(), instance.as_deref()).map(|output| print!("{output}"))
            }
            Tier1Command::Preflight {
                backup,
                target_name,
            } => run_restore_preflight(&backup, &target_name).map(|output| print!("{output}")),
            Tier1Command::Restore {
                backup,
                target_name,
                plan_hash,
            } => run_restore(&backup, &target_name, &plan_hash).map(|output| print!("{output}")),
            Tier1Command::SshConfig { name, write } => {
                run_tier1_ssh_config(&name, write).map(|output| print!("{output}"))
            }
        },
    }
}

fn run_profile(command: ProfileCommand, selection: &ProfileSelection) -> Result<String, String> {
    match command {
        ProfileCommand::Install {
            git_url,
            git_ref,
            path,
            alias,
        } => {
            let home = home_directory()?;
            let store_path = home.join(".config/ods/profiles.yaml");
            let installed = profile::install(&home, &git_url, &git_ref, path.as_deref(), &alias)
                .map_err(|error| profile_failure("install the profile", &store_path, error))?;
            Ok(format!(
                "Profile installed.\nAlias: {}\nManifest digest: {}\nRoot: {}\n",
                installed.alias(),
                installed.manifest_digest(),
                installed.root().display()
            ))
        }
        ProfileCommand::List => {
            let home = home_directory()?;
            let store_path = home.join(".config/ods/profiles.yaml");
            let store = profile::ProfileStore::load(&home)
                .map_err(|error| profile_failure("list profiles", &store_path, error))?;
            let mut output = String::new();
            if store.records().next().is_none() {
                output.push_str("No profiles installed.\n");
            }
            for (alias, record) in store.records() {
                let profile = store
                    .resolve(&home, alias)
                    .map_err(|error| profile_failure("list profiles", &store_path, error))?;
                output.push_str(&format!(
                    "{}\n  source: {}\n  ref: {}\n  commit: {}\n  path: {}\n  manifest digest: {}\n  root: {}\n",
                    alias,
                    record.source(),
                    record.git_ref(),
                    record.commit(),
                    record.path().unwrap_or("."),
                    profile.manifest_digest(),
                    profile.root().display()
                ));
            }
            Ok(output)
        }
        ProfileCommand::Validate { path } => {
            let path = match path {
                Some(path) => path,
                None => selected_profile_root(selection)?.root().to_path_buf(),
            };
            let (_, digest) = profile::validate_profile_path(&path)
                .map_err(|error| profile_failure("validate the profile", &path, error))?;
            Ok(format!(
                "Profile valid.\nPath: {}\nManifest digest: {digest}\n",
                path.display()
            ))
        }
    }
}

fn run_catalog(command: CatalogCommand) -> Result<String, String> {
    match command {
        CatalogCommand::Install {
            git_url,
            git_ref,
            path,
            alias,
        } => {
            let home = home_directory()?;
            let registry_path = home.join(".config/ods/catalogs.yaml");
            let installed = catalog::install(&home, &git_url, &git_ref, path.as_deref(), &alias)
                .map_err(|error| catalog_failure("install the catalog", &registry_path, error))?;
            Ok(format!(
                "Catalog installed.\nAlias: {}\nCatalog digest: {}\nCommit: {}\nRoot: {}\n",
                installed.alias(),
                installed.catalog_digest(),
                installed
                    .record()
                    .map(|record| record.commit())
                    .unwrap_or("unknown"),
                installed.root().display()
            ))
        }
        CatalogCommand::List => {
            let home = home_directory()?;
            let registry_path = home.join(".config/ods/catalogs.yaml");
            let store = catalog::CatalogStore::load(&home)
                .map_err(|error| catalog_failure("list catalogs", &registry_path, error))?;
            let mut output = String::new();
            if store.records().next().is_none() {
                output.push_str("No catalogs installed.\n");
            }
            for (alias, record) in store.records() {
                let catalog = store
                    .resolve(&home, alias)
                    .map_err(|error| catalog_failure("list catalogs", &registry_path, error))?;
                output.push_str(&format!(
                    "{}\n  source: {}\n  ref: {}\n  commit: {}\n  path: {}\n  catalog digest: {}\n  root: {}\n",
                    alias,
                    record.source(),
                    record.git_ref(),
                    record.commit(),
                    record.path().unwrap_or("."),
                    catalog.catalog_digest(),
                    catalog.root().display()
                ));
            }
            Ok(output)
        }
        CatalogCommand::Validate { path } => {
            let path = path.unwrap_or_else(|| PathBuf::from("."));
            let (manifest, digest) = catalog::validate_catalog_path(&path)
                .map_err(|error| catalog_failure("validate the catalog", &path, error))?;
            let templates = manifest
                .sandbox_templates
                .iter()
                .map(|template| template.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Ok(format!(
                "Catalog valid.\nPath: {}\nCatalog digest: {digest}\nTemplates: {templates}\n",
                path.display()
            ))
        }
    }
}

fn run_migrate(
    from_profile_path: &std::path::Path,
    from_template: &str,
    catalog_alias: &str,
    to_template: &str,
    dry_run: bool,
    execute: bool,
) -> Result<String, String> {
    if dry_run == execute {
        return Err(
            "Failed to run the host migration.\nReason: pass exactly one of --dry-run or --execute.\nFix: 'ods migrate --dry-run ...' verifies the migration without changing anything; 'ods migrate --execute ...' applies it.\n".to_string(),
        );
    }
    let home = home_directory()?;
    let mode = if dry_run {
        migrate::MigrateMode::DryRun
    } else {
        migrate::MigrateMode::Execute
    };
    let args = migrate::MigrateArgs {
        from_profile_path: from_profile_path.to_path_buf(),
        from_template: from_template.to_string(),
        catalog_alias: catalog_alias.to_string(),
        to_template: to_template.to_string(),
        mode,
    };
    migrate::migrate(&home, &args)
        .map(|report| report.to_string())
        .map_err(migrate_failure)
}

fn migrate_failure(error: migrate::MigrateError) -> String {
    format!("Failed to run the host migration.\nReason: {error}\nFix: nothing was changed unless the error says rollback completed or failed; restore from the migration backup directory reported in the error if any, then rerun 'ods migrate --dry-run'.\n")
}

fn run_tier1_list(
    selection: &ProfileSelection,
    managed: bool,
    foreign: bool,
) -> Result<String, String> {
    let (repository_root, home, host_config) = runtime_context(selection)?;
    let store = tier1::Tier1StateStore::for_home(&home);
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let filter = match (managed, foreign) {
        (true, false) => tier1::Tier1ListFilter::Managed,
        (false, true) => tier1::Tier1ListFilter::Foreign,
        (false, false) => tier1::Tier1ListFilter::All,
        (true, true) => {
            return Err(format!(
                "Failed to list tier1 sandboxes.\nProfile: {}\nState: {}\nReason: --managed and --foreign cannot be combined.\nFix: run 'ods t1 list --profile <alias>' with either --managed or --foreign, not both.\n",
                repository_root.display(),
                home.join(".local/state/ods/state.yaml").display()
            ));
        }
    };
    let entries = tier1::list(&store, &adapter, filter)
        .map_err(|error| tier1_failure("list tier1 sandboxes", &repository_root, &home, error))?;
    if entries.is_empty() {
        return Ok("No tier1 sandboxes.\n".to_string());
    }

    let mut output = String::new();
    for entry in entries {
        output.push_str(&format!(
            "{} {}\n  name: {}\n  gateway name: {}\n  instance ID: {}\n  phase: {}\n  attached providers: {}\n",
            entry.kind.label(),
            entry.name,
            entry.name,
            entry.gateway_name,
            entry.instance_id,
            entry.phase,
            entry.attached_providers.join(", ")
        ));
    }
    Ok(output)
}

fn run_tier1_show(selection: &ProfileSelection, name: &str) -> Result<String, String> {
    let (repository_root, home, host_config) = runtime_context(selection)?;
    let store = tier1::Tier1StateStore::for_home(&home);
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let record = tier1::show(&store, &adapter, name)
        .map_err(|error| tier1_failure("show the tier1 sandbox", &repository_root, &home, error))?;
    let sandbox = record.sandbox;

    Ok(format!(
        "Tier1 sandbox {}.\nManaged ID: {}\nLogical name: {}\nGateway name: {}\nInstance ID: {}\nProvenance: {:?}\nTransaction phase: {:?}\nTemplate: {} ({})\nManifest digest: {}\nCreation plan hash: {}\nPhase: {}\nAttached providers: {}\n",
        sandbox.name,
        sandbox.managed_id,
        sandbox.name,
        sandbox.gateway_name,
        sandbox.instance_id,
        sandbox.provenance,
        sandbox.transaction_phase,
        sandbox.template_name,
        sandbox.template_digest,
        sandbox.manifest_digest,
        sandbox
            .plan_hash
            .map(String::from)
            .unwrap_or_else(|| "none".to_string()),
        record.phase,
        record.attached_providers.join(", ")
    ))
}

fn run_tier1_create(
    selection: &ProfileSelection,
    name: &str,
    gateway_name: Option<&str>,
) -> Result<String, String> {
    let (repository_root, templates, home, host_config) = named_context(selection)?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let summary = tier1::create(
        &repository_root,
        &templates,
        &host_config,
        &home,
        name,
        gateway_name,
        &adapter,
        &adapter,
    )
    .map_err(|error| tier1_failure("create the tier1 sandbox", &repository_root, &home, error))?;
    refresh_ssh_fragment(&home);

    Ok(format!(
        "Tier1 {} create reached the verifying phase.\nManaged ID: {}\nGateway name: {}\nInstance ID: {}\nPlan hash: {}\nNext: ods t1 verify --name {}{}\n",
        summary.name,
        summary.managed_id,
        summary.gateway_name,
        summary.instance_id,
        summary.plan_hash,
        summary.name,
        profile_selection_args(selection)
    ))
}

fn run_tier1_rename(name: &str, new_name: &str) -> Result<String, String> {
    let repository_root = std::env::current_dir().map_err(|_| {
        "Failed to rename the tier1 sandbox.\nReason: the current working directory is unavailable.\nFix: rerun the command from an accessible working directory.\n".to_string()
    })?;
    let home = home_directory()?;
    let store = tier1::Tier1StateStore::for_home(&home);
    let sandbox = tier1::rename(&store, name, new_name).map_err(|error| {
        tier1_failure("rename the tier1 sandbox", &repository_root, &home, error)
    })?;
    refresh_ssh_fragment(&home);

    Ok(format!(
        "Tier1 rename complete.\nManaged ID: {}\nOld name: {}\nNew name: {}\nInstance ID: {}\n",
        sandbox.managed_id, name, sandbox.name, sandbox.instance_id
    ))
}

fn run_tier1_verify(selection: &ProfileSelection, name: &str) -> Result<String, String> {
    let (repository_root, templates, home, host_config) = named_context(selection)?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let report = tier1::verify(
        &repository_root,
        &templates,
        &host_config,
        &home,
        &adapter,
        name,
    )
    .map_err(|error| tier1_failure("verify the tier1 sandbox", &repository_root, &home, error))?;
    let output = report.human_readable();

    if report.status != tier1::Tier1VerificationStatus::Healthy {
        return Err(output);
    }

    Ok(output)
}

fn run_tier1_reconcile(selection: &ProfileSelection, name: &str) -> Result<String, String> {
    let (repository_root, templates, home, host_config) = named_context(selection)?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let summary = tier1::reconcile(
        &repository_root,
        &templates,
        &host_config,
        &home,
        &adapter,
        &adapter,
        name,
    )
    .map_err(|error| {
        tier1_failure(
            "reconcile the tier1 sandbox",
            &repository_root,
            &home,
            error,
        )
    })?;

    Ok(format!(
        "ods tier1 reconcile\nStatus: healthy\nNext action: No action required.\nLogical name: {}\nInstance ID: {}\nPhysical name: {}\nReconciliation plan hash: {}\nCommands: {}\n\n{}",
        summary.name,
        summary.instance_id,
        summary.gateway_name,
        summary.reconciliation_plan_hash,
        summary.command_count,
        summary.report.human_readable()
    ))
}

fn render_openshell_ssh_config(gateway_name: &str) -> Result<String, String> {
    let output = std::process::Command::new("openshell")
        .args(["sandbox", "ssh-config", gateway_name])
        .output()
        .map_err(|error| format!("failed to start 'openshell': {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "'openshell sandbox ssh-config {gateway_name}' failed with status {}: {}",
            output.status.code().unwrap_or(-1),
            if stderr.is_empty() {
                "no stderr"
            } else {
                stderr.as_str()
            }
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| "openshell returned non-UTF-8 ssh config".to_string())
}

fn managed_ssh_records(state: &tier1::Tier1State) -> Vec<ssh_config::ManagedSshRecord> {
    state
        .sandboxes
        .iter()
        .map(|sandbox| ssh_config::ManagedSshRecord {
            managed_id: sandbox.managed_id.clone(),
            logical_name: sandbox.name.clone(),
            gateway_name: sandbox.gateway_name.clone(),
        })
        .collect()
}

/// Refresh the ods-managed ssh config fragment from host state.
/// Best effort: named lifecycle operations must not fail because of it.
fn refresh_ssh_fragment(home: &std::path::Path) {
    let path = ssh_config::managed_file_path(home);
    let store = tier1::Tier1StateStore::for_home(home);
    let state = match store.read() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("ods-managed ssh config: skipped refresh ({error})");
            return;
        }
    };
    let records = state.as_ref().map(managed_ssh_records).unwrap_or_default();
    if records.is_empty() && !path.exists() {
        return;
    }
    match ssh_config::refresh_fragment(home, &records, &mut render_openshell_ssh_config) {
        Ok(report) => {
            for block in &report.blocks {
                if let Some(warning) = &block.warning {
                    eprintln!(
                        "ods-managed ssh config: warning for '{}': {warning}",
                        block.logical_name
                    );
                }
            }
            eprintln!(
                "ods-managed ssh config: {} record(s) in {}",
                report.blocks.len(),
                report.path.display()
            );
        }
        Err(error) => eprintln!("ods-managed ssh config: refresh failed: {error}"),
    }
}

fn run_tier1_ssh_config(name: &str, write: bool) -> Result<String, String> {
    let home = home_directory()?;
    let store = tier1::Tier1StateStore::for_home(&home);
    let state = store.read().map_err(|error| {
        format!("Failed to read ods host state.\nReason: {error}\nFix: resolve the reported state issue and retry.")
    })?;
    let state = state.ok_or_else(|| {
        format!("Found no managed tier1 sandbox named '{name}'.\nReason: the host state is empty.\nFix: create one with 'ods t1 create --name {name}'.")
    })?;
    let record = state.find_by_name(name).map_err(|error| {
        format!("Failed to select the tier1 sandbox '{name}'.\nReason: {error}\nFix: run 'ods t1 list --managed' and pass an exact logical name.")
    })?;
    let alias = ssh_config::alias_for(&record.name).ok_or_else(|| {
        format!("Failed to derive an ssh alias for '{name}'.\nReason: the logical name is not safe for use as an ssh Host alias.\nFix: rename the sandbox with 'ods t1 rename --name {name} --to <alias-safe-name>'.")
    })?;
    if !write {
        let rendered = render_openshell_ssh_config(&record.gateway_name)?;
        let body = ssh_config::rewrite_host_line(&record.gateway_name, &rendered, &alias)
            .map_err(|error| error.to_string())?;
        return Ok(format!(
            "ods-managed ssh config block for '{name}' (alias '{alias}')\n\n{body}"
        ));
    }
    refresh_ssh_fragment(&home);
    Ok(format!(
        "ods-managed ssh config refreshed for '{name}' (alias '{alias}').\nUse it either way (one-time, your choice):\n- First line of ~/.ssh/config:  Include /absolute/path/to/.config/ods/ssh_config\n  (tilde in the Include path is unreliable; first value obtained wins)\n- Or per command:        ssh -F ~/.config/ods/ssh_config {alias}\n- Or for git remotes:    git config --global core.sshCommand 'ssh -F ~/.config/ods/ssh_config'\nRecreate/rename re-renders the block automatically; the alias always tracks the logical name.\n"
    ))
}

fn run_sandbox_list(managed: bool, foreign: bool) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let store = sandbox::SandboxStateStore::for_home(&home);
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let filter = match (managed, foreign) {
        (true, false) => sandbox::SandboxListFilter::Managed,
        (false, true) => sandbox::SandboxListFilter::Foreign,
        (false, false) => sandbox::SandboxListFilter::All,
        (true, true) => {
            return Err(
                "Failed to list sandboxes.\nReason: --managed and --foreign cannot be combined.\nFix: pass either --managed or --foreign, not both.\n".to_string(),
            );
        }
    };
    let entries = sandbox::list(&store, &adapter, filter)
        .map_err(|error| sandbox_failure("list sandboxes", &home, error))?;
    if entries.is_empty() {
        return Ok("No sandboxes.\n".to_string());
    }

    let mut output = String::new();
    for entry in entries {
        output.push_str(&format!(
            "{} {}\n  name: {}\n  gateway name: {}\n  instance ID: {}\n  phase: {}\n  attached providers: {}\n",
            entry.kind.label(),
            entry.name,
            entry.name,
            entry.gateway_name,
            entry.instance_id,
            entry.phase,
            entry.attached_providers.join(", ")
        ));
    }
    Ok(output)
}

fn run_sandbox_show(name: &str) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let store = sandbox::SandboxStateStore::for_home(&home);
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let record = sandbox::show(&store, &adapter, name)
        .map_err(|error| sandbox_failure("show the sandbox", &home, error))?;
    let sandbox = record.sandbox;

    Ok(format!(
        "Sandbox {}.\nManaged ID: {}\nLogical name: {}\nGateway name: {}\nInstance ID: {}\nProvenance: {:?}\nTransaction phase: {:?}\nCatalog source: {}\nCatalog ref: {}\nCatalog commit: {}\nTemplate: {} ({})\nCatalog digest: {}\nCreation plan hash: {}\nPhase: {}\nAttached providers: {}\n",
        sandbox.name,
        sandbox.managed_id,
        sandbox.name,
        sandbox.gateway_name,
        sandbox.instance_id,
        sandbox.provenance,
        sandbox.transaction_phase,
        sandbox.catalog_source,
        sandbox.catalog_ref,
        sandbox.catalog_commit,
        sandbox.template_name,
        sandbox.template_digest,
        sandbox.catalog_digest,
        sandbox
            .plan_hash
            .map(String::from)
            .unwrap_or_else(|| "none".to_string()),
        record.phase,
        record.attached_providers.join(", ")
    ))
}

fn run_sandbox_create(
    catalog_alias: &str,
    template_name: &str,
    name: &str,
    gateway_name: Option<&str>,
) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let summary = sandbox::create(
        &home,
        catalog_alias,
        template_name,
        name,
        gateway_name,
        &host_config,
        &adapter,
        &adapter,
    )
    .map_err(|error| sandbox_failure("create the sandbox", &home, error))?;
    refresh_sandbox_ssh_fragment(&home);

    Ok(format!(
        "Sandbox {} create reached the verifying phase.\nManaged ID: {}\nGateway name: {}\nInstance ID: {}\nPlan hash: {}\nNext: ods sandbox verify --name {}\n",
        summary.name,
        summary.managed_id,
        summary.gateway_name,
        summary.instance_id,
        summary.plan_hash,
        summary.name
    ))
}

fn run_sandbox_rename(name: &str, new_name: &str) -> Result<String, String> {
    let home = home_directory()?;
    let record = sandbox::rename(&sandbox::SandboxStateStore::for_home(&home), name, new_name)
        .map_err(|error| sandbox_failure("rename the sandbox", &home, error))?;
    refresh_sandbox_ssh_fragment(&home);

    Ok(format!(
        "Sandbox rename complete.\nManaged ID: {}\nOld name: {}\nNew name: {}\nInstance ID: {}\n",
        record.managed_id, name, record.name, record.instance_id
    ))
}

fn run_sandbox_verify(name: &str) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let report = sandbox::verify(&host_config, &home, &adapter, name)
        .map_err(|error| sandbox_failure("verify the sandbox", &home, error))?;
    let output = report.human_readable();

    if report.status != sandbox::SandboxVerificationStatus::Healthy {
        return Err(output);
    }

    Ok(output)
}

fn run_sandbox_reconcile(name: &str) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let summary = sandbox::reconcile(&host_config, &home, &adapter, &adapter, name)
        .map_err(|error| sandbox_failure("reconcile the sandbox", &home, error))?;

    Ok(format!(
        "ods sandbox reconcile\nStatus: healthy\nNext action: No action required.\nLogical name: {}\nInstance ID: {}\nPhysical name: {}\nReconciliation plan hash: {}\nCommands: {}\n\n{}",
        summary.name,
        summary.instance_id,
        summary.gateway_name,
        summary.reconciliation_plan_hash,
        summary.command_count,
        summary.report.human_readable()
    ))
}

fn managed_sandbox_ssh_records(state: &sandbox::SandboxState) -> Vec<ssh_config::ManagedSshRecord> {
    state
        .sandboxes
        .iter()
        .map(|sandbox| ssh_config::ManagedSshRecord {
            managed_id: sandbox.managed_id.clone(),
            logical_name: sandbox.name.clone(),
            gateway_name: sandbox.gateway_name.clone(),
        })
        .collect()
}

/// Refresh the ods-managed ssh config fragment from the schema-v3 sandbox state.
/// Best effort: sandbox lifecycle operations must not fail because of it.
/// Records not present in schema-v3 state are dropped from the fragment.
fn refresh_sandbox_ssh_fragment(home: &std::path::Path) {
    let path = ssh_config::managed_file_path(home);
    let store = sandbox::SandboxStateStore::for_home(home);
    let state = match store.read() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("ods-managed ssh config: skipped refresh ({error})");
            return;
        }
    };
    let records = state
        .as_ref()
        .map(managed_sandbox_ssh_records)
        .unwrap_or_default();
    if records.is_empty() && !path.exists() {
        return;
    }
    match ssh_config::refresh_fragment(home, &records, &mut render_openshell_ssh_config) {
        Ok(report) => {
            for block in &report.blocks {
                if let Some(warning) = &block.warning {
                    eprintln!(
                        "ods-managed ssh config: warning for '{}': {warning}",
                        block.logical_name
                    );
                }
            }
            eprintln!(
                "ods-managed ssh config: {} record(s) in {}",
                report.blocks.len(),
                report.path.display()
            );
        }
        Err(error) => eprintln!("ods-managed ssh config: refresh failed: {error}"),
    }
}

fn run_sandbox_ssh_config(name: &str, write: bool) -> Result<String, String> {
    let home = home_directory()?;
    let store = sandbox::SandboxStateStore::for_home(&home);
    let state = store.read().map_err(|error| {
        format!("Failed to read ods host state.\nReason: {error}\nFix: resolve the reported state issue and retry.")
    })?;
    let state = state.ok_or_else(|| {
        format!("Found no managed sandbox named '{name}'.\nReason: the host state is empty.\nFix: create one with 'ods sandbox create --catalog <alias> --template <name> --name {name}'.")
    })?;
    let record = state.find_by_name(name).map_err(|error| {
        format!("Failed to select the sandbox '{name}'.\nReason: {error}\nFix: run 'ods sandbox list --managed' and pass an exact logical name.")
    })?;
    let alias = ssh_config::alias_for(&record.name).ok_or_else(|| {
        format!("Failed to derive an ssh alias for '{name}'.\nReason: the logical name is not safe for use as an ssh Host alias.\nFix: rename the sandbox with 'ods sandbox rename --name {name} --to <alias-safe-name>'.")
    })?;
    if !write {
        let rendered = render_openshell_ssh_config(&record.gateway_name)?;
        let body = ssh_config::rewrite_host_line(&record.gateway_name, &rendered, &alias)
            .map_err(|error| error.to_string())?;
        return Ok(format!(
            "ods-managed ssh config block for '{name}' (alias '{alias}')\n\n{body}"
        ));
    }
    refresh_sandbox_ssh_fragment(&home);
    Ok(format!(
        "ods-managed ssh config refreshed for '{name}' (alias '{alias}').\nUse it either way (one-time, your choice):\n- First line of ~/.ssh/config:  Include /absolute/path/to/.config/ods/ssh_config\n  (tilde in the Include path is unreliable; first value obtained wins)\n- Or per command:        ssh -F ~/.config/ods/ssh_config {alias}\n- Or for git remotes:    git config --global core.sshCommand 'ssh -F ~/.config/ods/ssh_config'\nRecreate/rename re-renders the block automatically; the alias always tracks the logical name.\n"
    ))
}

fn run_sandbox_delete(
    name: &str,
    instance_id: &str,
    retire_stale_record: bool,
) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let summary = sandbox::delete(&home, &adapter, name, instance_id, retire_stale_record)
        .map_err(|error| {
            format!(
                "Failed to delete the sandbox.\nState: {}\nReason: {error}\nFix: resolve the reported managed-record or gateway issue; delete does not use an ODS catalog. The managed record is unchanged unless the gateway deletion already completed.\n",
                home.join(".local/state/ods/state.yaml").display()
            )
        })?;
    refresh_sandbox_ssh_fragment(&home);

    let scope = if summary.record_only {
        "Sandbox delete complete (record only; the gateway sandbox is already absent).\n"
    } else {
        "Sandbox delete complete.\n"
    };
    Ok(format!(
        "{scope}Name: {}\nManaged ID: {}\nGateway name: {}\nInstance ID: {}\nDeletion plan hash: {}\n",
        summary.name,
        summary.managed_id,
        summary.gateway_name,
        summary.instance_id,
        summary.deletion_plan_hash
    ))
}

fn run_sandbox_backup(name: Option<&str>, instance_id: Option<&str>) -> Result<String, String> {
    let selector = match (name, instance_id) {
        (Some(_), Some(_)) => return Err("--name and --instance cannot be combined".to_string()),
        (Some(name), None) => sandbox::SandboxBackupSelector::Name(name),
        (None, Some(instance_id)) => sandbox::SandboxBackupSelector::Instance(instance_id),
        (None, None) => return Err("one of --name or --instance is required".to_string()),
    };
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let backup = sandbox::backup(&home, selector, &adapter).map_err(|error| {
        format!(
            "Failed to create the sandbox backup.\nState: {}\nReason: {error}\nFix: resolve the reported source or gateway issue; backup does not use an ODS catalog.\n",
            home.join(".local/state/ods/state.yaml").display()
        )
    })?;

    Ok(backup.human_readable())
}

fn run_delete(name: &str, instance_id: &str, retire_stale_record: bool) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let repository_root = std::env::current_dir().map_err(|_| {
        "Failed to delete the tier1 sandbox.\nReason: the current working directory is unavailable.\nFix: rerun the command from an accessible working directory.\n".to_string()
    })?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let summary = tier1::delete(&home, &adapter, name, instance_id, retire_stale_record).map_err(|error| {
        format!(
            "Failed to delete the tier1 sandbox.\nRepository: {}\nState: {}\nReason: {error}\nFix: resolve the reported managed-record or gateway issue; delete does not use an ODS profile. The managed record is unchanged unless the gateway deletion already completed.\n",
            repository_root.display(),
            home.join(".local/state/ods/state.yaml").display()
        )
    })?;
    refresh_ssh_fragment(&home);

    let scope = if summary.record_only {
        "Tier1 delete complete (record only; the gateway sandbox is already absent).\n"
    } else {
        "Tier1 delete complete.\n"
    };
    Ok(format!(
        "{scope}Name: {}\nManaged ID: {}\nGateway name: {}\nInstance ID: {}\nDeletion plan hash: {}\n",
        summary.name,
        summary.managed_id,
        summary.gateway_name,
        summary.instance_id,
        summary.deletion_plan_hash
    ))
}

fn run_backup(name: Option<&str>, instance_id: Option<&str>) -> Result<String, String> {
    let selector = match (name, instance_id) {
        (Some(_), Some(_)) => return Err("--name and --instance cannot be combined".to_string()),
        (Some(name), None) => tier1::Tier1BackupSelector::Name(name),
        (None, Some(instance_id)) => tier1::Tier1BackupSelector::Instance(instance_id),
        (None, None) => return Err("one of --name or --instance is required".to_string()),
    };
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let repository_root = std::env::current_dir().map_err(|_| {
        "Failed to create the tier1 backup.\nReason: the current working directory is unavailable.\nFix: rerun the command from an accessible working directory.\n".to_string()
    })?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let backup = tier1::backup(&home, selector, &adapter).map_err(|error| {
        backup_failure("create the tier1 backup", &repository_root, &home, error)
    })?;

    Ok(backup.human_readable())
}

fn backup_failure(
    operation: &str,
    repository_root: &std::path::Path,
    home: &std::path::Path,
    error: Tier1Error,
) -> String {
    format!(
        "Failed to {operation}.\nRepository: {}\nState: {}\nReason: {}\nFix: resolve the reported source or gateway issue; backup does not use an ODS profile.\n",
        repository_root.display(),
        home.join(".local/state/ods/state.yaml").display(),
        error
    )
}

fn run_sandbox_restore(
    backup_id: &str,
    target_name: &str,
    plan_hash: &str,
) -> Result<String, String> {
    let plan_hash = Digest::try_from(plan_hash.to_string()).map_err(|error| error.to_string())?;
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let summary = sandbox::restore(
        &host_config,
        &home,
        &adapter,
        backup_id,
        target_name,
        &plan_hash,
    )
    .map_err(|error| {
        format!(
            "Failed to restore the sandbox backup.\nState: {}\nReason: {error}\nFix: resolve the reported backup, plan hash, or exact target issue; restore does not use an ODS catalog alias.\n",
            home.join(".local/state/ods/state.yaml").display()
        )
    })?;
    let output = summary.human_readable();

    if summary.verification.status != sandbox::SandboxVerificationStatus::Healthy {
        return Err(output);
    }

    Ok(output)
}

fn run_sandbox_preflight(backup_id: &str, target_name: &str) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let adapter = status::RealOpenShell::with_vm("openshell", host_config.vm.clone());
    let preflight = sandbox::preflight(&home, &adapter, backup_id, target_name)
        .map_err(|error| sandbox_failure("run the sandbox preflight", &home, error))?;

    Ok(preflight.human_readable())
}

fn run_restore(backup_id: &str, target_name: &str, plan_hash: &str) -> Result<String, String> {
    let plan_hash = Digest::try_from(plan_hash.to_string()).map_err(|error| error.to_string())?;
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let repository_root = std::env::current_dir().map_err(|_| {
        "Failed to run the tier1 restore.\nReason: the current working directory is unavailable.\nFix: rerun the command from an accessible working directory.\n"
            .to_string()
    })?;
    let templates = tier1::Tier1TemplateManifest::load_transitional(&repository_root)
        .map_err(|error| format!("Failed to run the tier1 restore.\nRepository: {}\nReason: {error}\nFix: rerun the command from the profile repository used to create the target.\n", repository_root.display()))?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let summary = tier1::restore(
        &repository_root,
        &templates,
        &host_config,
        &home,
        &adapter,
        backup_id,
        target_name,
        &plan_hash,
    )
    .map_err(|error| {
        format!(
            "Failed to restore the tier1 backup.\nRepository: {}\nState: {}\nReason: {error}\nFix: resolve the reported backup, plan hash, or exact target issue; restore does not use an ODS profile.\n",
            repository_root.display(),
            home.join(".local/state/ods/state.yaml").display()
        )
    })?;
    let output = summary.human_readable();

    if summary.verification.status != tier1::Tier1VerificationStatus::Healthy {
        return Err(output);
    }

    Ok(output)
}

fn run_restore_preflight(backup_id: &str, target_name: &str) -> Result<String, String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let repository_root = std::env::current_dir().map_err(|_| {
        "Failed to run the tier1 preflight.\nReason: the current working directory is unavailable.\nFix: rerun the command from an accessible working directory.\n"
            .to_string()
    })?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let preflight = migration::restore_preflight(&repository_root, &home, backup_id, target_name, &adapter)
        .map_err(|error| {
            format!(
                "Failed to run the tier1 preflight.\nRepository: {}\nState: {}\nReason: {error}\nFix: resolve the reported backup or exact target issue; preflight does not use an ODS profile.\n",
                repository_root.display(),
                home.join(".local/state/ods/state.yaml").display()
            )
        })?;

    Ok(preflight.human_readable())
}

fn named_context(
    selection: &ProfileSelection,
) -> Result<
    (
        PathBuf,
        tier1::Tier1TemplateManifest,
        PathBuf,
        plan::HostConfig,
    ),
    String,
> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let repository_root = selected_profile_root(selection)?.root().to_path_buf();
    let templates = tier1::Tier1TemplateManifest::load_transitional(&repository_root)
        .map_err(|error| tier1_failure("load the tier1 profile", &repository_root, &home, error))?;

    Ok((repository_root, templates, home, host_config))
}

fn runtime_context(
    selection: &ProfileSelection,
) -> Result<(PathBuf, PathBuf, plan::HostConfig), String> {
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|_| host_config_error(&home))?;
    let repository_root = if selection.profile.is_some() || selection.profile_path.is_some() {
        selected_profile_root(selection)?.root().to_path_buf()
    } else {
        std::env::current_dir().map_err(|_| {
            "Failed to run the tier1 command.\nReason: the current working directory is unavailable.\nFix: rerun the command from an accessible working directory.\n".to_string()
        })?
    };

    Ok((repository_root, home, host_config))
}

fn run_status(selection: &ProfileSelection) -> Result<String, String> {
    let repository_root = selected_profile_root(selection)?.root().to_path_buf();
    let manifest = Manifest::load(&repository_root).map_err(|error| error.to_string())?;
    let home = home_directory()?;
    let host_config = plan::HostConfig::load(&home).map_err(|error| error.to_string())?;
    let adapter = status::RealOpenShell::with_vm_and_root(
        "openshell",
        host_config.vm.clone(),
        &repository_root,
    );
    let report =
        status::run_with_manifest(&repository_root, &manifest, &host_config, &home, &adapter)
            .map_err(|error| error.to_string())?;
    let output = report.human_readable();

    if !report.ok {
        return Err(output);
    }

    Ok(output)
}

fn selected_profile_root(
    selection: &ProfileSelection,
) -> Result<profile::InstalledProfile, String> {
    if selection.profile.is_some() && selection.profile_path.is_some() {
        return Err("--profile and --profile-path cannot be combined".to_string());
    }

    let home = home_directory()?;
    if let Some(path) = &selection.profile_path {
        let root = path.clone();
        let (_, digest) = profile::validate_profile_path(&root)
            .map_err(|error| profile_selection_error(selection, &home, error))?;
        return Ok(profile::InstalledProfile::development(root, digest));
    }

    let alias = selection.profile.as_deref().ok_or_else(|| {
        profile_selection_error(
            selection,
            &home,
            profile::ProfileError::Validation {
                message: String::new(),
            },
        )
    })?;
    profile::ProfileStore::load(&home)
        .and_then(|store| store.resolve(&home, alias))
        .map_err(|error| profile_selection_error(selection, &home, error))
}

fn home_directory() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(home_directory_error)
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
    fn backup_accepts_exact_instance_id() {
        let cli = Cli::try_parse_from(["ods", "t1", "backup", "--instance", "foreign-instance"])
            .expect("backup command should parse");
        let Command::T1 {
            command: Tier1Command::Backup { name, instance },
        } = cli.command
        else {
            panic!("expected tier1 backup command");
        };

        assert_eq!(instance.as_deref(), Some("foreign-instance"));
        assert_eq!(name, None);
    }

    #[test]
    fn restore_preflight_requires_backup_and_exact_target_name() {
        let cli = Cli::try_parse_from([
            "ods",
            "t1",
            "preflight",
            "--backup",
            "foreign-instance-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--target-name",
            "tier",
        ])
        .expect("restore preflight command should parse");
        let Command::T1 {
            command:
                Tier1Command::Preflight {
                    backup,
                    target_name,
                },
        } = cli.command
        else {
            panic!("expected restore preflight command");
        };

        assert_eq!(
            backup,
            "foreign-instance-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(target_name, "tier");
    }

    #[test]
    fn restore_requires_backup_target_name_and_plan_hash() {
        let cli = Cli::try_parse_from([
            "ods",
            "t1",
            "restore",
            "--backup",
            "foreign-instance-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--target-name",
            "tier",
            "--plan-hash",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        ])
        .expect("restore command should parse");
        let Command::T1 {
            command:
                Tier1Command::Restore {
                    backup,
                    target_name,
                    plan_hash,
                },
        } = cli.command
        else {
            panic!("expected restore command");
        };

        assert_eq!(
            backup,
            "foreign-instance-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );
        assert_eq!(target_name, "tier");
        assert_eq!(
            plan_hash,
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        );
    }

    #[test]
    fn named_lifecycle_commands_require_exact_names() {
        for command in ["create", "verify", "reconcile", "show"] {
            let error = Cli::try_parse_from(["ods", "t1", command]).expect_err("name is required");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
        }

        let delete_error = Cli::try_parse_from(["ods", "t1", "delete", "--name", "foo"])
            .expect_err("delete instance is required");

        assert_eq!(
            delete_error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn named_lifecycle_commands_parse_exact_names_and_filters() {
        let cli = Cli::try_parse_from([
            "ods",
            "t1",
            "create",
            "--name",
            "foo",
            "--gateway-name",
            "ods-foo",
        ])
        .expect("named create command should parse");
        let Command::T1 {
            command: Tier1Command::Create { name, gateway_name },
        } = cli.command
        else {
            panic!("expected tier1 create command");
        };
        assert_eq!(name, "foo");
        assert_eq!(gateway_name.as_deref(), Some("ods-foo"));

        let cli = Cli::try_parse_from([
            "ods",
            "t1",
            "rename",
            "--name",
            "foo",
            "--to",
            "foo-retired",
        ])
        .expect("rename command should parse");
        let Command::T1 {
            command: Tier1Command::Rename { name, to },
        } = cli.command
        else {
            panic!("expected tier1 rename command");
        };
        assert_eq!(name, "foo");
        assert_eq!(to, "foo-retired");

        let cli = Cli::try_parse_from(["ods", "t1", "ssh-config", "--name", "foo"])
            .expect("ssh-config command should parse");
        let Command::T1 {
            command: Tier1Command::SshConfig { name, write },
        } = cli.command
        else {
            panic!("expected tier1 ssh-config command");
        };
        assert_eq!(name, "foo");
        assert!(!write);

        let cli = Cli::try_parse_from(["ods", "t1", "ssh-config", "--name", "foo", "--write"])
            .expect("ssh-config --write command should parse");
        let Command::T1 {
            command: Tier1Command::SshConfig { name, write },
        } = cli.command
        else {
            panic!("expected tier1 ssh-config command");
        };
        assert_eq!(name, "foo");
        assert!(write);

        let cli = Cli::try_parse_from(["ods", "t1", "list", "--foreign"])
            .expect("foreign list should parse");
        let Command::T1 {
            command: Tier1Command::List { managed, foreign },
        } = cli.command
        else {
            panic!("expected tier1 list command");
        };
        assert!(!managed);
        assert!(foreign);
    }

    #[test]
    fn delete_parses_the_exact_name_and_instance_id() {
        let cli = Cli::try_parse_from([
            "ods",
            "t1",
            "delete",
            "--name",
            "foo-retired-20261216",
            "--instance",
            "exact-instance-id",
        ])
        .expect("delete command should parse");
        let Command::T1 {
            command:
                Tier1Command::Delete {
                    name,
                    instance,
                    retire_stale_record,
                },
        } = cli.command
        else {
            panic!("expected tier1 delete command");
        };

        assert_eq!(name, "foo-retired-20261216");
        assert_eq!(instance, "exact-instance-id");
        assert!(!retire_stale_record);
    }

    #[test]
    fn delete_has_no_all_selector() {
        let error = Cli::try_parse_from([
            "ods",
            "t1",
            "delete",
            "--name",
            "foo",
            "--instance",
            "exact-instance-id",
            "--all",
        ])
        .expect_err("--all must not exist");

        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    #[test]
    fn commands_fail_closed_without_required_host_input() {
        let run = |command| {
            run(Cli {
                profile: None,
                profile_path: None,
                command,
            })
        };

        assert!(run(Command::Status).is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Create {
                name: "foo".to_string(),
                gateway_name: None,
            }
        })
        .is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Verify {
                name: "foo".to_string()
            }
        })
        .is_err());
        assert!(run(Command::T1 {
            command: Tier1Command::Delete {
                name: "foo".to_string(),
                instance: "exact-instance-id".to_string(),
                retire_stale_record: false,
            }
        })
        .is_err());
    }

    #[test]
    fn migrate_parses_with_dry_run() {
        let cli = Cli::try_parse_from([
            "ods",
            "migrate",
            "--from-profile-path",
            "/tmp/profile",
            "--from-template",
            "tier1",
            "--catalog",
            "daily",
            "--to-template",
            "tier1",
            "--dry-run",
        ])
        .expect("migrate dry-run should parse");
        let Command::Migrate {
            from_profile_path,
            from_template,
            catalog,
            to_template,
            dry_run,
            execute,
        } = cli.command
        else {
            panic!("expected migrate command");
        };
        assert_eq!(from_profile_path, std::path::PathBuf::from("/tmp/profile"));
        assert_eq!(from_template, "tier1");
        assert_eq!(catalog, "daily");
        assert_eq!(to_template, "tier1");
        assert!(dry_run);
        assert!(!execute);
    }

    #[test]
    fn migrate_parses_with_execute() {
        let cli = Cli::try_parse_from([
            "ods",
            "migrate",
            "--from-profile-path",
            "/tmp/profile",
            "--from-template",
            "tier1",
            "--catalog",
            "daily",
            "--to-template",
            "tier1",
            "--execute",
        ])
        .expect("migrate execute should parse");
        assert!(matches!(
            cli.command,
            Command::Migrate {
                dry_run: false,
                execute: true,
                ..
            }
        ));
    }

    #[test]
    fn migrate_rejects_dry_run_and_execute_together() {
        let result = Cli::try_parse_from([
            "ods",
            "migrate",
            "--from-profile-path",
            "/tmp/profile",
            "--from-template",
            "tier1",
            "--catalog",
            "daily",
            "--to-template",
            "tier1",
            "--dry-run",
            "--execute",
        ]);
        assert!(result.is_err());
    }
}
