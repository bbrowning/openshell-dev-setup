use std::{
    fs,
    path::{Path, PathBuf},
};

use ods::{
    host_state::{HostStateStore, Provenance, TransactionPhase},
    journal::{command_phase, JournalStore},
    lifecycle,
    manifest::{Manifest, Role},
    plan::{self, HostConfig, Plan, PlanCommand},
    status::{GatewaySandbox, MockOpenShell, OpenShellAdapter},
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const TEST_INSTANCE_ID: &str = "test-instance";
const DEFAULT_INSTANCE_ID: &str = "default-instance";

#[test]
fn create_skips_verified_provider_setup_and_stops_at_verifying() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter");
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");

    let summary = lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect("create test sandbox");

    assert_eq!(summary.instance_id, TEST_INSTANCE_ID);
    assert_eq!(summary.phase, TransactionPhase::Verifying);
    let expected_commands = rendered_plan
        .commands
        .iter()
        .filter(|command| {
            !matches!(
                command,
                PlanCommand::RenderProviderProfile { .. }
                    | PlanCommand::ProfileLint { .. }
                    | PlanCommand::ProfileImport { .. }
                    | PlanCommand::ProviderCreate { .. }
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(adapter.executed_plan_commands(), expected_commands);
    let journal = JournalStore::for_home(home.path())
        .read()
        .expect("read journal")
        .expect("journal");
    assert!(journal
        .commands
        .iter()
        .all(|command| command.completed_at.is_some()));
    assert!(!repository_root
        .join("providers/llm-selfhosted.profile.local.yaml")
        .exists());
    assert!(!repository_root
        .join("providers/llm-selfhosted-anthropic.profile.local.yaml")
        .exists());
    assert_sandboxes_untouched_and_test_managed(&adapter);
    assert_verifying_host_state(home.path(), &rendered_plan);

    drop(repository);
}

#[test]
fn create_runs_provider_setup_when_providers_are_missing() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_providers(Vec::new());
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");

    let summary = lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect("create test sandbox");

    assert_eq!(summary.instance_id, TEST_INSTANCE_ID);
    assert_eq!(summary.phase, TransactionPhase::Verifying);
    assert_eq!(adapter.executed_plan_commands(), rendered_plan.commands);
    assert!(repository_root
        .join("providers/llm-selfhosted.profile.local.yaml")
        .is_file());
    assert!(repository_root
        .join("providers/llm-selfhosted-anthropic.profile.local.yaml")
        .is_file());
    assert_verifying_host_state(home.path(), &rendered_plan);

    drop(repository);
}

#[test]
fn create_and_resume_default_use_a_distinct_name_and_leave_foreign_tier1_untouched() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_created_instance_id(DEFAULT_INSTANCE_ID);
    let rendered_plan = plan::render(&repository_root, &manifest, Role::Default, &host_config)
        .expect("rendered default plan");
    let physical_name = rendered_plan
        .commands
        .iter()
        .find_map(|command| match command {
            PlanCommand::SandboxCreate { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .expect("default physical name");
    assert_eq!(physical_name, "ods-tier1-default");

    let summary = lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Default,
        &adapter,
        &adapter,
    )
    .expect("create default sandbox");
    let commands_after_create = adapter.executed_plan_commands();

    assert_eq!(summary.instance_id, DEFAULT_INSTANCE_ID);
    assert_eq!(summary.phase, TransactionPhase::Verifying);
    let resumed = lifecycle::resume(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Default,
        &adapter,
        &adapter,
    )
    .expect("resume completed default creation");
    assert_eq!(resumed.instance_id, DEFAULT_INSTANCE_ID);
    assert_eq!(resumed.phase, TransactionPhase::Verifying);
    assert_eq!(adapter.executed_plan_commands(), commands_after_create);
    assert!(home
        .path()
        .join(".local/state/ods/journal-default.yaml")
        .is_file());
    assert_sandboxes_untouched_and_default_managed(&adapter);
    assert_default_verifying_host_state(home.path(), &rendered_plan);

    drop(repository);
}

#[test]
fn resume_continues_from_every_phase_boundary() {
    for phase in [
        TransactionPhase::RecordedPlan,
        TransactionPhase::Preflight,
        TransactionPhase::Creating,
        TransactionPhase::Uploading,
        TransactionPhase::Installing,
        TransactionPhase::AttachingProviders,
        TransactionPhase::Verifying,
    ] {
        resume_from_phase_boundary(phase);
    }
}

fn resume_from_phase_boundary(phase: TransactionPhase) {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");
    let target_index = rendered_plan
        .commands
        .iter()
        .position(|command| command_phase(command) == phase)
        .unwrap_or(rendered_plan.commands.len());
    let sandbox_create_index = rendered_plan
        .commands
        .iter()
        .position(|command| matches!(command, PlanCommand::SandboxCreate { .. }))
        .expect("sandbox-create command");
    prepare_journal_through_boundary(home.path(), &rendered_plan, target_index);

    let mut sandboxes = vec![foreign_tier1()];
    if target_index > sandbox_create_index {
        sandboxes.push(test_sandbox());
    }
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_created_instance_id(TEST_INSTANCE_ID)
        .with_sandboxes(sandboxes);

    let summary = lifecycle::resume(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .unwrap_or_else(|error| panic!("resume from {phase:?}: {error}"));

    assert_eq!(summary.instance_id, TEST_INSTANCE_ID);
    assert_eq!(summary.phase, TransactionPhase::Verifying);
    let expected_commands = rendered_plan
        .commands
        .iter()
        .skip(target_index)
        .filter(|command| {
            !matches!(
                command,
                PlanCommand::RenderProviderProfile { .. }
                    | PlanCommand::ProfileLint { .. }
                    | PlanCommand::ProfileImport { .. }
                    | PlanCommand::ProviderCreate { .. }
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(adapter.executed_plan_commands(), expected_commands);
    assert_sandboxes_untouched_and_test_managed(&adapter);
    assert_verifying_host_state(home.path(), &rendered_plan);

    drop(repository);
}

#[test]
fn resume_reconciles_the_instance_id_crash_window_without_rerunning_create() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let rendered_plan =
        plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan");
    let sandbox_create_index = rendered_plan
        .commands
        .iter()
        .position(|command| matches!(command, PlanCommand::SandboxCreate { .. }))
        .expect("sandbox-create command");
    prepare_journal_through_boundary(home.path(), &rendered_plan, sandbox_create_index);
    JournalStore::for_home(home.path())
        .record_instance_id(&rendered_plan, TEST_INSTANCE_ID, timestamp(2000))
        .expect("record instance ID without completing create");

    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_created_instance_id(TEST_INSTANCE_ID)
        .with_sandboxes(vec![foreign_tier1(), test_sandbox()]);
    let summary = lifecycle::resume(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect("resume crash window");

    assert_eq!(summary.phase, TransactionPhase::Verifying);
    let executed = adapter.executed_plan_commands();
    assert!(!executed
        .iter()
        .any(|command| matches!(command, PlanCommand::SandboxCreate { .. })));
    assert_eq!(executed, rendered_plan.commands[sandbox_create_index + 1..]);
    assert_verifying_host_state(home.path(), &rendered_plan);

    drop(repository);
}

#[test]
fn foreign_planned_name_blocks_create_without_journal_or_state_writes() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![
            foreign_tier1(),
            GatewaySandbox {
                id: "foreign-test-instance".to_string(),
                name: "ods-tier1-test".to_string(),
                phase: "Ready".to_string(),
                attached_providers: Vec::new(),
            },
        ]);

    let error = lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Test,
        &adapter,
        &adapter,
    )
    .expect_err("foreign planned name must block create");

    assert!(error.to_string().contains("foreign sandbox"), "{error}");
    assert!(adapter.executed_plan_commands().is_empty());
    assert!(!home.path().join(".local/state/ods/journal.yaml").exists());
    assert!(!home.path().join(".local/state/ods/state.yaml").exists());

    drop(repository);
}

#[test]
fn default_planned_name_collision_fails_closed_without_mutation() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let home = tempfile::tempdir().expect("temporary home");
    let adapter = MockOpenShell::pre_ods_repository(&repository_root, &manifest, &host_config)
        .expect("mock adapter")
        .with_sandboxes(vec![
            foreign_tier1(),
            GatewaySandbox {
                id: "foreign-default-instance".to_string(),
                name: "ods-tier1-default".to_string(),
                phase: "Ready".to_string(),
                attached_providers: Vec::new(),
            },
        ]);

    let error = lifecycle::create(
        &repository_root,
        &manifest,
        &host_config,
        home.path(),
        Role::Default,
        &adapter,
        &adapter,
    )
    .expect_err("default planned-name collision must block create");

    assert!(error.to_string().contains("foreign sandbox"), "{error}");
    assert!(adapter.executed_plan_commands().is_empty());
    assert!(!home
        .path()
        .join(".local/state/ods/journal-default.yaml")
        .exists());
    assert!(!home.path().join(".local/state/ods/state.yaml").exists());

    drop(repository);
}

fn prepare_journal_through_boundary(home: &Path, rendered_plan: &Plan, target_index: usize) {
    let store = JournalStore::for_home(home);
    store
        .initialize(rendered_plan, timestamp(1))
        .expect("initialize journal");
    let sandbox_create_index = rendered_plan
        .commands
        .iter()
        .position(|command| matches!(command, PlanCommand::SandboxCreate { .. }))
        .expect("sandbox-create command");

    for command_index in 0..target_index {
        if matches!(
            rendered_plan.commands[command_index],
            PlanCommand::SandboxCreate { .. }
        ) {
            store
                .record_instance_id(rendered_plan, TEST_INSTANCE_ID, timestamp(2000))
                .expect("record instance ID");
            store
                .complete_sandbox_create(rendered_plan, timestamp(2001))
                .expect("complete sandbox create");
        } else {
            store
                .complete_command(
                    rendered_plan,
                    command_index,
                    timestamp(if command_index < sandbox_create_index {
                        1000 + command_index as u64
                    } else {
                        3000 + command_index as u64
                    }),
                )
                .expect("complete command");
        }
    }
}

fn assert_verifying_host_state(home: &Path, rendered_plan: &Plan) {
    let state = HostStateStore::for_home(home)
        .read()
        .expect("read host state")
        .expect("host state");
    let role_state = state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Test)
        .expect("test role state");

    assert_eq!(role_state.instance_id, TEST_INSTANCE_ID);
    assert_eq!(role_state.provenance, Provenance::OdsCreated);
    assert_eq!(role_state.transaction_phase, TransactionPhase::Verifying);
    assert_eq!(role_state.manifest_digest, rendered_plan.manifest_digest);
    assert_eq!(
        role_state.plan_hash.as_ref(),
        Some(&rendered_plan.plan_hash)
    );
}

fn assert_default_verifying_host_state(home: &Path, rendered_plan: &Plan) {
    let state = HostStateStore::for_home(home)
        .read()
        .expect("read host state")
        .expect("host state");
    let role_state = state
        .roles
        .iter()
        .find(|role_state| role_state.role == Role::Default)
        .expect("default role state");

    assert_eq!(role_state.instance_id, DEFAULT_INSTANCE_ID);
    assert_eq!(role_state.provenance, Provenance::OdsCreated);
    assert_eq!(role_state.transaction_phase, TransactionPhase::Verifying);
    assert_eq!(role_state.manifest_digest, rendered_plan.manifest_digest);
    assert_eq!(
        role_state.plan_hash.as_ref(),
        Some(&rendered_plan.plan_hash)
    );
}

fn assert_sandboxes_untouched_and_test_managed(adapter: &MockOpenShell) {
    let sandboxes = adapter.list_sandboxes().expect("sandboxes");
    let foreign = sandboxes
        .iter()
        .find(|sandbox| sandbox.id == "pre-ods-tier1")
        .expect("foreign tier1");
    assert_eq!(foreign.name, "tier1");
    assert_eq!(foreign.attached_providers, Vec::<String>::new());
    assert!(sandboxes
        .iter()
        .any(|sandbox| sandbox.id == TEST_INSTANCE_ID && sandbox.name == "ods-tier1-test"));
}

fn assert_sandboxes_untouched_and_default_managed(adapter: &MockOpenShell) {
    let sandboxes = adapter.list_sandboxes().expect("sandboxes");
    let foreign = sandboxes
        .iter()
        .find(|sandbox| sandbox.id == "pre-ods-tier1")
        .expect("foreign tier1");
    assert_eq!(foreign.name, "tier1");
    assert_eq!(foreign.attached_providers, Vec::<String>::new());
    assert!(sandboxes
        .iter()
        .any(|sandbox| sandbox.id == DEFAULT_INSTANCE_ID && sandbox.name == "ods-tier1-default"));
}

fn foreign_tier1() -> GatewaySandbox {
    GatewaySandbox {
        id: "pre-ods-tier1".to_string(),
        name: "tier1".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn test_sandbox() -> GatewaySandbox {
    GatewaySandbox {
        id: TEST_INSTANCE_ID.to_string(),
        name: "ods-tier1-test".to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn repository_fixture() -> (tempfile::TempDir, PathBuf, Manifest, HostConfig) {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    let source_root = PathBuf::from(REPOSITORY_ROOT);
    fs::copy(
        source_root.join("ods.lock.yaml"),
        repository_root.join("ods.lock.yaml"),
    )
    .expect("copy manifest");
    for directory in ["providers", "policies", "guest"] {
        copy_tree(
            &source_root.join(directory),
            &repository_root.join(directory),
        );
    }

    let manifest = Manifest::load(&repository_root).expect("temporary repository manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    (repository, repository_root, manifest, host_config)
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create destination directory");
    for entry in fs::read_dir(source).expect("read source directory") {
        let entry = entry.expect("directory entry");
        let file_type = entry.file_type().expect("file type");
        let child_destination = destination.join(entry.file_name());
        if file_type.is_dir() {
            copy_tree(&entry.path(), &child_destination);
        } else if file_type.is_file() {
            fs::copy(entry.path(), child_destination).expect("copy file");
        }
    }
}

fn timestamp(value: u64) -> ods::host_state::Timestamp {
    ods::host_state::Timestamp {
        unix_seconds: value,
        nanoseconds: 0,
    }
}
