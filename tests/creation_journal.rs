use std::path::PathBuf;

use ods::{
    host_state::Timestamp,
    journal::{command_phase, JournalStore, ResumePoint},
    manifest::{Digest, Manifest, Role},
    plan::{self, HostConfig, PlanCommand},
};

fn timestamp(unix_seconds: u64) -> Timestamp {
    Timestamp {
        unix_seconds,
        nanoseconds: 0,
    }
}

fn rendered_plan() -> plan::Plan {
    let repository_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest = Manifest::load(&repository_root).expect("repository manifest");
    let host_config = HostConfig::new("llm.example.internal").expect("host config");
    plan::render(&repository_root, &manifest, Role::Test, &host_config).expect("rendered plan")
}

fn replacement_digest(value: &str) -> Digest {
    Digest::try_from(value.to_string()).expect("replacement digest")
}

#[test]
fn journal_maps_every_plan_command_to_its_phase_and_index() {
    let plan = rendered_plan();
    let directory = tempfile::tempdir().expect("temporary state parent");
    let store = JournalStore::new(directory.path().join("ods"));
    let journal = store
        .initialize(&plan, timestamp(1))
        .expect("initialize journal");

    assert_eq!(journal.commands.len(), plan.commands.len());
    for (index, entry) in journal.commands.iter().enumerate() {
        assert_eq!(entry.command_index, index);
        assert_eq!(entry.phase, command_phase(&plan.commands[index]));
        assert_eq!(entry.completed_at, None);
    }

    assert_eq!(
        journal.resume_point(&plan).expect("initial resume point"),
        ResumePoint::Command {
            phase: command_phase(&plan.commands[0]),
            command_index: 0,
        }
    );
}

#[test]
fn resume_rejects_plan_hash_and_manifest_changes() {
    let plan = rendered_plan();
    let mut changed_plan = plan.clone();
    changed_plan.plan_hash = replacement_digest(
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    );
    let directory = tempfile::tempdir().expect("temporary state parent");
    let store = JournalStore::new(directory.path().join("ods"));
    store
        .initialize(&plan, timestamp(1))
        .expect("initialize journal");

    let plan_error = store
        .resume_point(&changed_plan)
        .expect_err("changed plan hash");
    assert!(plan_error.to_string().contains("plan hash"), "{plan_error}");

    changed_plan = plan.clone();
    changed_plan.manifest_digest = replacement_digest(
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    );
    let manifest_error = store
        .resume_point(&changed_plan)
        .expect_err("changed manifest digest");
    assert!(
        manifest_error.to_string().contains("manifest digest"),
        "{manifest_error}"
    );
}

#[test]
fn resume_rejects_duplicate_completions_and_gaps() {
    let plan = rendered_plan();
    let directory = tempfile::tempdir().expect("temporary state parent");
    let store = JournalStore::new(directory.path().join("ods"));
    store
        .initialize(&plan, timestamp(1))
        .expect("initialize journal");
    store
        .complete_command(&plan, 0, timestamp(2))
        .expect("complete first command");

    let duplicate = store
        .complete_command(&plan, 0, timestamp(3))
        .expect_err("duplicate completion");
    assert!(
        duplicate.to_string().contains("already complete"),
        "{duplicate}"
    );

    let gap = store
        .complete_command(&plan, 2, timestamp(3))
        .expect_err("gap completion");
    assert!(
        gap.to_string()
            .contains("completes before earlier commands"),
        "{gap}"
    );

    assert_eq!(
        store.resume_point(&plan).expect("resume point"),
        ResumePoint::Command {
            phase: command_phase(&plan.commands[1]),
            command_index: 1,
        }
    );
}

#[test]
fn sandbox_create_requires_an_immutable_instance_id() {
    let plan = rendered_plan();
    let sandbox_create_index = plan
        .commands
        .iter()
        .position(|command| matches!(command, PlanCommand::SandboxCreate { .. }))
        .expect("sandbox-create command");
    let directory = tempfile::tempdir().expect("temporary state parent");
    let store = JournalStore::new(directory.path().join("ods"));
    store
        .initialize(&plan, timestamp(1))
        .expect("initialize journal");

    for command_index in 0..sandbox_create_index {
        store
            .complete_command(&plan, command_index, timestamp(2 + command_index as u64))
            .expect("complete preflight command");
    }

    let missing_id = store
        .complete_sandbox_create(&plan, timestamp(100))
        .expect_err("missing instance ID");
    assert!(
        missing_id.to_string().contains("recorded instance ID"),
        "{missing_id}"
    );

    store
        .record_instance_id(&plan, "sandbox-1", timestamp(101))
        .expect("record instance ID");
    let changed_id = store
        .record_instance_id(&plan, "sandbox-2", timestamp(102))
        .expect_err("change instance ID");
    assert!(
        changed_id.to_string().contains("cannot change"),
        "{changed_id}"
    );

    store
        .complete_sandbox_create(&plan, timestamp(102))
        .expect("complete sandbox create");
    let journal = store.read().expect("read journal").expect("journal");
    assert_eq!(journal.instance_id.as_deref(), Some("sandbox-1"));
    assert_eq!(
        journal.resume_point(&plan).expect("resume point"),
        ResumePoint::Command {
            phase: command_phase(&plan.commands[sandbox_create_index + 1]),
            command_index: sandbox_create_index + 1,
        }
    );
}
