use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use ods::{
    host_state::TransactionPhase,
    manifest::{Manifest, Role},
    plan::HostConfig,
    status::{
        expected_vm_image_identity, GatewaySandbox, MockOpenShell, OpenShellAdapter,
        VmImageIdentity,
    },
    tier1::{self, Tier1StateStore, Tier1TemplateManifest, Tier1VerificationStatus},
};
use sha2::{Digest as Sha256Digest, Sha256};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LLM_HOST: &str = "llm.internal.example.test";
const FOREIGN_INSTANCE_ID: &str = "pre-ods-tier1";

#[test]
fn delete_requires_exactly_one_managed_record() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    // Zero records: the name resolves to nothing and the gateway is never mutated.
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect_err("zero records must fail closed");
    assert!(error.to_string().contains("foo"));
    assert!(adapter.delete_calls().is_empty());
    assert!(adapter.stop_calls().is_empty());
    assert_eq!(
        adapter
            .list_sandboxes()
            .expect("gateway")
            .into_iter()
            .find(|sandbox| sandbox.id == FOREIGN_INSTANCE_ID)
            .expect("foreign source"),
        foreign_tier1()
    );

    // One record: the exact instance ID deletes it and removes the managed record.
    let record = create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );
    let delete_adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    )
    .expect("delete adapter");
    let summary = tier1::delete(home.path(), &delete_adapter, "foo", "foo-instance", false)
        .expect("delete the managed record");
    assert_eq!(summary.name, "foo");
    assert_eq!(summary.managed_id, record.managed_id);
    assert_eq!(summary.instance_id, "foo-instance");
    assert_eq!(
        delete_adapter.stop_calls(),
        vec!["foo-instance".to_string()]
    );
    assert_eq!(
        delete_adapter.delete_calls(),
        vec!["foo-instance".to_string()]
    );
    assert_eq!(
        delete_adapter.guest_sync_calls(),
        vec!["foo-instance".to_string()]
    );

    let state = store.read().expect("read state").expect("state");
    assert!(state.sandboxes.is_empty());
    assert_eq!(
        delete_adapter
            .list_sandboxes()
            .expect("gateway")
            .into_iter()
            .find(|sandbox| sandbox.id == FOREIGN_INSTANCE_ID)
            .expect("foreign source"),
        foreign_tier1()
    );

    // Deleting the same name again now fails closed.
    let error = tier1::delete(home.path(), &delete_adapter, "foo", "foo-instance", false)
        .expect_err("the record is gone");
    assert!(error.to_string().contains("foo"));

    drop(repository);
}

#[test]
fn delete_one_of_many_records_preserves_the_others() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    for (name, gateway_name, instance_id) in [
        ("foo", "ods-foo", "foo-instance"),
        ("bar", "ods-bar", "bar-instance"),
        ("baz", "ods-baz", "baz-instance"),
    ] {
        create_complete(
            &repository_root,
            &templates,
            &host_config,
            home.path(),
            name,
            Some(gateway_name),
            instance_id,
            vec![foreign_tier1()],
        );
    }

    let delete_adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
            managed_gateway(&manifest, "bar-instance", "ods-bar"),
            managed_gateway(&manifest, "baz-instance", "ods-baz"),
        ],
    )
    .expect("delete adapter");
    tier1::delete(home.path(), &delete_adapter, "bar", "bar-instance", false).expect("delete bar");

    let state = store.read().expect("read state").expect("state");
    let names: Vec<&str> = state
        .sandboxes
        .iter()
        .map(|sandbox| sandbox.name.as_str())
        .collect();
    assert_eq!(names, vec!["foo", "baz"]);
    let remaining: Vec<String> = delete_adapter
        .list_sandboxes()
        .expect("gateway")
        .into_iter()
        .map(|sandbox| sandbox.id)
        .collect();
    assert!(remaining.contains(&"foo-instance".to_string()));
    assert!(remaining.contains(&"baz-instance".to_string()));
    assert!(!remaining.contains(&"bar-instance".to_string()));
    assert!(remaining.contains(&FOREIGN_INSTANCE_ID.to_string()));

    drop(repository);
}

#[test]
fn delete_fails_closed_on_wrong_instance_id() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    for wrong_instance in [
        "bar-instance",
        FOREIGN_INSTANCE_ID,
        "ods-foo",
        "",
        "foo-instance-with trailing space",
    ] {
        let adapter = mock_adapter(
            &repository_root,
            &manifest,
            &host_config,
            vec![
                foreign_tier1(),
                managed_gateway(&manifest, "foo-instance", "ods-foo"),
            ],
        )
        .expect("adapter");
        let error = tier1::delete(home.path(), &adapter, "foo", wrong_instance, false)
            .expect_err("a mismatched instance ID must fail closed");
        assert!(error.to_string().contains("foo") || error.to_string().contains("instance"));
        assert!(adapter.stop_calls().is_empty());
        assert!(adapter.delete_calls().is_empty());
        assert!(adapter.guest_sync_calls().is_empty());
    }

    let state = store.read().expect("read state").expect("state");
    let record = state.find_by_name("foo").expect("record");
    assert_eq!(record.transaction_phase, TransactionPhase::Complete);

    drop(repository);
}

#[test]
fn delete_fails_closed_on_incomplete_transactions() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    // A freshly created record is in the verifying phase until it is verified.
    create_named(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect_err("an incomplete transaction must fail closed");
    assert!(error.to_string().contains("incomplete transaction phase"));
    assert!(adapter.stop_calls().is_empty());
    assert!(adapter.delete_calls().is_empty());
    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Verifying
    );

    drop(repository);
}

#[test]
fn delete_fails_closed_when_the_gateway_loses_the_exact_instance() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    // The gateway no longer reports the exact instance (deleted out of band).
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect_err("a missing gateway instance must fail closed");
    assert!(error.to_string().contains("foo-instance"));
    assert!(adapter.stop_calls().is_empty());
    assert!(adapter.delete_calls().is_empty());

    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Complete
    );

    drop(repository);
}

#[test]
fn delete_fails_closed_when_the_gateway_physical_name_drifted() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-renamed"),
        ],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect_err("a physical-name drift must fail closed");
    assert!(error.to_string().contains("ods-renamed"));
    assert!(adapter.stop_calls().is_empty());
    assert!(adapter.delete_calls().is_empty());

    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Complete
    );

    drop(repository);
}

#[test]
fn delete_fails_closed_on_ambiguous_gateway_summaries() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    // The gateway reports the exact instance more than once.
    let duplicate_id = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
            managed_gateway(&manifest, "foo-instance", "ods-foo-alt"),
        ],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &duplicate_id, "foo", "foo-instance", false)
        .expect_err("duplicate gateway instance IDs must fail closed");
    assert!(error.to_string().contains("foo-instance"));
    assert!(duplicate_id.delete_calls().is_empty());

    // The gateway reports the physical name more than once.
    let duplicate_name = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
            managed_gateway(&manifest, "other-instance", "ods-foo"),
        ],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &duplicate_name, "foo", "foo-instance", false)
        .expect_err("duplicate gateway physical names must fail closed");
    assert!(error.to_string().contains("ods-foo"));
    assert!(duplicate_name.delete_calls().is_empty());

    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Complete
    );

    drop(repository);
}

#[test]
fn delete_fails_closed_on_an_unsupported_gateway_phase() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    let mut stopped = gateway("foo-instance", "ods-foo");
    stopped.phase = "Stopped".to_string();
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1(), stopped],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect_err("a stopped sandbox outside a deletion transaction must fail closed");
    assert!(error.to_string().contains("Stopped"));
    assert!(adapter.delete_calls().is_empty());

    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Complete
    );

    drop(repository);
}

#[test]
fn delete_retires_a_renamed_record_and_frees_the_name() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    let old = create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo-old"),
        "old-instance",
        vec![foreign_tier1()],
    );
    tier1::rename(&store, "foo", "foo-retired-20261216").expect("rename the record");

    let delete_adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "old-instance", "ods-foo-old"),
        ],
    )
    .expect("delete adapter");
    let summary = tier1::delete(
        home.path(),
        &delete_adapter,
        "foo-retired-20261216",
        "old-instance",
        false,
    )
    .expect("delete the retired record");
    assert_eq!(summary.managed_id, old.managed_id);

    // The exact instance is gone from the gateway and the record is retired.
    assert!(!delete_adapter
        .list_sandboxes()
        .expect("gateway")
        .into_iter()
        .any(|sandbox| sandbox.id == "old-instance"));
    let state = store.read().expect("read state").expect("state");
    assert!(!state
        .sandboxes
        .iter()
        .any(|sandbox| sandbox.name == "foo-retired-20261216"));

    // The logical name can be reused for the replacement record.
    let replacement = create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo-new"),
        "new-instance",
        vec![foreign_tier1()],
    );
    assert_ne!(replacement.instance_id, old.instance_id);

    drop(repository);
}

#[test]
fn delete_resumes_a_partially_failed_retirement() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    // Simulate a crash after the tombstone was written but the gateway was never mutated.
    tombstone(&store, "foo");
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    )
    .expect("adapter");
    tier1::delete(home.path(), &adapter, "foo", "foo-instance", false)
        .expect("resume the retirement");
    assert_eq!(adapter.guest_sync_calls(), vec!["foo-instance".to_string()]);
    assert_eq!(adapter.stop_calls(), vec!["foo-instance".to_string()]);
    assert_eq!(adapter.delete_calls(), vec!["foo-instance".to_string()]);
    let state = store.read().expect("read state").expect("state");
    assert!(!state
        .sandboxes
        .iter()
        .any(|sandbox| sandbox.instance_id == "foo-instance"));

    // Simulate a crash after the gateway deletion but before the record removal.
    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "bar",
        Some("ods-bar"),
        "bar-instance",
        vec![foreign_tier1()],
    );
    tombstone(&store, "bar");
    let gateway_without_bar = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("gateway");
    tier1::delete(
        home.path(),
        &gateway_without_bar,
        "bar",
        "bar-instance",
        false,
    )
    .expect("complete the interrupted retirement");
    assert!(gateway_without_bar.guest_sync_calls().is_empty());
    assert!(gateway_without_bar.stop_calls().is_empty());
    assert!(gateway_without_bar.delete_calls().is_empty());
    let state = store.read().expect("read state").expect("state");
    assert!(!state
        .sandboxes
        .iter()
        .any(|sandbox| sandbox.instance_id == "bar-instance"));

    // A tombstoned record whose sandbox was stopped before the crash resumes
    // with only the delete step; sync and stop are not repeated.
    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "baz",
        Some("ods-baz"),
        "baz-instance",
        vec![foreign_tier1()],
    );
    tombstone(&store, "baz");
    let mut stopped = gateway("baz-instance", "ods-baz");
    stopped.phase = "Stopped".to_string();
    let stopped_adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1(), stopped],
    )
    .expect("adapter");
    tier1::delete(home.path(), &stopped_adapter, "baz", "baz-instance", false)
        .expect("delete the stopped sandbox");
    assert!(stopped_adapter.guest_sync_calls().is_empty());
    assert!(stopped_adapter.stop_calls().is_empty());
    assert_eq!(
        stopped_adapter.delete_calls(),
        vec!["baz-instance".to_string()]
    );

    drop(repository);
}

#[test]
fn delete_resume_still_fails_closed_on_wrong_instance() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );
    tombstone(&store, "foo");

    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "wrong-instance", false)
        .expect_err("the safety token must still match the record");
    assert!(error.to_string().contains("wrong-instance"));
    assert!(adapter.delete_calls().is_empty());

    // The tombstone is preserved when the gateway still reports the sandbox.
    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Deleting
    );

    drop(repository);
}

#[test]
fn delete_removes_the_managed_record_and_preserves_the_foreign_source() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    // Sanity check: the managed record exists while the foreign source has no record.
    let state = store.read().expect("read state").expect("state");
    assert_eq!(state.sandboxes.len(), 1);
    drop(state);

    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    )
    .expect("adapter");
    tier1::delete(home.path(), &adapter, "foo", "foo-instance", false).expect("delete foo");

    let state = store.read().expect("read state").expect("state");
    assert!(state.sandboxes.is_empty());
    assert_eq!(
        adapter
            .list_sandboxes()
            .expect("gateway")
            .into_iter()
            .collect::<Vec<_>>(),
        vec![foreign_tier1()]
    );

    drop(repository);
}

#[test]
fn retire_stale_record_removes_a_complete_record_whose_instance_is_gone() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("adapter");
    let summary =
        tier1::delete(home.path(), &adapter, "foo", "foo-instance", true).expect("retire");
    assert!(summary.record_only);
    assert!(adapter.guest_sync_calls().is_empty());
    assert!(adapter.stop_calls().is_empty());
    assert!(adapter.delete_calls().is_empty());

    let state = store.read().expect("read state").expect("state");
    assert!(!state.sandboxes.iter().any(|sandbox| sandbox.name == "foo"));
    assert_eq!(
        adapter
            .list_sandboxes()
            .expect("gateway")
            .into_iter()
            .collect::<Vec<_>>(),
        vec![foreign_tier1()]
    );

    drop(repository);
}

#[test]
fn retire_stale_record_does_not_bypass_safety_checks() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    // Wrong instance ID: fails closed even with the flag.
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "wrong-instance", true)
        .expect_err("wrong instance must fail closed");
    assert!(error.to_string().contains("wrong-instance"));
    assert!(adapter.delete_calls().is_empty());

    // Ambiguous gateway summaries: fails closed even with the flag.
    let ambiguous = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
            managed_gateway(&manifest, "foo-instance", "ods-foo-alt"),
        ],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &ambiguous, "foo", "foo-instance", true)
        .expect_err("ambiguous summaries must fail closed");
    assert!(error.to_string().contains("foo-instance"));
    assert!(ambiguous.delete_calls().is_empty());

    // The record is still intact.
    let state = store.read().expect("read state").expect("state");
    assert_eq!(
        state.find_by_name("foo").expect("record").transaction_phase,
        TransactionPhase::Complete
    );

    // Incomplete transaction: fails closed even with the flag.
    let verifying = store
        .try_mutate(|state| {
            let mut state = state.expect("state");
            let target = state
                .sandboxes
                .iter_mut()
                .find(|sandbox| sandbox.name == "foo")
                .expect("record");
            target.transaction_phase = TransactionPhase::Verifying;
            Ok(state)
        })
        .expect("mutate");
    drop(verifying);
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![foreign_tier1()],
    )
    .expect("adapter");
    let error = tier1::delete(home.path(), &adapter, "foo", "foo-instance", true)
        .expect_err("an incomplete transaction must fail closed");
    assert!(error.to_string().contains("incomplete transaction phase"));
    assert!(store
        .read()
        .expect("read state")
        .expect("state")
        .sandboxes
        .iter()
        .any(|sandbox| sandbox.name == "foo"));

    drop(repository);
}

#[test]
fn retire_stale_record_flag_does_not_change_a_live_deletion() {
    let (repository, repository_root, manifest, host_config) = repository_fixture();
    let templates =
        Tier1TemplateManifest::load_transitional(&repository_root).expect("tier1 templates");
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());

    create_complete(
        &repository_root,
        &templates,
        &host_config,
        home.path(),
        "foo",
        Some("ods-foo"),
        "foo-instance",
        vec![foreign_tier1()],
    );

    // The flag has no effect while the gateway still reports the exact instance.
    let adapter = mock_adapter(
        &repository_root,
        &manifest,
        &host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, "foo-instance", "ods-foo"),
        ],
    )
    .expect("adapter");
    let summary = tier1::delete(home.path(), &adapter, "foo", "foo-instance", true)
        .expect("delete the live sandbox");
    assert!(!summary.record_only);
    assert_eq!(adapter.stop_calls(), vec!["foo-instance".to_string()]);
    assert_eq!(adapter.delete_calls(), vec!["foo-instance".to_string()]);
    let state = store.read().expect("read state").expect("state");
    assert!(!state.sandboxes.iter().any(|sandbox| sandbox.name == "foo"));

    drop(repository);
}

fn tombstone(store: &Tier1StateStore, name: &str) {
    store
        .try_mutate(|state| {
            let mut state = state.expect("state");
            let target = state
                .sandboxes
                .iter_mut()
                .find(|sandbox| sandbox.name == name)
                .expect("record");
            target.transaction_phase = TransactionPhase::Deleting;
            Ok(state)
        })
        .expect("tombstone the record");
}

fn create_complete(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    name: &str,
    gateway_name: Option<&str>,
    instance_id: &str,
    initial_sandboxes: Vec<GatewaySandbox>,
) -> ods::tier1::Tier1Sandbox {
    let record = create_named(
        repository_root,
        templates,
        host_config,
        home,
        name,
        gateway_name,
        instance_id,
        initial_sandboxes,
    );
    let manifest = Manifest::load(repository_root).expect("manifest");
    let adapter = healthy_adapter(
        repository_root,
        &manifest,
        host_config,
        vec![
            foreign_tier1(),
            managed_gateway(&manifest, instance_id, gateway_name.expect("gateway name")),
        ],
    );
    let report = tier1::verify(
        repository_root,
        templates,
        host_config,
        home,
        &adapter,
        name,
    )
    .expect("verify record");
    assert_eq!(report.status, Tier1VerificationStatus::Healthy);
    let store = Tier1StateStore::for_home(home);
    let state = store.read().expect("read state").expect("state");
    state
        .sandboxes
        .into_iter()
        .find(|sandbox| sandbox.managed_id == record.managed_id)
        .expect("record present")
}

fn create_named(
    repository_root: &Path,
    templates: &Tier1TemplateManifest,
    host_config: &HostConfig,
    home: &Path,
    name: &str,
    gateway_name: Option<&str>,
    instance_id: &str,
    initial_sandboxes: Vec<GatewaySandbox>,
) -> ods::tier1::Tier1CreateSummary {
    let manifest = Manifest::load(repository_root).expect("manifest");
    let adapter = mock_adapter(repository_root, &manifest, host_config, initial_sandboxes)
        .expect("create adapter")
        .with_created_instance_id(instance_id);
    let summary = tier1::create(
        repository_root,
        templates,
        host_config,
        home,
        name,
        gateway_name,
        &adapter,
        &adapter,
    )
    .unwrap_or_else(|error| panic!("create {name}: {error}"));
    assert_eq!(summary.instance_id, instance_id);
    assert_eq!(summary.transaction_phase, TransactionPhase::Verifying);
    summary
}

fn mock_adapter(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    sandboxes: Vec<GatewaySandbox>,
) -> Result<MockOpenShell, ods::status::StatusError> {
    MockOpenShell::pre_ods_repository(repository_root, manifest, host_config)
        .map(|adapter| adapter.with_sandboxes(sandboxes))
}

fn healthy_adapter(
    repository_root: &Path,
    manifest: &Manifest,
    host_config: &HostConfig,
    sandboxes: Vec<GatewaySandbox>,
) -> MockOpenShell {
    let adapter = mock_adapter(repository_root, manifest, host_config, sandboxes)
        .expect("healthy adapter")
        .with_base_policy(base_policy_text(repository_root, manifest))
        .with_effective_policy(effective_policy_text(manifest))
        .with_tool_versions(tool_json(repository_root));
    let mut adapter = with_guest_files(adapter, repository_root, manifest);
    let managed_ids = adapter
        .list_sandboxes()
        .expect("sandboxes")
        .into_iter()
        .map(|sandbox| sandbox.id)
        .filter(|id| id != FOREIGN_INSTANCE_ID)
        .collect::<Vec<_>>();
    for instance_id in managed_ids {
        adapter = adapter.with_vm_image_identity_for_sandbox(
            instance_id,
            expected_identity(manifest, host_config),
        );
    }
    adapter
}

fn with_guest_files(
    mut adapter: MockOpenShell,
    repository_root: &Path,
    manifest: &Manifest,
) -> MockOpenShell {
    let mut files = vec![manifest.guest_adapter.clone()];
    files.extend(manifest.guest_files.iter().cloned());
    for file in files {
        let source = file.source.as_ref().trim_start_matches("repo://");
        let contents = fs::read(repository_root.join(source)).expect("guest file");
        let hash = format!("sha256:{:x}", Sha256::digest(&contents));
        adapter = adapter.with_guest_file(file.destination.as_ref(), hash, file.mode.as_ref());
    }
    adapter
}

fn expected_identity(manifest: &Manifest, host_config: &HostConfig) -> VmImageIdentity {
    VmImageIdentity {
        image_reference: manifest.image_reference(),
        image_identity: expected_vm_image_identity(
            &manifest.openshell_cli.version,
            &manifest.image.index_digest,
            &host_config.vm.image_account,
        ),
    }
}

fn base_policy_text(repository_root: &Path, manifest: &Manifest) -> String {
    let policy = manifest.role_policy(Role::Default).expect("default policy");
    let path = policy.source.as_ref().trim_start_matches("repo://");
    fs::read_to_string(repository_root.join(path)).expect("base policy")
}

fn effective_policy_text(manifest: &Manifest) -> String {
    let mut policy = String::from(
        "version: 1\nnetwork_policies:\n  web_broad:\n    name: web-broad-https\n  mise_tooling:\n    name: mise-tooling\n",
    );
    for provider in &manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers
    {
        let key = provider
            .provider_name
            .chars()
            .map(|character| {
                if character.is_ascii_alphanumeric() || character == '_' {
                    character.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect::<String>()
            .trim_matches('_')
            .to_string();
        policy.push_str(&format!("  _provider_{key}:\n    name: _provider_{key}\n"));
    }
    policy
}

fn tool_json(repository_root: &Path) -> String {
    let config_text =
        fs::read_to_string(repository_root.join("guest/mise/config.toml")).expect("mise config");
    let config: toml::Table = toml::from_str(&config_text).expect("parse mise config");
    let tools = config
        .get("tools")
        .and_then(toml::Value::as_table)
        .expect("tools table");
    let mut output = String::from("{");
    for (index, (name, expected)) in tools.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        let expected = expected.as_str().expect("tool version");
        output.push_str(&format!(
            "\"{name}\":[{{\"version\":\"1.0.0\",\"requested_version\":\"{expected}\",\"installed\":true,\"active\":true}}]"
        ));
    }
    output.push_str("}\n");
    output
}

fn foreign_tier1() -> GatewaySandbox {
    gateway(FOREIGN_INSTANCE_ID, "tier1")
}

fn gateway(instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

fn managed_gateway(manifest: &Manifest, instance_id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: instance_id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: provider_names(manifest).into_iter().collect(),
    }
}

fn provider_names(manifest: &Manifest) -> BTreeSet<String> {
    manifest
        .roles
        .iter()
        .find(|role| role.role == Role::Default)
        .expect("default role")
        .providers
        .iter()
        .map(|provider| provider.provider_name.clone())
        .collect()
}

fn repository_fixture() -> (tempfile::TempDir, PathBuf, Manifest, HostConfig) {
    let repository = tempfile::tempdir().expect("temporary repository");
    let repository_root = repository.path().to_path_buf();
    copy_repository_fixture(Path::new(REPOSITORY_ROOT), &repository_root);
    let manifest = Manifest::load(&repository_root).expect("temporary manifest");
    let host_config = HostConfig::new(LLM_HOST).expect("host config");
    (repository, repository_root, manifest, host_config)
}

fn copy_repository_fixture(source_root: &Path, destination_root: &Path) {
    fs::copy(
        source_root.join("ods.lock.yaml"),
        destination_root.join("ods.lock.yaml"),
    )
    .expect("copy manifest");
    for directory in ["providers", "policies", "guest"] {
        copy_tree(
            &source_root.join(directory),
            &destination_root.join(directory),
        );
    }
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create destination");
    for entry in fs::read_dir(source).expect("read source") {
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
