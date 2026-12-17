use std::path::PathBuf;

use ods::host_state::{
    HostState, HostStateStore, Provenance, RoleState, Timestamp, TransactionPhase,
};
use ods::manifest::{Digest, Manifest, Role};
use ods::tier1::{
    DeletionPolicy, Tier1Error, Tier1Sandbox, Tier1State, Tier1StateStore, Tier1TemplateManifest,
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn digest(character: char) -> Digest {
    Digest::try_from(format!(
        "sha256:{}{character}",
        character.to_string().repeat(63)
    ))
    .expect("valid digest")
}

fn timestamp() -> Timestamp {
    Timestamp {
        unix_seconds: 1,
        nanoseconds: 0,
    }
}

fn managed_id(character: char) -> String {
    format!("t1_{}", character.to_string().repeat(64))
}

fn legacy_role(role: Role, instance_id: &str) -> RoleState {
    RoleState {
        role,
        instance_id: instance_id.to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: digest('0'),
        plan_hash: Some(digest('1')),
        resolved_image_digest: digest('2'),
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        created_at: timestamp(),
        updated_at: timestamp(),
    }
}

fn legacy_state(roles: Vec<RoleState>) -> HostState {
    HostState {
        schema_version: 1,
        roles,
    }
}

#[test]
fn schema_v2_supports_zero_tier1_records() {
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());
    let state = store
        .try_mutate(|_| Ok(Tier1State::empty()))
        .expect("write empty state");

    assert_eq!(state.schema_version, 2);
    assert!(state.sandboxes.is_empty());
    assert!(matches!(
        state.find_by_name("foo"),
        Err(Tier1Error::NameNotFound { .. })
    ));
    assert_eq!(store.read().expect("read state").expect("state"), state);
}

#[test]
fn schema_v1_state_fails_closed() {
    let home = tempfile::tempdir().expect("home");
    let store = Tier1StateStore::for_home(home.path());
    let legacy = legacy_state(vec![legacy_role(Role::Default, "instance-default")]);
    let written = legacy.clone();
    HostStateStore::for_home(home.path())
        .try_mutate(move |_| Ok(written))
        .expect("write legacy state");

    let error = store.read().expect_err("schema v1 is not schema v2");
    assert!(
        error
            .to_string()
            .contains("named lifecycle requires schema v2 state"),
        "{error}"
    );
}

#[test]
fn records_can_be_renamed_and_the_freed_name_can_be_recreated() {
    let mut state = Tier1State::empty();
    let retired = Tier1Sandbox {
        managed_id: managed_id('a'),
        name: "foo".to_string(),
        gateway_name: "ods-foo-old".to_string(),
        instance_id: "instance-old".to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: digest('0'),
        template_name: "tier1".to_string(),
        template_digest: digest('3'),
        plan_hash: Some(digest('1')),
        resolved_image_digest: digest('2'),
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        restore: None,
        created_at: timestamp(),
        updated_at: timestamp(),
    };
    let retired_managed_id = retired.managed_id.clone();
    state.insert(retired).expect("insert old record");

    state
        .rename(&retired_managed_id, "foo-retired")
        .expect("rename old record");

    let mut replacement = state
        .find_by_instance("instance-old")
        .expect("old record")
        .clone();
    replacement.managed_id = managed_id('b');
    replacement.name = "foo".to_string();
    replacement.gateway_name = "ods-foo-new".to_string();
    replacement.instance_id = "instance-new".to_string();
    state.insert(replacement).expect("insert replacement");

    assert_eq!(
        state
            .find_by_name("foo")
            .expect("replacement uses the stable name")
            .instance_id,
        "instance-new"
    );
    assert_eq!(
        state
            .find_by_name("foo-retired")
            .expect("retired record remains")
            .instance_id,
        "instance-old"
    );
    assert!(matches!(
        state.rename(&managed_id('c'), "other"),
        Err(Tier1Error::ManagedIdNotFound { .. })
    ));
}

#[test]
fn state_indexes_fail_closed_on_duplicate_names_instances_and_managed_ids() {
    let mut state = Tier1State::empty();
    let first = Tier1Sandbox {
        managed_id: managed_id('a'),
        name: "foo".to_string(),
        gateway_name: "ods-foo".to_string(),
        instance_id: "instance-1".to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: digest('0'),
        template_name: "tier1".to_string(),
        template_digest: digest('3'),
        plan_hash: Some(digest('1')),
        resolved_image_digest: digest('2'),
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        restore: None,
        created_at: timestamp(),
        updated_at: timestamp(),
    };
    state.insert(first).expect("first record");

    let mut duplicate_name = state.sandboxes[0].clone();
    duplicate_name.managed_id = managed_id('b');
    duplicate_name.instance_id = "instance-2".to_string();
    let error = state
        .insert(duplicate_name.clone())
        .expect_err("duplicate name");
    assert!(error.to_string().contains("duplicate logical name"));

    let mut duplicate_instance = state.sandboxes[0].clone();
    duplicate_instance.name = "bar".to_string();
    duplicate_instance.managed_id = managed_id('b');
    duplicate_instance.name = "bar".to_string();
    duplicate_instance.instance_id = "instance-1".to_string();
    let error = state
        .insert(duplicate_instance.clone())
        .expect_err("duplicate instance");
    assert!(error.to_string().contains("duplicate instance ID"));

    let mut duplicate_managed_id = state.sandboxes[0].clone();
    duplicate_managed_id.name = "baz".to_string();
    duplicate_managed_id.instance_id = "instance-3".to_string();
    let error = state
        .insert(duplicate_managed_id)
        .expect_err("duplicate managed ID");
    assert!(error.to_string().contains("duplicate managed ID"));
    assert_eq!(state.sandboxes.len(), 1);
}

#[test]
fn name_lookup_fails_closed_on_ambiguity() {
    let mut state = Tier1State::empty();
    let mut first = Tier1Sandbox {
        managed_id: managed_id('a'),
        name: "foo".to_string(),
        gateway_name: "ods-foo".to_string(),
        instance_id: "instance-1".to_string(),
        provenance: Provenance::OdsCreated,
        transaction_phase: TransactionPhase::Complete,
        manifest_digest: digest('0'),
        template_name: "tier1".to_string(),
        template_digest: digest('3'),
        plan_hash: Some(digest('1')),
        resolved_image_digest: digest('2'),
        provider_identities: Vec::new(),
        approved_requests: Vec::new(),
        backup: None,
        restore: None,
        created_at: timestamp(),
        updated_at: timestamp(),
    };
    let second = {
        first.managed_id = managed_id('b');
        first.instance_id = "instance-2".to_string();
        first.clone()
    };
    state.sandboxes = vec![first, second];

    assert!(matches!(
        state.find_by_name("foo"),
        Err(Tier1Error::NameAmbiguous { .. })
    ));
}

#[test]
fn legacy_manifest_rolls_up_to_one_reusable_template() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let legacy = Manifest::load(&repository_root).expect("legacy manifest");
    let templates =
        Tier1TemplateManifest::from_legacy(&legacy, &repository_root).expect("templates");

    assert_eq!(templates.schema_version, 2);
    assert_eq!(templates.sandbox_templates.len(), 1);
    let template = templates.template("tier1").expect("template");
    assert_eq!(template.gateway_name_prefix, "ods-tier1");
    assert_eq!(template.deletion_policy, DeletionPolicy::Managed);
    assert_eq!(template.policy_variant.as_deref(), Some("tier1"));
    assert_eq!(template.providers.len(), 3);

    let serialized = serde_yaml::to_string(&templates).expect("serialize templates");
    let parsed = Tier1TemplateManifest::parse(&serialized).expect("parse templates");
    parsed
        .validate(&repository_root)
        .expect("validate templates");
    assert_eq!(parsed, templates);

    let mut duplicate = templates.clone();
    duplicate.sandbox_templates.push(template.clone());
    let error = duplicate
        .validate(&repository_root)
        .expect_err("duplicate template");
    assert!(error.to_string().contains("duplicate tier1 template"));
}
