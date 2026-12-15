use ods::{
    host_state::{HostState, Provenance, ProviderIdentity, RoleState, Timestamp, TransactionPhase},
    manifest::{Digest, Role},
    occupancy::{check, ensure_create_allowed, Occupancy},
    status::GatewaySandbox,
};

fn digest(value: &str) -> Digest {
    Digest::try_from(value.to_string()).expect("digest")
}

fn host_state(role: Role, instance_id: &str) -> HostState {
    let timestamp = Timestamp {
        unix_seconds: 1,
        nanoseconds: 0,
    };
    HostState {
        schema_version: 1,
        roles: vec![RoleState {
            role,
            instance_id: instance_id.to_string(),
            provenance: Provenance::OdsCreated,
            transaction_phase: TransactionPhase::Complete,
            manifest_digest: digest(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
            plan_hash: Some(digest(
                "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            )),
            resolved_image_digest: digest(
                "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            ),
            provider_identities: Vec::<ProviderIdentity>::new(),
            approved_requests: Vec::new(),
            backup: None,
            created_at: timestamp,
            updated_at: timestamp,
        }],
    }
}

fn sandbox(id: &str, name: &str) -> GatewaySandbox {
    GatewaySandbox {
        id: id.to_string(),
        name: name.to_string(),
        phase: "Ready".to_string(),
        attached_providers: Vec::new(),
    }
}

#[test]
fn absent_role_allows_create() {
    let preflight = check(Role::Test, "ods-tier1-test", None, &[]).expect("absent occupancy");

    assert_eq!(preflight.classification, Occupancy::Absent);
    assert_eq!(preflight.selected_instance_id, None);
    assert!(preflight.create_allowed);
    ensure_create_allowed(Role::Test, "ods-tier1-test", None, &[])
        .expect("absent role allows create");
}

#[test]
fn managed_default_is_occupied() {
    let state = host_state(Role::Default, "instance-default");
    let sandboxes = [sandbox("instance-default", "ods-tier1-default")];
    let preflight = check(Role::Default, "ods-tier1-default", Some(&state), &sandboxes)
        .expect("managed default occupancy");

    assert_eq!(preflight.classification, Occupancy::ManagedDefault);
    assert_eq!(
        preflight.selected_instance_id.as_deref(),
        Some("instance-default")
    );
    assert!(!preflight.create_allowed);
    assert!(
        ensure_create_allowed(Role::Default, "ods-tier1-default", Some(&state), &sandboxes)
            .is_err()
    );
}

#[test]
fn managed_test_is_occupied() {
    let state = host_state(Role::Test, "instance-test");
    let sandboxes = [sandbox("instance-test", "ods-tier1-test")];
    let preflight = check(Role::Test, "ods-tier1-test", Some(&state), &sandboxes)
        .expect("managed test occupancy");

    assert_eq!(preflight.classification, Occupancy::ManagedTest);
    assert_eq!(
        preflight.selected_instance_id.as_deref(),
        Some("instance-test")
    );
    assert!(!preflight.create_allowed);
    assert!(ensure_create_allowed(Role::Test, "ods-tier1-test", Some(&state), &sandboxes).is_err());
}

#[test]
fn foreign_planned_name_blocks_create_and_is_never_selected() {
    let sandboxes = [sandbox("foreign-instance", "ods-tier1-test")];
    let preflight =
        check(Role::Test, "ods-tier1-test", None, &sandboxes).expect("foreign occupancy");

    assert_eq!(preflight.classification, Occupancy::Foreign);
    assert_eq!(preflight.selected_instance_id, None);
    assert!(!preflight.create_allowed);
    let error = ensure_create_allowed(Role::Test, "ods-tier1-test", None, &sandboxes)
        .expect_err("foreign name blocks create");
    assert!(error.to_string().contains("foreign sandbox"), "{error}");
}

#[test]
fn duplicate_names_and_ids_are_ambiguous() {
    let duplicate_names = [
        sandbox("instance-1", "ods-tier1-test"),
        sandbox("instance-2", "ods-tier1-test"),
    ];
    let preflight = check(Role::Test, "ods-tier1-test", None, &duplicate_names)
        .expect("duplicate name occupancy");
    assert_eq!(preflight.classification, Occupancy::DuplicateName);
    assert!(!preflight.create_allowed);

    let duplicate_ids = [
        sandbox("instance-1", "other-1"),
        sandbox("instance-1", "other-2"),
    ];
    let preflight =
        check(Role::Test, "ods-tier1-test", None, &duplicate_ids).expect("duplicate ID occupancy");
    assert_eq!(preflight.classification, Occupancy::DuplicateId);
    assert!(!preflight.create_allowed);
}

#[test]
fn exact_id_assigned_to_another_role_is_wrong_role() {
    let state = host_state(Role::Default, "instance-default");
    let sandboxes = [sandbox("instance-default", "ods-tier1-test")];
    let preflight = check(Role::Test, "ods-tier1-test", Some(&state), &sandboxes)
        .expect("wrong role occupancy");

    assert_eq!(preflight.classification, Occupancy::WrongRole);
    assert_eq!(preflight.selected_instance_id, None);
    assert!(!preflight.create_allowed);
    assert!(ensure_create_allowed(Role::Test, "ods-tier1-test", Some(&state), &sandboxes).is_err());
}

#[test]
fn exact_id_assigned_to_test_is_wrong_role_for_default() {
    let state = host_state(Role::Test, "instance-test");
    let sandboxes = [sandbox("instance-test", "ods-tier1-default")];
    let preflight = check(Role::Default, "ods-tier1-default", Some(&state), &sandboxes)
        .expect("wrong role occupancy for default");

    assert_eq!(preflight.classification, Occupancy::WrongRole);
    assert_eq!(preflight.selected_instance_id, None);
    assert!(!preflight.create_allowed);
    assert!(
        ensure_create_allowed(Role::Default, "ods-tier1-default", Some(&state), &sandboxes)
            .is_err()
    );
}

#[test]
fn an_unrelated_managed_default_does_not_block_test_create() {
    let state = host_state(Role::Default, "instance-default");
    let sandboxes = [sandbox("instance-default", "ods-tier1-default")];

    let preflight = check(Role::Test, "ods-tier1-test", Some(&state), &sandboxes)
        .expect("independent role occupancy");

    assert_eq!(preflight.classification, Occupancy::ManagedDefault);
    assert_eq!(preflight.selected_instance_id, None);
    assert!(preflight.create_allowed);
    ensure_create_allowed(Role::Test, "ods-tier1-test", Some(&state), &sandboxes)
        .expect("independent roles coexist");
}
