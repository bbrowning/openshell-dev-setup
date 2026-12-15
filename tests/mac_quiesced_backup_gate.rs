use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const FOREIGN_INSTANCE_ID: &str = "4071fa3f-2a21-4108-8d50-d122eafac2c8";

#[test]
fn quiesced_backup_gate_contract_preserves_both_sandboxes() {
    let script = PathBuf::from(REPOSITORY_ROOT).join("scripts/mac-quiesced-backup-gate.sh");
    let contents = fs::read_to_string(&script).expect("quiesced backup gate script");
    let metadata = fs::metadata(&script).expect("gate script metadata");

    assert_eq!(metadata.permissions().mode() & 0o777, 0o755);
    assert!(contents.contains(&format!(
        "EXPECTED_SOURCE_INSTANCE_ID={FOREIGN_INSTANCE_ID}"
    )));
    assert!(contents.contains("MANAGED_NAME=ods-tier1-default"));
    assert!(contents.contains("ODS=<binary-path>, CHECKOUT=<profile-path>, and SOURCE_INSTANCE_ID=<exact-id> are required"));
    assert!(contents.contains("t1 migration-preflight --instance \"$SOURCE_INSTANCE_ID\""));
    assert!(contents.contains("t1 backup --instance \"$SOURCE_INSTANCE_ID\""));
    assert!(contents
        .contains("BACKUP_ROOT=\"$HOME/.local/state/ods/backups/tier1/$SOURCE_INSTANCE_ID\""));
    assert!(contents.contains("/usr/bin/tar -tf \"$ARCHIVE\""));
    assert!(contents.contains("Quiescence passes: 3"));
    assert!(contents.contains("Mode: read-only source; host backup only"));
    assert!(contents.contains("the exact foreign instance was not preserved exactly once"));
    assert!(contents.contains("the managed default was not preserved exactly once"));

    for forbidden in [
        "t1 create",
        "t1 reconcile",
        "t1 delete",
        "t1 adopt",
        "mac-gate.sh",
        "tar -x",
        "--instance tier1",
    ] {
        assert!(!contents.contains(forbidden), "gate contains {forbidden}");
    }
}
