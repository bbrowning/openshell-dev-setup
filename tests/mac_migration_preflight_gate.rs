use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const REPOSITORY_ROOT: &str = env!("CARGO_MANIFEST_DIR");
const EXPECTED_ODS_SHA256: &str =
    "41a86e6235da965c52591beb7edaea30b05b042498f665051aeebf954ae6d926";
const FOREIGN_INSTANCE_ID: &str = "4071fa3f-2a21-4108-8d50-d122eafac2c8";

#[test]
fn migration_gate_accepts_only_the_read_only_preflight_and_preserves_state() {
    let repository_root = PathBuf::from(REPOSITORY_ROOT);
    let script_source = repository_root.join("scripts/mac-migration-preflight-gate.sh");
    let fixture = tempfile::tempdir().expect("temporary fixture root");
    let checkout = fixture.path().join("checkout");
    let home = fixture.path().join("home");
    let bin = fixture.path().join("bin");
    let temporary = fixture.path().join("tmp");
    let openshell_log = fixture.path().join("openshell-argv");
    let ods_log = fixture.path().join("ods-argv");

    for directory in [
        checkout.join("scripts"),
        checkout.join("policies"),
        home.clone(),
        bin.clone(),
        temporary.clone(),
    ] {
        fs::create_dir_all(&directory).expect("fixture directory");
    }
    for file in [
        checkout.join("ods.lock.yaml"),
        checkout.join("policies/tier1.yaml"),
    ] {
        fs::write(file, "fixture\n").expect("fixture file");
    }
    fs::copy(
        &script_source,
        checkout.join("scripts/mac-migration-preflight-gate.sh"),
    )
    .expect("gate script copy");

    let openshell = bin.join("openshell");
    fs::write(
        &openshell,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\ncase \"$*\" in\n  '--version') printf '%s\\n' 'openshell 0.1.11' ;;\n  'status -o json --workspace default --color never') printf '%s\\n' '{{\"gateway\":\"fixture\",\"server\":\"fixture\",\"status\":\"connected\",\"version\":\"0.1.11\"}}' ;;\n  'sandbox list -o json --page-size 100 --workspace default --color never') printf '%s\\n' '{{\"sandboxes\":[{{\"id\":\"{FOREIGN_INSTANCE_ID}\",\"name\":\"tier1\",\"workspace\":\"default\",\"phase\":\"Ready\",\"policy_hash\":\"foreign-policy\",\"attached_providers\":[]}},{{\"id\":\"managed-instance\",\"name\":\"ods-tier1-default\",\"workspace\":\"default\",\"phase\":\"Ready\",\"policy_hash\":\"managed-policy\",\"attached_providers\":[\"github\"]}}],\"next_page_token\":\"\"}}' ;;\n  'provider list -o json --page-size 100 --workspace default --color never') printf '%s\\n' '{{\"providers\":[{{\"id\":\"provider-instance\",\"name\":\"github\",\"type\":\"github\",\"workspace\":\"default\"}}],\"next_page_token\":\"\"}}' ;;\n  'policy get ods-tier1-default --base --workspace default -o json --color never') printf '%s\\n' '{{\"hash\":\"base-policy-hash\"}}' ;;\n  'policy get ods-tier1-default --full --workspace default -o json --color never') printf '%s\\n' '{{\"hash\":\"effective-policy-hash\"}}' ;;\n  *) printf '%s\\n' \"unexpected openshell command: $*\" >&2; exit 99 ;;\nesac\n",
            openshell_log.display()
        ),
    )
    .expect("openshell fixture");
    fs::set_permissions(&openshell, PermissionsExt::from_mode(0o755))
        .expect("openshell fixture mode");

    let ods = bin.join("ods");
    fs::write(
        &ods,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\ncase \"$*\" in\n  '--profile-path {} profile validate {}') printf '%s\\n' 'Profile valid.'; printf '%s\\n' 'Manifest digest: sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545' ;;\n  '--profile-path {} t1 migration-preflight --instance {}') printf '%s\\n' 'ods tier1 migration preflight plan'; printf '%s\\n' 'Mode: dry run; no mutation commands'; printf '%s\\n' 'Source instance ID: {}'; printf '%s\\n' 'Source physical name: tier1'; printf '%s\\n' 'Target instance ID: managed-instance'; printf '%s\\n' 'Target physical name: ods-tier1-default'; printf '%s\\n' 'Commands: 0'; printf '%s\\n' 'Preflight plan hash: sha256:fixture' ;;\n  *) printf '%s\\n' \"unexpected ods command: $*\" >&2; exit 99 ;;\nesac\n",
            ods_log.display(),
            checkout.display(),
            checkout.display(),
            checkout.display(),
            FOREIGN_INSTANCE_ID,
            FOREIGN_INSTANCE_ID,
        ),
    )
    .expect("ods fixture");
    fs::set_permissions(&ods, PermissionsExt::from_mode(0o755)).expect("ods fixture mode");

    write_executable(&bin.join("uname"), "#!/bin/sh\nprintf '%s\\n' Darwin\n");
    write_executable(
        &bin.join("git"),
        "#!/bin/sh\ncase \" $* \" in\n  *' rev-parse --is-inside-work-tree '*) printf '%s\\n' true ;;\n  *' status --porcelain '*) : ;;\n  *) printf '%s\\n' \"unexpected git command: $*\" >&2; exit 99 ;;\nesac\n",
    );
    write_executable(
        &bin.join("shasum"),
        concat!(
            "#!/bin/sh\nprintf '",
            "41a86e6235da965c52591beb7edaea30b05b042498f665051aeebf954ae6d926",
            "  %s\\n' \"$3\"\n",
        ),
    );
    write_executable(
        &bin.join("cmp"),
        "#!/bin/sh\n[ \"$#\" -eq 3 ] || exit 2\nif [ \"$(cat \"$2\")\" = \"$(cat \"$3\")\" ]; then exit 0; fi\nexit 1\n",
    );
    write_executable(&bin.join("diff"), "#!/bin/sh\nexit 1\n");

    let output = Command::new(checkout.join("scripts/mac-migration-preflight-gate.sh"))
        .env("HOME", &home)
        .env("TMPDIR", &temporary)
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").expect("PATH")),
        )
        .env("ODS", &ods)
        .env("CHECKOUT", &checkout)
        .output()
        .expect("migration gate process");

    let stdout = String::from_utf8(output.stdout).expect("gate stdout");
    let log_path = stdout
        .strip_prefix("PASS: Mac M5.2 migration-preflight acceptance gate. Complete log: ")
        .or_else(|| stdout.strip_prefix("FAIL: "))
        .map(|value| {
            value
                .rsplit_once("Complete log: ")
                .map(|(_, log)| log)
                .unwrap_or(value)
        })
        .expect("gate result prefix")
        .trim_end()
        .to_string();
    assert!(
        output.status.success(),
        "gate should pass\nstdout: {stdout}\nstderr: {}\nlog: {}",
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&log_path)
            .unwrap_or_else(|error| panic!("failed to read gate log {log_path}: {error}"))
    );
    assert!(
        stdout.starts_with("PASS: Mac M5.2 migration-preflight acceptance gate. Complete log: "),
        "{stdout}"
    );
    assert_eq!(stdout.lines().count(), 1, "{stdout}");

    let log = fs::read_to_string(&log_path)
        .unwrap_or_else(|error| panic!("failed to re-read gate log {log_path}: {error}"));
    assert!(
        log.contains("[gate] running the read-only migration preflight"),
        "{log}"
    );
    assert!(log.contains("Commands: 0"), "{log}");
    assert!(
        log.contains("[gate] gateway snapshot is unchanged"),
        "{log}"
    );
    assert!(
        log.contains("[gate] stable sandbox snapshot is unchanged"),
        "{log}"
    );
    assert!(
        log.contains("[gate] stable provider snapshot is unchanged"),
        "{log}"
    );
    assert!(
        log.contains("[gate] base-policy semantic hash snapshot is unchanged"),
        "{log}"
    );
    assert!(
        log.contains("[gate] effective-policy semantic hash snapshot is unchanged"),
        "{log}"
    );
    assert!(
        log.contains("[gate] ODS state snapshot is unchanged"),
        "{log}"
    );

    let openshell_commands = fs::read_to_string(&openshell_log).expect("OpenShell command log");
    assert!(
        !openshell_commands.contains("sandbox provider list"),
        "{openshell_commands}"
    );
    assert_eq!(
        openshell_commands
            .lines()
            .filter(|line| line.contains("migration-preflight"))
            .count(),
        0,
        "{openshell_commands}"
    );

    let ods_commands = fs::read_to_string(&ods_log).expect("ODS command log");
    let expected_preflight = format!(
        "--profile-path {} t1 migration-preflight --instance {}",
        checkout.display(),
        FOREIGN_INSTANCE_ID
    );
    assert_eq!(ods_commands.lines().count(), 2, "{ods_commands}");
    assert_eq!(
        ods_commands.lines().last(),
        Some(expected_preflight.as_str())
    );
    assert!(!ods_commands.contains(" t1 reconcile "), "{ods_commands}");
    assert!(!ods_commands.contains(" t1 verify "), "{ods_commands}");
    assert!(!ods_commands.contains(" delete "), "{ods_commands}");
    assert!(!ods_commands.contains(" create "), "{ods_commands}");

    let script = fs::read_to_string(&script_source).expect("gate script");
    assert!(script.contains(EXPECTED_ODS_SHA256));
    for forbidden in [
        " t1 reconcile ",
        " t1 verify ",
        " sandbox create ",
        " sandbox delete ",
        " sandbox provider list ",
        " policy set ",
        " t2 ",
        "scp ",
        "rsync ",
    ] {
        assert!(!script.contains(forbidden), "gate contains {forbidden}");
    }
}

#[test]
fn migration_gate_fails_closed_when_preflight_reports_a_command() {
    let fixture = tempfile::tempdir().expect("temporary fixture root");
    let checkout = fixture.path().join("checkout");
    let home = fixture.path().join("home");
    let bin = fixture.path().join("bin");
    let temporary = fixture.path().join("tmp");
    fs::create_dir_all(checkout.join("scripts")).expect("fixture script directory");
    fs::create_dir_all(&home).expect("fixture home directory");
    fs::create_dir_all(&bin).expect("fixture bin directory");
    fs::create_dir_all(&temporary).expect("fixture temporary directory");
    fs::write(checkout.join("ods.lock.yaml"), "fixture\n").expect("manifest fixture");
    fs::create_dir_all(checkout.join("policies")).expect("policy directory");
    fs::write(checkout.join("policies/tier1.yaml"), "fixture\n").expect("policy fixture");
    fs::copy(
        Path::new(REPOSITORY_ROOT).join("scripts/mac-migration-preflight-gate.sh"),
        checkout.join("scripts/mac-migration-preflight-gate.sh"),
    )
    .expect("gate script copy");

    let openshell = bin.join("openshell");
    fs::write(
        &openshell,
        "#!/bin/sh\ncase \"$*\" in\n  '--version') printf '%s\\n' 'openshell 0.1.11' ;;\n  'status -o json --workspace default --color never') printf '%s\\n' '{}' ;;\n  'sandbox list -o json --page-size 100 --workspace default --color never') printf '%s\\n' '{\"sandboxes\":[{\"id\":\"4071fa3f-2a21-4108-8d50-d122eafac2c8\",\"name\":\"tier1\",\"workspace\":\"default\",\"phase\":\"Ready\",\"policy_hash\":\"foreign-policy\",\"attached_providers\":[]},{\"id\":\"managed-instance\",\"name\":\"ods-tier1-default\",\"workspace\":\"default\",\"phase\":\"Ready\",\"policy_hash\":\"managed-policy\",\"attached_providers\":[\"github\"]}],\"next_page_token\":\"\"}' ;;\n  'provider list -o json --page-size 100 --workspace default --color never') printf '%s\\n' '{}' ;;\n  'policy get ods-tier1-default --base --workspace default -o json --color never') printf '%s\\n' '{}' ;;\n  'policy get ods-tier1-default --full --workspace default -o json --color never') printf '%s\\n' '{}' ;;\n  *) exit 99 ;;\nesac\n",
    )
    .expect("openshell fixture");
    fs::set_permissions(&openshell, PermissionsExt::from_mode(0o755))
        .expect("openshell fixture mode");

    let ods = bin.join("ods");
    fs::write(
        &ods,
        format!(
            "#!/bin/sh\ncase \"$*\" in\n  '--profile-path {} profile validate {}') printf '%s\\n' 'Profile valid.'; printf '%s\\n' 'Manifest digest: sha256:1dcd0a3f8f5f00f177a9b59c515969d59a8135e0623e5a2df57f7d046495e545' ;;\n  '--profile-path {} t1 migration-preflight --instance {}') printf '%s\\n' 'Source instance ID: {}'; printf '%s\\n' 'Target physical name: ods-tier1-default'; printf '%s\\n' 'Mode: dry run; no mutation commands'; printf '%s\\n' 'Commands: 1' ;;\n  *) exit 99 ;;\nesac\n",
            checkout.display(),
            checkout.display(),
            checkout.display(),
            FOREIGN_INSTANCE_ID,
            FOREIGN_INSTANCE_ID,
        ),
    )
    .expect("ods fixture");
    fs::set_permissions(&ods, PermissionsExt::from_mode(0o755)).expect("ods fixture mode");

    write_executable(&bin.join("uname"), "#!/bin/sh\nprintf '%s\\n' Darwin\n");
    write_executable(
        &bin.join("git"),
        "#!/bin/sh\ncase \" $* \" in\n  *' rev-parse --is-inside-work-tree '*) printf '%s\\n' true ;;\n  *' status --porcelain '*) : ;;\n  *) exit 99 ;;\nesac\n",
    );
    write_executable(
        &bin.join("shasum"),
        concat!(
            "#!/bin/sh\nprintf '",
            "41a86e6235da965c52591beb7edaea30b05b042498f665051aeebf954ae6d926",
            "  %s\\n' \"$3\"\n",
        ),
    );
    write_executable(
        &bin.join("cmp"),
        "#!/bin/sh\n[ \"$#\" -eq 3 ] || exit 2\nif [ \"$(cat \"$2\")\" = \"$(cat \"$3\")\" ]; then exit 0; fi\nexit 1\n",
    );
    write_executable(&bin.join("diff"), "#!/bin/sh\nexit 1\n");

    let output = Command::new(checkout.join("scripts/mac-migration-preflight-gate.sh"))
        .env("HOME", &home)
        .env("TMPDIR", &temporary)
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").expect("PATH")),
        )
        .env("ODS", &ods)
        .env("CHECKOUT", &checkout)
        .output()
        .expect("migration gate process");

    let stdout = String::from_utf8(output.stdout).expect("gate stdout");
    assert!(!output.status.success(), "{stdout}");
    assert!(
        stdout.starts_with("FAIL: preflight did not emit zero commands. Complete log: "),
        "{stdout}"
    );
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
}

fn write_executable(path: &Path, contents: &str) {
    fs::write(path, contents).expect("fixture executable");
    fs::set_permissions(path, PermissionsExt::from_mode(0o755)).expect("fixture executable mode");
}
