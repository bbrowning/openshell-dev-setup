use std::process::Command;

fn main() {
    let commit = std::env::var("ODS_GIT_SHA")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=ODS_BUILD_COMMIT={commit}");
    println!("cargo:rerun-if-env-changed=ODS_GIT_SHA");
}
