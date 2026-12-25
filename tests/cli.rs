use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use assert_cmd::Command;
use predicates::str::contains;

#[test]
fn help_lists_the_public_flags() {
    Command::cargo_bin("StaticRust")
        .expect("binary")
        .arg("--help")
        .assert()
        .success()
        .stdout(contains("--json"))
        .stdout(contains("--cli"))
        .stdout(contains("--strings"))
        .stdout(contains("--iocs"));
}

#[test]
fn version_is_printed() {
    Command::cargo_bin("StaticRust")
        .expect("binary")
        .arg("--version")
        .assert()
        .success()
        .stdout(contains("StaticRust"));
}

#[test]
fn cli_without_a_file_fails() {
    Command::cargo_bin("StaticRust")
        .expect("binary")
        .arg("--cli")
        .assert()
        .failure()
        .stderr(contains("file"));
}

#[test]
fn missing_path_is_a_read_error() {
    Command::cargo_bin("StaticRust")
        .expect("binary")
        .args(["--cli", "this-file-does-not-exist-StaticRust.exe"])
        .assert()
        .failure()
        .stderr(contains("failed to read"));
}

#[test]
fn short_mz_is_rejected_without_executing_it() {
    let path = temp_path();
    fs::write(&path, b"MZ").expect("write temp file");

    Command::cargo_bin("StaticRust")
        .expect("binary")
        .arg(&path)
        .args(["--json", "--strings", "--iocs"])
        .assert()
        .failure()
        .stderr(contains("truncated PE"));

    let _ = fs::remove_file(path);
}

fn temp_path() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!("StaticRust-cli-{nanos}.bin"))
}
