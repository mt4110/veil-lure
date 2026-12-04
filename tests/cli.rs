//! CLI integration tests checking subcommands and exit code conventions.

mod support;

use std::fs;
use std::process::Command;

use veil_lure::canary::MatchedVia;
use veil_lure::core::{EventId, InstanceId, RequestView};
use veil_lure::detect::{Signal, SignalKind};
use veil_lure::evidence::EvidenceEvent;

use support::temp_dir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_veil-lure")
}

#[test]
fn help_and_version_exit_zero_while_unknown_args_exit_two() {
    let help = Command::new(bin_path())
        .arg("--help")
        .output()
        .expect("run");
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("check-config"));

    let ver = Command::new(bin_path())
        .arg("--version")
        .output()
        .expect("run");
    assert_eq!(ver.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&ver.stdout)
            .contains(concat!("veil-lure ", env!("CARGO_PKG_VERSION")))
    );

    let bad = Command::new(bin_path())
        .arg("--bogus")
        .output()
        .expect("run");
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn check_config_validates_example_toml_offline() {
    let out = Command::new(bin_path())
        .args(["check-config", "-c", "examples/lure.toml"])
        .output()
        .expect("run");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("config ok"));

    let dir = temp_dir("cli_bad_cfg");
    let bad_cfg = dir.join("bad.toml");
    fs::write(&bad_cfg, "bind_addr = \"0.0.0.0\"\n").expect("write");
    let fail = Command::new(bin_path())
        .args(["check-config", "-c"])
        .arg(&bad_cfg)
        .output()
        .expect("run");
    assert_eq!(fail.status.code(), Some(1));
}

#[test]
fn verify_log_exits_zero_for_valid_log_and_one_for_corrupted_log() {
    let dir = temp_dir("cli_verify_log");
    let good = dir.join("good.jsonl");
    let req = RequestView::new("GET", "/_canary/x", None, None, "127.0.0.1:1", None);
    let sig = Signal::new(
        "canary_token",
        SignalKind::CanaryFollowed,
        Some(MatchedVia::Query),
    );
    let event = EvidenceEvent::from_signal(
        EventId::new("evt-cli"),
        1_700_000_000_000,
        InstanceId::new("inst-cli"),
        "canary",
        None,
        &sig,
        &req,
    );
    fs::write(&good, format!("{}\n", event.to_safe_json_line().unwrap())).expect("write");

    let ok = Command::new(bin_path())
        .args(["verify-log"])
        .arg(&good)
        .output()
        .expect("run");
    assert_eq!(ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("1 records verified"));

    let bad = dir.join("bad.jsonl");
    fs::write(&bad, "{not json}\n").expect("write");
    let fail = Command::new(bin_path())
        .args(["verify-log"])
        .arg(&bad)
        .output()
        .expect("run");
    assert_eq!(fail.status.code(), Some(1));
}
