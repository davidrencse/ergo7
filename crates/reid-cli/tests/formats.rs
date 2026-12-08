#[path = "../../reid-os/tests/support/mod.rs"]
mod support;
use serde_json::{Value, json};
use std::process::{Command, Output};
use support::*;

fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_reid"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn inspect_lime_reports_ranges_holes_and_header_locations_without_a_profile() {
    let f = lime_fixture();
    let result = run(&[
        "inspect".as_ref(),
        "--image".as_ref(),
        f.image.path().as_os_str(),
        "--format".as_ref(),
        "lime".as_ref(),
        "--developer-mode".as_ref(),
    ]);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["schema"], "reid.image-layout/1");
    assert_eq!(report["ranges"].as_array().unwrap().len(), 3);
    assert_eq!(report["ranges"][1]["file_offset"], "0x4040");
    assert_eq!(report["interior_gaps"][0]["physical_start"], "0x5000");
    assert_eq!(report["headers"][2]["file_offset"], "0x5040");
    assert_eq!(report["source_identity_verified"], false);
}

#[test]
fn inspection_requires_explicit_developer_mode() {
    let f = lime_fixture();
    assert_eq!(
        run(&[
            "inspect".as_ref(),
            "--image".as_ref(),
            f.image.path().as_os_str(),
            "--format".as_ref(),
            "lime".as_ref()
        ])
        .status
        .code(),
        Some(4)
    );
}

#[test]
fn raw_inspection_requires_and_validates_an_explicit_map() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let map = dir.path().join("map.json");
    assert_eq!(
        run(&[
            "inspect".as_ref(),
            "--image".as_ref(),
            f.image.path().as_os_str(),
            "--format".as_ref(),
            "raw".as_ref(),
            "--developer-mode".as_ref()
        ])
        .status
        .code(),
        Some(3)
    );
    std::fs::write(&map, serde_json::to_vec(&f.profile.extents).unwrap()).unwrap();
    let result = run(&[
        "inspect".as_ref(),
        "--image".as_ref(),
        f.image.path().as_os_str(),
        "--format".as_ref(),
        "raw".as_ref(),
        "--map".as_ref(),
        map.as_os_str(),
        "--developer-mode".as_ref(),
    ]);
    assert_eq!(result.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["ranges"][0]["physical_start"], "0x1000");
    assert_eq!(report["ranges"][0]["file_offset"], "0x200");
    let mut map_data = serde_json::to_value(&f.profile.extents).unwrap();
    map_data[0]["length"] = json!(u64::MAX);
    std::fs::write(&map, serde_json::to_vec(&map_data).unwrap()).unwrap();
    assert_eq!(
        run(&[
            "inspect".as_ref(),
            "--image".as_ref(),
            f.image.path().as_os_str(),
            "--format".as_ref(),
            "raw".as_ref(),
            "--map".as_ref(),
            map.as_os_str(),
            "--developer-mode".as_ref()
        ])
        .status
        .code(),
        Some(3)
    );
}

#[test]
fn lime_analysis_exports_known_processes_and_verifies_the_new_container_offsets() {
    let f = lime_fixture();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.json");
    let symbols = dir.path().join("symbols.json");
    let output = dir.path().join("result.json");
    std::fs::write(&profile, serde_json::to_vec(&f.profile).unwrap()).unwrap();
    std::fs::write(&symbols, &f.symbols).unwrap();
    let args = [
        "analyze".as_ref(),
        "--image".as_ref(),
        f.image.path().as_os_str(),
        "--profile".as_ref(),
        profile.as_os_str(),
        "--symbols".as_ref(),
        symbols.as_os_str(),
        "--output".as_ref(),
        output.as_os_str(),
        "--developer-mode".as_ref(),
    ];
    let result = run(&args);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let result = reid_case::verify_export(&output, Some(f.image.path())).unwrap();
    let pids: Vec<_> = result["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["pid"]["value"].clone())
        .collect();
    assert_eq!(pids, vec![json!(0), json!(42), json!(1337)]);
    assert_eq!(
        result["processes"][1]["pid"]["data"][0]["file_offset"],
        "0x4158"
    );
    assert_eq!(result["image_layout"]["format"], "lime");
    assert_eq!(
        result["image_layout"]["headers"].as_array().unwrap().len(),
        3
    );
}

#[test]
fn inspection_budget_failure_produces_no_success_json() {
    let f = lime_fixture();
    let result = run(&[
        "inspect".as_ref(),
        "--image".as_ref(),
        f.image.path().as_os_str(),
        "--format".as_ref(),
        "lime".as_ref(),
        "--developer-mode".as_ref(),
        "--max-read-bytes".as_ref(),
        "31".as_ref(),
    ]);
    assert_eq!(result.status.code(), Some(6));
    assert!(result.stdout.is_empty());
}

#[test]
fn header_provenance_digest_is_checked_against_container_bytes() {
    let f = lime_fixture();
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("changed-header.json");
    let mut result = reid_os::analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    result["image_layout"]["headers"][0]["sha256"] = json!("sha256:incorrect");
    reid_case::write_export(&output, &result).unwrap();
    assert!(reid_case::verify_export(&output, None).is_ok());
    assert!(reid_case::verify_export(&output, Some(f.image.path())).is_err());
}
