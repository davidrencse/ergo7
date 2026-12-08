#[path = "../../reid-os/tests/support/mod.rs"]
mod support;
use reid_os::{Feature, analyze_features};
use serde_json::{Value, json};
use std::process::Command;
use support::*;

fn args(
    f: &Fixture,
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let profile = dir.join("profile.json");
    let symbols = dir.join("symbols.json");
    let output = dir.join("result.json");
    std::fs::write(&profile, serde_json::to_vec(&f.profile).unwrap()).unwrap();
    std::fs::write(&symbols, &f.symbols).unwrap();
    (profile, symbols, output)
}

#[test]
fn cli_exports_and_verifies_both_requested_inventories_from_lime() {
    let f = into_lime(modules_fixture());
    let dir = tempfile::tempdir().unwrap();
    let (profile, symbols, output) = args(&f, dir.path());
    let result = Command::new(env!("CARGO_BIN_EXE_reid"))
        .arg("analyze")
        .arg("--image")
        .arg(f.image.path())
        .arg("--profile")
        .arg(profile)
        .arg("--symbols")
        .arg(symbols)
        .arg("--output")
        .arg(&output)
        .arg("--developer-mode")
        .arg("--features")
        .arg("processes,modules")
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value = reid_case::verify_export(&output, Some(f.image.path())).unwrap();
    assert_eq!(value["processes"].as_array().unwrap().len(), 3);
    assert_eq!(value["modules"].as_array().unwrap().len(), 2);
    assert_eq!(value["modules"][0]["name"]["value"], "reid_alpha");
    assert_eq!(value["modules"][0]["base"]["value"], "0xffff800000500000");
}

#[test]
fn requesting_unavailable_modules_is_partial_instead_of_a_clean_empty_inventory() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let (profile, symbols, output) = args(&f, dir.path());
    let result = Command::new(env!("CARGO_BIN_EXE_reid"))
        .arg("analyze")
        .arg("--image")
        .arg(f.image.path())
        .arg("--profile")
        .arg(profile)
        .arg("--symbols")
        .arg(symbols)
        .arg("--output")
        .arg(&output)
        .arg("--developer-mode")
        .arg("--features")
        .arg("processes,modules")
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value = reid_case::verify_export(&output, Some(f.image.path())).unwrap();
    assert_eq!(
        value["feature_coverage"]["modules"]["status"],
        "unsupported"
    );
    assert_eq!(value["processes"].as_array().unwrap().len(), 3);
}

#[test]
fn module_only_cli_honors_its_separate_node_limit() {
    let f = modules_fixture();
    let dir = tempfile::tempdir().unwrap();
    let (profile, symbols, output) = args(&f, dir.path());
    let result = Command::new(env!("CARGO_BIN_EXE_reid"))
        .arg("analyze")
        .arg("--image")
        .arg(f.image.path())
        .arg("--profile")
        .arg(profile)
        .arg("--symbols")
        .arg(symbols)
        .arg("--output")
        .arg(&output)
        .arg("--developer-mode")
        .arg("--features")
        .arg("modules")
        .arg("--max-modules")
        .arg("1")
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value = reid_case::verify_export(&output, Some(f.image.path())).unwrap();
    assert_eq!(value["modules"].as_array().unwrap().len(), 1);
    assert_eq!(
        value["feature_coverage"]["processes"]["status"],
        "not_requested"
    );
}

#[test]
fn module_provenance_cannot_bypass_verification_by_recomputing_export_checksum() {
    let f = modules_fixture();
    let dir = tempfile::tempdir().unwrap();
    let original = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Modules],
    )
    .unwrap();
    for field in ["name", "base", "size"] {
        let path = dir.path().join(format!("{field}.json"));
        let mut result = original.clone();
        result["modules"][0][field]["data"][0]["file_offset"] = json!("0x7800");
        reid_case::write_export(&path, &result).unwrap();
        assert!(reid_case::verify_export(&path, None).is_ok());
        assert!(
            reid_case::verify_export(&path, Some(f.image.path())).is_err(),
            "ignored {field}"
        );
    }
}

#[test]
fn legacy_payload_version_cannot_silently_carry_unchecked_module_records() {
    let f = modules_fixture();
    let dir = tempfile::tempdir().unwrap();
    let mut result = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Modules],
    )
    .unwrap();
    result["schema"] = json!("reid.m1/1");
    assert!(reid_case::write_export(&dir.path().join("legacy.json"), &result).is_err());
}

#[test]
fn unsupported_result_versions_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let value: Value = json!({"schema":"reid.m9/1","processes":[],"modules":[]});
    assert!(reid_case::write_export(&dir.path().join("future.json"), &value).is_err());
}
