#[path = "../../reid-os/tests/support/mod.rs"]
mod support;
use serde_json::json;
use std::process::{Command, Output};
use support::*;

fn prepare() -> (
    Fixture,
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let f = modules_fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7940, KERNEL + 0x101000);
    std::fs::write(f.image.path(), raw).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let analysis = dir.path().join("analysis.json");
    let findings = dir.path().join("findings.json");
    let inventory = reid_os::analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[reid_os::Feature::Modules],
    )
    .unwrap();
    reid_case::write_export(&analysis, &inventory).unwrap();
    (f, dir, analysis, findings)
}
fn detect(analysis: &std::path::Path, findings: &std::path::Path, developer: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_reid"));
    command
        .arg("detect")
        .arg("--analysis")
        .arg(analysis)
        .arg("--output")
        .arg(findings);
    if developer {
        command.arg("--developer-mode");
    }
    command.output().unwrap()
}
fn verify(
    findings: &std::path::Path,
    analysis: &std::path::Path,
    image: &std::path::Path,
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_reid"))
        .arg("verify-findings")
        .arg("--result")
        .arg(findings)
        .arg("--analysis")
        .arg(analysis)
        .arg("--image")
        .arg(image)
        .output()
        .unwrap()
}

#[test]
fn detection_requires_developer_mode_and_preserves_existing_output() {
    let (_f, _dir, analysis, findings) = prepare();
    assert_eq!(detect(&analysis, &findings, false).status.code(), Some(4));
    assert!(!findings.exists());
    std::fs::write(&findings, b"keep me").unwrap();
    assert_ne!(detect(&analysis, &findings, true).status.code(), Some(0));
    assert_eq!(std::fs::read(findings).unwrap(), b"keep me");
}

#[test]
fn cli_detects_and_reproduces_a_source_linked_overlap() {
    let (f, _dir, analysis, findings) = prepare();
    let result = detect(&analysis, &findings, true);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = reid_case::read_findings(&findings).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["rule_id"], "REID-MODULE-OVERLAP");
    assert_eq!(
        verify(&findings, &analysis, f.image.path()).status.code(),
        Some(0)
    );
}

#[test]
fn recomputing_a_tampered_finding_checksum_does_not_pass_rule_reproduction() {
    let (f, dir, analysis, findings) = prepare();
    assert_eq!(detect(&analysis, &findings, true).status.code(), Some(0));
    let mut report = reid_case::read_findings(&findings).unwrap();
    report["findings"][0]["condition"]["end_exclusive"] = json!("0xdead");
    let changed = dir.path().join("changed.json");
    reid_case::write_findings(&changed, &report).unwrap();
    assert_eq!(
        verify(&changed, &analysis, f.image.path()).status.code(),
        Some(4)
    );
}

#[test]
fn a_different_linked_analysis_is_rejected_even_if_its_checksum_is_valid() {
    let (f, dir, analysis, findings) = prepare();
    assert_eq!(detect(&analysis, &findings, true).status.code(), Some(0));
    let mut payload = reid_case::verify_export(&analysis, None).unwrap();
    payload["analysis_fingerprint"] = json!(reid_model::digest(b"another run"));
    let changed = dir.path().join("other-analysis.json");
    reid_case::write_export(&changed, &payload).unwrap();
    assert_eq!(
        verify(&findings, &changed, f.image.path()).status.code(),
        Some(4)
    );
}

#[test]
fn analyzer_invalid_extents_produce_partial_findings_instead_of_failing_the_whole_detection() {
    let (f, _dir, analysis, findings) = prepare();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7840, u64::MAX - 4095);
    std::fs::write(f.image.path(), raw).unwrap();
    let inventory = reid_os::analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[reid_os::Feature::Modules],
    )
    .unwrap();
    let alternate = analysis.with_file_name("partial-analysis.json");
    reid_case::write_export(&alternate, &inventory).unwrap();
    let result = detect(&alternate, &findings, true);
    assert_eq!(
        result.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        verify(&findings, &alternate, f.image.path()).status.code(),
        Some(0)
    );
}
