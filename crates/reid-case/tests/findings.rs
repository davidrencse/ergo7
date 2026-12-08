use reid_case::*;
use serde_json::{Value, json};

#[test]
fn findings_envelope_round_trips_and_detects_payload_modification() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("findings.json");
    let payload = json!({"schema":"reid.findings/1","findings":[]});
    write_findings(&path, &payload).unwrap();
    assert_eq!(read_findings(&path).unwrap(), payload);
    let mut document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    document["payload"]["findings"] = json!([{"changed":true}]);
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(read_findings(&path).is_err());
}

#[test]
fn findings_cannot_overwrite_existing_files_or_be_read_as_an_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("findings.json");
    std::fs::write(&path, b"original").unwrap();
    let payload = json!({"schema":"reid.findings/1","findings":[]});
    assert!(write_findings(&path, &payload).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    let other = dir.path().join("new-findings.json");
    write_findings(&other, &payload).unwrap();
    assert!(verify_export(&other, None).is_err());
}
