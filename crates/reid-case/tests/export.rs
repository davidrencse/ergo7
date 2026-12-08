use reid_case::*;
use serde_json::json;

#[test]
fn published_export_verifies_and_modification_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result.json");
    let result = json!({"schema":"reid.m1/1", "processes":[], "source_sha256":"example"});
    write_export(&path, &result).unwrap();
    assert_eq!(verify_export(&path, None).unwrap(), result);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    v["payload"]["source_sha256"] = json!("changed");
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(verify_export(&path, None).is_err());
}

#[test]
fn result_publication_never_overwrites_an_existing_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("image.raw");
    std::fs::write(&path, b"original evidence").unwrap();
    assert!(write_export(&path, &json!({"schema":"reid.m1/1"})).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"original evidence");
}

#[test]
fn malformed_and_duplicate_export_documents_reject() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result.json");
    for data in [
        b"{}".as_slice(),
        br#"{"payload":{},"payload":{},"export_sha256":"wrong"}"#,
    ] {
        std::fs::write(&path, data).unwrap();
        assert!(verify_export(&path, None).is_err());
    }
}
