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
fn default_analysis_refuses_unisolated_execution() {
    let result = run(&[
        "analyze".as_ref(),
        "--image".as_ref(),
        "missing".as_ref(),
        "--profile".as_ref(),
        "missing".as_ref(),
        "--symbols".as_ref(),
        "missing".as_ref(),
        "--output".as_ref(),
        "missing".as_ref(),
    ]);
    assert_eq!(result.status.code(), Some(4));
}

#[test]
fn cli_runs_real_pipeline_verifies_export_and_refuses_overwrite() {
    let f = fixture();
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
    let document: Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(
        document["payload"]["processes"][1]["pid"]["value"],
        json!(42)
    );
    assert_eq!(
        run(&[
            "verify".as_ref(),
            "--result".as_ref(),
            output.as_os_str(),
            "--image".as_ref(),
            f.image.path().as_os_str()
        ])
        .status
        .code(),
        Some(0)
    );
    let before = std::fs::read(&output).unwrap();
    assert_ne!(run(&args).status.code(), Some(0));
    assert_eq!(std::fs::read(&output).unwrap(), before);
    f.image.as_file().set_len(1).unwrap();
    assert_eq!(
        run(&[
            "verify".as_ref(),
            "--result".as_ref(),
            output.as_os_str(),
            "--image".as_ref(),
            f.image.path().as_os_str()
        ])
        .status
        .code(),
        Some(4)
    );
}

#[test]
fn partial_analysis_uses_exit_two_and_preserves_records() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path().join("profile.json");
    let symbols = dir.path().join("symbols.json");
    let output = dir.path().join("result.json");
    std::fs::write(&profile, serde_json::to_vec(&f.profile).unwrap()).unwrap();
    std::fs::write(&symbols, &f.symbols).unwrap();
    let result = run(&[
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
        "--max-processes".as_ref(),
        "1".as_ref(),
    ]);
    assert_eq!(result.status.code(), Some(2));
    let document: Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(
        document["payload"]["processes"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn provenance_verification_reads_source_bytes_instead_of_only_trusting_export_digest() {
    let f = fixture();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result.json");
    let mut result = reid_os::analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    result["processes"][1]["pid"]["data"][0]["file_offset"] = json!("0x7300");
    reid_case::write_export(&path, &result).unwrap();
    assert!(reid_case::verify_export(&path, Some(f.image.path())).is_err());
}

#[test]
fn exports_from_fragmented_valid_maps_remain_verifiable() {
    let mut f = fixture();
    let mut isf: Value = serde_json::from_slice(&f.symbols).unwrap();
    isf["user_types"]["task_struct"]["size"] = json!(512);
    isf["user_types"]["task_struct"]["fields"]["comm"]["type"]["count"] = json!(257);
    f.symbols = serde_json::to_vec(&isf).unwrap();
    f.profile.symbols_sha256 = reid_model::digest(&f.symbols);
    use reid_memory::Extent;
    let mut extents = vec![Extent {
        physical_start: 0x1000,
        file_offset: 0x200,
        length: 0x7000,
    }];
    for pa in 0x8000..0x8400 {
        extents.push(Extent {
            physical_start: pa,
            file_offset: pa - 0xe00,
            length: 1,
        });
    }
    extents.push(Extent {
        physical_start: 0x8400,
        file_offset: 0x7600,
        length: 0x4c00,
    });
    f.profile.extents = extents;
    let result = reid_os::analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    assert_eq!(
        result["processes"][0]["name"]["data"]
            .as_array()
            .unwrap()
            .len(),
        257
    );
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("fragmented.json");
    reid_case::write_export(&output, &result).unwrap();
    assert!(reid_case::verify_export(&output, Some(f.image.path())).is_ok());
}
