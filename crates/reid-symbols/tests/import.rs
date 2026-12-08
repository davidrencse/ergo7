use reid_model::digest;
use reid_symbols::*;
use serde_json::{Value, json};

fn isf() -> Value {
    json!({
        "metadata": {"format": "6.2.0", "linux": {}},
        "base_types": {
            "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
            "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"}
        },
        "user_types": {
            "task_struct": {"kind": "struct", "size": 64, "fields": {
                "tasks": {"offset": 8, "type": {"kind": "struct", "name": "list_head"}},
                "pid": {"offset": 24, "type": {"kind": "base", "name": "int"}},
                "comm": {"offset": 28, "type": {"kind": "array", "count": 16, "subtype": {"kind": "base", "name": "char"}}}
            }},
            "list_head": {"kind": "struct", "size": 16, "fields": {
                "next": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}},
                "prev": {"offset": 8, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}}
            }}
        },
        "symbols": {"init_task": {"address": 4194304}, "linux_banner": {"address": 4210688}},
        "enums": {}
    })
}
fn import(v: &Value) -> reid_model::Result<LinuxLayout> {
    let bytes = serde_json::to_vec(v).unwrap();
    LinuxLayout::import(&bytes, &digest(&bytes))
}

#[test]
fn reads_declared_layout_instead_of_hardcoding_linux_offsets() {
    let layout = import(&isf()).unwrap();
    assert_eq!(
        (
            layout.tasks_offset,
            layout.pid_offset,
            layout.comm_offset,
            layout.comm_length
        ),
        (8, 24, 28, 16)
    );
    assert_eq!(layout.init_task, 0x400000);
}

#[test]
fn mismatching_bundle_identity_is_rejected() {
    let bytes = serde_json::to_vec(&isf()).unwrap();
    assert!(LinuxLayout::import(&bytes, "sha256:wrong").is_err());
}

#[test]
fn required_layouts_reject_bad_sizes_types_endian_and_version() {
    for (path, value) in [
        ("/user_types/task_struct/fields/pid/offset", json!(63)),
        (
            "/user_types/task_struct/fields/comm/type/count",
            json!(1000000000),
        ),
        (
            "/user_types/list_head/fields/next/type/subtype/name",
            json!("task_struct"),
        ),
        ("/base_types/int/endian", json!("big")),
        ("/metadata/format", json!("99.0.0")),
    ] {
        let mut v = isf();
        *v.pointer_mut(path).unwrap() = value;
        assert!(import(&v).is_err(), "accepted {path}");
    }
    let mut v = isf();
    v["user_types"]["task_struct"]["fields"]
        .as_object_mut()
        .unwrap()
        .remove("pid");
    assert!(import(&v).is_err());
}

#[test]
fn duplicate_keys_are_not_silently_resolved_by_last_value() {
    let bytes = br#"{"metadata":{},"metadata":{"format":"6.2.0","linux":{}}}"#;
    let error = LinuxLayout::import(bytes, &digest(bytes))
        .unwrap_err()
        .to_string();
    assert!(error.contains("duplicate"), "{error}");
}
