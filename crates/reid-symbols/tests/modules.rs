use reid_model::digest;
use reid_symbols::LinuxModuleLayout;
use serde_json::{Value, json};

fn isf() -> Value {
    json!({
        "metadata": {"format":"6.2.0","linux":{}},
        "base_types": {
            "char": {"kind":"char","size":1,"signed":true,"endian":"little"},
            "unsigned int": {"kind":"int","size":4,"signed":false,"endian":"little"},
            "void": {"kind":"void","size":0,"signed":false,"endian":"little"}
        },
        "user_types": {
            "list_head": {"kind":"struct","size":16,"fields": {
                "next": {"offset":8,"type":{"kind":"pointer","subtype":{"kind":"struct","name":"list_head"}}},
                "prev": {"offset":0,"type":{"kind":"pointer","subtype":{"kind":"struct","name":"list_head"}}}
            }},
            "module": {"kind":"struct","size":128,"fields": {
                "list": {"offset":8,"type":{"kind":"struct","name":"list_head"}},
                "name": {"offset":24,"type":{"kind":"array","count":32,"subtype":{"kind":"base","name":"char"}}},
                "core_layout": {"offset":64,"type":{"kind":"struct","name":"module_layout"}}
            }},
            "module_layout": {"kind":"struct","size":24,"fields": {
                "base": {"offset":0,"type":{"kind":"pointer","size":8,"subtype":{"kind":"base","name":"void"}}},
                "size": {"offset":8,"type":{"kind":"base","name":"unsigned int"}}
            }}
        },
        "symbols": {"modules":{"address":4195584},"linux_banner":{"address":4210688}}, "enums":{}
    })
}
fn import(v: &Value) -> reid_model::Result<LinuxModuleLayout> {
    let bytes = serde_json::to_vec(v).unwrap();
    LinuxModuleLayout::import(&bytes, &digest(&bytes))
}

#[test]
fn module_capability_uses_imported_offsets_without_requiring_task_struct() {
    let layout = import(&isf()).unwrap();
    assert_eq!(
        (
            layout.list_offset,
            layout.name_offset,
            layout.name_length,
            layout.base_offset,
            layout.size_offset
        ),
        (8, 24, 32, 64, 72)
    );
    assert_eq!((layout.next_offset, layout.prev_offset), (8, 0));
    assert_eq!(layout.modules, 0x400500);
}

#[test]
fn module_layout_rejects_out_of_bounds_overlap_wrong_types_and_pointer_width() {
    for (path, value) in [
        ("/user_types/module/fields/core_layout/offset", json!(120)),
        ("/user_types/module/fields/name/type/count", json!(65537)),
        ("/user_types/module/fields/name/offset", json!(16)),
        ("/user_types/module_layout/fields/base/type/size", json!(4)),
        (
            "/user_types/module_layout/fields/base/type/subtype/name",
            json!("char"),
        ),
        ("/base_types/unsigned int/signed", json!(true)),
        ("/base_types/unsigned int/endian", json!("big")),
        (
            "/user_types/list_head/fields/prev/type/subtype/name",
            json!("module"),
        ),
    ] {
        let mut v = isf();
        *v.pointer_mut(path)
            .unwrap_or_else(|| panic!("missing test path {path}")) = value;
        assert!(import(&v).is_err(), "accepted {path}");
    }
}

#[test]
fn absent_module_capability_does_not_guess_a_modern_mem_layout() {
    let mut v = isf();
    v["user_types"]["module"]["fields"]
        .as_object_mut()
        .unwrap()
        .remove("core_layout");
    assert!(import(&v).is_err());
}

#[test]
fn module_importer_checks_bundle_identity_and_metadata() {
    let mut v = isf();
    let bytes = serde_json::to_vec(&v).unwrap();
    assert!(LinuxModuleLayout::import(&bytes, "sha256:wrong").is_err());
    v["metadata"]["format"] = json!("99.0.0");
    assert!(import(&v).is_err());
}
