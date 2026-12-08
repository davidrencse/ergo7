mod support;
use reid_memory::Extent;
use reid_model::*;
use reid_os::{Feature, analyze, analyze_features};
use serde_json::Value;
use support::*;

fn modules(f: &Fixture) -> Result<Value> {
    analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Modules],
    )
}

#[test]
fn reconstructs_kernel_modules_with_independent_expected_addresses_and_evidence() {
    let f = modules_fixture();
    let output = modules(&f).unwrap();
    assert_eq!(output["schema"], "reid.m2/1");
    assert_eq!(output["modules"].as_array().unwrap().len(), 2);
    assert_eq!(output["modules"][0]["name"]["value"], "reid_alpha");
    assert_eq!(output["modules"][1]["name"]["value"], "reid_beta");
    assert_eq!(output["modules"][0]["base"]["value"], "0xffff800000500000");
    assert_eq!(output["modules"][0]["size"]["value"], "12288");
    assert_eq!(
        output["modules"][0]["extent"]["value"]["end_exclusive"],
        "0xffff800000503000"
    );
    assert_eq!(
        output["modules"][0]["base"]["data"][0]["file_offset"],
        "0x7840"
    );
    assert_eq!(
        output["modules"][0]["base"]["walks"][0]["steps"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(output["coverage"]["status"], "complete");
    assert_eq!(
        output["feature_coverage"]["processes"]["status"],
        "not_requested"
    );
}

#[test]
fn module_only_analysis_does_not_require_process_layouts_or_symbols() {
    let mut f = modules_fixture();
    let mut symbols: Value = serde_json::from_slice(&f.symbols).unwrap();
    symbols["user_types"]
        .as_object_mut()
        .unwrap()
        .remove("task_struct");
    symbols["symbols"]
        .as_object_mut()
        .unwrap()
        .remove("init_task");
    f.symbols = serde_json::to_vec(&symbols).unwrap();
    f.profile.symbols_sha256 = digest(&f.symbols);
    assert_eq!(modules(&f).unwrap()["modules"].as_array().unwrap().len(), 2);
}

#[test]
fn missing_module_layout_yields_explicit_unsupported_without_losing_process_results() {
    let f = fixture();
    let output = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Processes, Feature::Modules],
    )
    .unwrap();
    assert_eq!(output["processes"].as_array().unwrap().len(), 3);
    assert_eq!(
        output["feature_coverage"]["processes"]["status"],
        "complete"
    );
    assert_eq!(
        output["feature_coverage"]["modules"]["status"],
        "unsupported"
    );
    assert_eq!(output["coverage"]["status"], "partial");
    assert!(modules(&f).is_err());
    assert_eq!(
        analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap()["coverage"]["status"],
        "complete"
    );
}

#[test]
fn empty_reciprocal_module_list_is_complete_and_does_not_emit_the_sentinel() {
    let f = modules_fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7700, KERNEL + 0x500);
    write_u64(&mut raw, 0x7708, KERNEL + 0x500);
    std::fs::write(f.image.path(), raw).unwrap();
    let output = modules(&f).unwrap();
    assert!(output["modules"].as_array().unwrap().is_empty());
    assert_eq!(output["coverage"]["status"], "complete");
}

#[test]
fn corrupt_links_and_module_limits_preserve_partial_records() {
    let f = modules_fixture();
    let mut limits = defaults();
    limits.max_modules = 1;
    let output = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        limits,
        &[Feature::Modules],
    )
    .unwrap();
    assert_eq!(output["modules"].as_array().unwrap().len(), 1);
    assert_eq!(output["coverage"]["stop_reason"], "module_limit");
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7808, u64::MAX);
    std::fs::write(f.image.path(), raw).unwrap();
    let output = modules(&f).unwrap();
    assert_eq!(output["modules"].as_array().unwrap().len(), 1);
    assert_eq!(output["coverage"]["status"], "partial");
    assert_eq!(output["coverage"]["stop_reason"], "invalid_list_pointer");
}

#[test]
fn missing_module_size_retains_readable_name_and_base() {
    let mut f = modules_fixture();
    f.profile.extents = vec![
        Extent {
            physical_start: 0x1000,
            file_offset: 0x200,
            length: 0x7648,
        },
        Extent {
            physical_start: 0x864c,
            file_offset: 0x784c,
            length: 0x49b4,
        },
    ];
    let output = modules(&f).unwrap();
    assert_eq!(output["modules"][0]["size"]["state"], "unknown");
    assert_eq!(output["modules"][0]["name"]["value"], "reid_alpha");
    assert_eq!(output["modules"][0]["base"]["state"], "known");
    assert_eq!(output["modules"][0]["extent"]["state"], "unknown");
    assert_eq!(output["coverage"]["status"], "partial");
}

#[test]
fn overflowing_module_extent_is_invalid_instead_of_wrapping() {
    let f = modules_fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7840, u64::MAX - 4095);
    std::fs::write(f.image.path(), raw).unwrap();
    let output = modules(&f).unwrap();
    assert_eq!(output["modules"][0]["extent"]["state"], "invalid");
    assert_eq!(output["coverage"]["status"], "partial");
}

#[test]
fn feature_order_is_deterministic_and_both_features_work_for_lime() {
    let f = into_lime(modules_fixture());
    let before = std::fs::read(f.image.path()).unwrap();
    let first = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Modules, Feature::Processes],
    )
    .unwrap();
    let second = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Processes, Feature::Modules],
    )
    .unwrap();
    assert_eq!(first, second);
    assert_eq!(first["processes"].as_array().unwrap().len(), 3);
    assert_eq!(first["modules"].as_array().unwrap().len(), 2);
    assert_eq!(before, std::fs::read(f.image.path()).unwrap());
}

#[test]
fn a_list_pointer_cannot_place_its_containing_module_in_the_canonical_hole() {
    let f = modules_fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7700, 0xffff800000000000);
    std::fs::write(f.image.path(), raw).unwrap();
    let output = modules(&f).unwrap();
    assert_eq!(output["coverage"]["stop_reason"], "invalid_list_pointer");
}

#[test]
fn cyclic_module_links_stop_with_partial_records_instead_of_looping() {
    let f = modules_fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    write_u64(&mut raw, 0x7908, KERNEL + 0x608);
    std::fs::write(f.image.path(), raw).unwrap();
    let output = modules(&f).unwrap();
    assert_eq!(output["modules"].as_array().unwrap().len(), 2);
    assert_eq!(output["coverage"]["stop_reason"], "cycle");
    assert_eq!(output["coverage"]["status"], "partial");
}

#[test]
fn an_unavailable_module_anchor_does_not_erase_process_inventory() {
    let mut f = modules_fixture();
    f.profile.extents = vec![
        Extent {
            physical_start: 0x1000,
            file_offset: 0x200,
            length: 0x7500,
        },
        Extent {
            physical_start: 0x8510,
            file_offset: 0x7710,
            length: 0x47f0,
        },
    ];
    let output = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Processes, Feature::Modules],
    )
    .unwrap();
    assert_eq!(output["processes"].as_array().unwrap().len(), 3);
    assert_eq!(
        output["feature_coverage"]["processes"]["status"],
        "complete"
    );
    assert_eq!(output["feature_coverage"]["modules"]["status"], "partial");
    assert_eq!(
        output["feature_coverage"]["modules"]["stop_reason"],
        "unavailable_list"
    );
}

#[test]
fn kernel_slide_is_applied_once_to_symbols_and_never_to_captured_module_bases() {
    let mut f = modules_fixture();
    let mut symbols: Value = serde_json::from_slice(&f.symbols).unwrap();
    for name in ["init_task", "linux_banner", "modules"] {
        let address = symbols["symbols"][name]["address"].as_u64().unwrap();
        symbols["symbols"][name]["address"] = serde_json::json!(address - 0x1000);
    }
    f.symbols = serde_json::to_vec(&symbols).unwrap();
    f.profile.symbols_sha256 = digest(&f.symbols);
    f.profile.kernel_slide = 0x1000;
    let output = analyze_features(
        f.image.path(),
        &f.symbols,
        &f.profile,
        defaults(),
        &[Feature::Processes, Feature::Modules],
    )
    .unwrap();
    assert_eq!(output["modules"][0]["base"]["value"], "0xffff800000500000");
    assert_eq!(output["processes"][1]["pid"]["value"], 42);
}

#[test]
fn zero_module_size_is_invalid_and_does_not_invent_an_empty_valid_extent() {
    let f = modules_fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    raw[0x7848..0x784c].copy_from_slice(&0u32.to_le_bytes());
    std::fs::write(f.image.path(), raw).unwrap();
    let output = modules(&f).unwrap();
    assert_eq!(output["modules"][0]["size"]["state"], "invalid");
    assert_eq!(output["modules"][0]["name"]["value"], "reid_alpha");
    assert_eq!(output["modules"][0]["extent"]["state"], "unknown");
    assert_eq!(output["coverage"]["status"], "partial");
}
