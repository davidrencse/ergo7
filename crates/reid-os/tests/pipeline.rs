mod support;
use reid_memory::Extent;
use reid_model::*;
use reid_os::analyze;
use serde_json::json;
use support::*;

#[test]
fn reconstructs_processes_through_nonidentity_file_map_and_symbol_offsets() {
    let f = fixture();
    let output = analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    let processes = output["processes"].as_array().unwrap();
    assert_eq!(processes.len(), 3);
    let actual: Vec<_> = processes
        .iter()
        .map(|p| (p["pid"]["value"].clone(), p["name"]["value"].clone()))
        .collect();
    assert_eq!(
        actual,
        vec![
            (json!(0), json!("swapper/0")),
            (json!(42), json!("reid-demo")),
            (json!(1337), json!("fixture-worker"))
        ]
    );
    assert_eq!(output["coverage"]["status"], "complete");
    let pid = &processes[1]["pid"];
    assert_eq!(pid["data"][0]["file_offset"], "0x7318");
    assert_eq!(pid["walks"][0]["steps"].as_array().unwrap().len(), 4);
    assert_eq!(output["assurance"]["source_immutability"], "unverified");
}

#[test]
fn changed_banner_or_root_rejects_context_instead_of_inventing_processes() {
    let mut f = fixture();
    f.profile.expected_banner = "Wrong kernel".into();
    assert!(analyze(f.image.path(), &f.symbols, &f.profile, defaults()).is_err());
    f.profile.expected_banner = BANNER.into();
    f.profile.translation.root = 0x5000;
    assert!(analyze(f.image.path(), &f.symbols, &f.profile, defaults()).is_err());
}

#[test]
fn a_missing_pid_does_not_erase_name_or_become_zero() {
    let mut f = fixture();
    f.profile.extents = vec![
        Extent {
            physical_start: 0x1000,
            file_offset: 0x200,
            length: 0x7118,
        },
        Extent {
            physical_start: 0x811c,
            file_offset: 0x731c,
            length: 0x4ee4,
        },
    ];
    let output = analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    assert_eq!(output["processes"][1]["pid"]["state"], "unknown");
    assert_eq!(output["processes"][1]["name"]["value"], "reid-demo");
    assert_eq!(output["coverage"]["status"], "partial");
}

#[test]
fn node_and_read_budgets_stop_work_with_explicit_partiality() {
    let f = fixture();
    let mut limits = defaults();
    limits.max_processes = 1;
    let output = analyze(f.image.path(), &f.symbols, &f.profile, limits).unwrap();
    assert_eq!(output["processes"].as_array().unwrap().len(), 1);
    assert_eq!(output["coverage"]["stop_reason"], "process_limit");
    let mut limits = defaults();
    limits.max_read_bytes = 1;
    assert!(matches!(
        analyze(f.image.path(), &f.symbols, &f.profile, limits),
        Err(Error::Budget(_))
    ));
}

#[test]
fn identical_inputs_produce_identical_semantic_output_and_do_not_modify_image() {
    let f = fixture();
    let before = std::fs::read(f.image.path()).unwrap();
    let first = analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    let second = analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    assert_eq!(first, second);
    assert_eq!(before, std::fs::read(f.image.path()).unwrap());
}

#[test]
fn damaged_links_report_partial_even_if_valid_processes_precede_damage() {
    let mut f = fixture();
    use std::io::{Seek, SeekFrom, Write};
    f.image.as_file_mut().seek(SeekFrom::Start(0x7308)).unwrap();
    f.image.write_all(&(KERNEL + 0x108).to_le_bytes()).unwrap();
    f.image.flush().unwrap();
    let output = analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    assert_eq!(output["coverage"]["status"], "partial");
    assert_ne!(output["coverage"]["stop_reason"], "returned_to_head");
}

#[test]
fn overflowing_target_link_preserves_current_record_and_marks_partial() {
    let mut f = fixture();
    use std::io::{Seek, SeekFrom, Write};
    f.image.as_file_mut().seek(SeekFrom::Start(0x7208)).unwrap();
    f.image.write_all(&u64::MAX.to_le_bytes()).unwrap();
    f.image.flush().unwrap();
    let output = analyze(f.image.path(), &f.symbols, &f.profile, defaults()).unwrap();
    assert_eq!(output["processes"].as_array().unwrap().len(), 1);
    assert_eq!(output["coverage"]["status"], "partial");
    assert_eq!(output["coverage"]["stop_reason"], "invalid_list_pointer");
}
