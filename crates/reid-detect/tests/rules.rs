use reid_detect::{Limits, evaluate};
use reid_model::digest;
use serde_json::{Value, json};

fn inventory() -> Value {
    json!({
        "schema":"reid.m2/1","analysis_fingerprint":digest(b"synthetic analysis"),"source_sha256":digest(b"synthetic source"),
        "requested_features":["modules"],"coverage":{"status":"complete"},"processes":[],
        "feature_coverage":{"processes":{"status":"not_requested"},"modules":{"status":"complete","stop_reason":"returned_to_head"}},
        "modules":[module("one","0x1000","8192"),module("two","0x2000","8192")]
    })
}
fn module(id: &str, base: &str, size: &str) -> Value {
    json!({"id":digest(id.as_bytes()),"kind":"module","scope":"kernel","base":{"state":"known","value":base},"size":{"state":"known","value":size}})
}

#[test]
fn overlapping_ranges_produce_one_qualified_finding_with_linked_field_evidence() {
    let source = inventory();
    let report = evaluate(&source, Limits::default()).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    let finding = &report["findings"][0];
    assert_eq!(finding["rule_id"], "REID-MODULE-OVERLAP");
    assert_eq!(finding["condition"]["start"], "0x2000");
    assert_eq!(finding["condition"]["end_exclusive"], "0x3000");
    assert_eq!(finding["subjects"].as_array().unwrap().len(), 2);
    assert_eq!(
        finding["evidence"][0]["analysis_sha256"],
        report["analysis_payload_sha256"]
    );
    assert!(
        !finding["alternative_explanations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(report["coverage"]["status"], "complete");
}

#[test]
fn touching_or_disjoint_module_ranges_are_not_overlaps() {
    for base in ["0x3000", "0x8000"] {
        let mut source = inventory();
        source["modules"][1]["base"]["value"] = json!(base);
        let report = evaluate(&source, Limits::default()).unwrap();
        assert!(report["findings"].as_array().unwrap().is_empty());
    }
}

#[test]
fn nested_ranges_are_detected_without_assuming_adjacent_ranges_only() {
    let mut source = inventory();
    source["modules"] = json!([
        module("outer", "0x1000", "32768"),
        module("inner", "0x2000", "4096"),
        module("third", "0x5000", "4096")
    ]);
    assert_eq!(
        evaluate(&source, Limits::default()).unwrap()["findings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn unknown_fields_make_overlap_evaluation_partial_without_inventing_a_range() {
    let mut source = inventory();
    source["modules"][0]["size"] = json!({"state":"unknown","reason":"not_captured"});
    source["coverage"]["status"] = json!("partial");
    source["feature_coverage"]["modules"]["status"] = json!("partial");
    let report = evaluate(&source, Limits::default()).unwrap();
    assert!(report["findings"].as_array().unwrap().is_empty());
    assert_eq!(report["rule_evaluations"][0]["status"], "partial");
    assert_eq!(report["coverage"]["status"], "partial");
}

#[test]
fn unavailable_and_unsupported_inventory_are_not_clean_anomaly_results() {
    for status in ["unsupported", "not_requested"] {
        let mut source = inventory();
        source["modules"] = json!([]);
        source["feature_coverage"]["modules"] = json!({"status":status});
        if status == "unsupported" {
            source["coverage"]["status"] = json!("partial");
        }
        let report = evaluate(&source, Limits::default()).unwrap();
        assert_eq!(report["rule_evaluations"][0]["status"], "not_evaluated");
        assert!(report["findings"].as_array().unwrap().is_empty());
    }
}

#[test]
fn traversal_rule_reports_observed_cycle_but_never_missing_pages_or_node_limits() {
    for (reason, want) in [
        ("cycle", 1),
        ("nonreciprocal_link", 1),
        ("invalid_list_pointer", 1),
        ("unavailable_list", 0),
        ("module_limit", 0),
    ] {
        let mut source = inventory();
        source["modules"] = json!([]);
        source["coverage"]["status"] = json!("partial");
        source["feature_coverage"]["modules"] = json!({"status":"partial","stop_reason":reason});
        let report = evaluate(&source, Limits::default()).unwrap();
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            want,
            "{reason}"
        );
        if want == 1 {
            assert_eq!(report["findings"][0]["rule_id"], "REID-TRAVERSAL-ISSUE");
            assert_eq!(
                report["findings"][0]["condition"]["interpretation"],
                "analyzer_report"
            );
        }
    }
}

#[test]
fn comparison_and_finding_limits_bound_dense_overlap_work_and_report_partiality() {
    let mut source = inventory();
    source["modules"] = json!([
        module("a", "0x1000", "16384"),
        module("b", "0x2000", "16384"),
        module("c", "0x3000", "16384")
    ]);
    for limits in [
        Limits {
            max_pair_checks: 1,
            ..Limits::default()
        },
        Limits {
            max_findings: 1,
            ..Limits::default()
        },
    ] {
        let report = evaluate(&source, limits).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().len(), 1);
        assert_eq!(report["coverage"]["status"], "partial");
    }
}

#[test]
fn malformed_known_values_duplicate_ids_and_unsupported_schemas_reject() {
    let mut source = inventory();
    source["modules"][0]["base"]["value"] = json!("0xfffffffffffff000");
    assert!(evaluate(&source, Limits::default()).is_err());
    let mut source = inventory();
    source["modules"][1]["id"] = source["modules"][0]["id"].clone();
    assert!(evaluate(&source, Limits::default()).is_err());
    let mut source = inventory();
    source["schema"] = json!("reid.m9/1");
    assert!(evaluate(&source, Limits::default()).is_err());
}

#[test]
fn identical_inputs_and_limits_produce_identical_reports() {
    let source = inventory();
    assert_eq!(
        evaluate(&source, Limits::default()).unwrap(),
        evaluate(&source, Limits::default()).unwrap()
    );
}

#[test]
fn an_explicit_invalid_derived_extent_does_not_discard_unrelated_valid_findings() {
    let mut source = inventory();
    let mut invalid = module("invalid-range", "0xfffffffffffff000", "8192");
    invalid["extent"] = json!({"state":"invalid","reason":"invalid_or_overflowing_virtual_extent"});
    source["modules"].as_array_mut().unwrap().push(invalid);
    source["coverage"]["status"] = json!("partial");
    source["feature_coverage"]["modules"]["status"] = json!("partial");
    let report = evaluate(&source, Limits::default()).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["rule_evaluations"][0]["status"], "partial");
}

#[test]
fn duplicate_process_observation_ids_are_rejected_too() {
    let mut source = inventory();
    let process = json!({"kind":"process","id":digest(b"process")});
    source["processes"] = json!([process, process]);
    source["feature_coverage"]["processes"] =
        json!({"status":"complete","stop_reason":"returned_to_head"});
    assert!(evaluate(&source, Limits::default()).is_err());
}
