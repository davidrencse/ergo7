//! Deterministic structural rules over existing inventory observations; no I/O.
use reid_model::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_findings: usize,
    pub max_pair_checks: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_findings: 4096,
            max_pair_checks: 1_000_000,
        }
    }
}

pub fn evaluate(analysis: &Value, limits: Limits) -> Result<Value> {
    if limits.max_findings == 0
        || limits.max_findings > 4096
        || limits.max_pair_checks == 0
        || limits.max_pair_checks > 1_000_000
    {
        return Err(Error::Invalid("rule limits outside admitted bounds".into()));
    }
    if analysis.get("schema").and_then(Value::as_str) != Some("reid.m2/1") {
        return Err(Error::Invalid(
            "structural rules require reid.m2/1 inventory".into(),
        ));
    }
    for key in ["analysis_fingerprint", "source_sha256"] {
        require_digest(&analysis[key])?;
    }
    let mut observation_ids = BTreeSet::new();
    for feature in ["processes", "modules"] {
        let status = status(analysis, feature)?;
        let records = analysis[feature]
            .as_array()
            .ok_or_else(|| Error::Invalid("missing inventory array".into()))?;
        if records.len() > 100_000 {
            return Err(Error::Budget("rule input records"));
        }
        if matches!(status, "not_requested" | "unsupported") && !records.is_empty() {
            return Err(Error::Invalid(
                "unavailable inventory contains records".into(),
            ));
        }
        for record in records {
            let id = require_digest(&record["id"])?;
            if !observation_ids.insert(id) {
                return Err(Error::Invalid("duplicate observation ID".into()));
            }
            let expected_kind = if feature == "processes" {
                "process"
            } else {
                "module"
            };
            if record["kind"] != expected_kind {
                return Err(Error::Invalid(
                    "incorrect artifact kind for rule input".into(),
                ));
            }
        }
    }
    let bytes = serde_json::to_vec(analysis).map_err(|e| Error::Invalid(e.to_string()))?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::Budget("analysis payload bytes"));
    }
    let analysis_digest = digest(&bytes);
    let mut findings = Vec::new();
    let mut evaluations = vec![overlaps(
        analysis,
        &analysis_digest,
        &limits,
        &mut findings,
    )?];
    for feature in ["processes", "modules"] {
        evaluations.push(traversal(
            analysis,
            feature,
            &analysis_digest,
            &limits,
            &mut findings,
        )?);
    }
    let evaluated = evaluations.iter().any(|e| e["status"] != "not_evaluated");
    let partial = analysis["coverage"]["status"] != "complete"
        || evaluations.iter().any(|e| e["status"] == "partial")
        || ["processes", "modules"]
            .iter()
            .any(|feature| matches!(status(analysis, feature), Ok("unsupported" | "partial")));
    Ok(json!({
        "schema":"reid.findings/1","engine":"reid.structural-rules/1","analysis_payload_sha256":analysis_digest,
        "analysis_fingerprint":analysis["analysis_fingerprint"],"source_sha256":analysis["source_sha256"],"limits":limits,
        "coverage":{"status":if evaluated&&!partial{"complete"}else{"partial"},"scope":"available inventory metadata only"},
        "input_coverage":analysis["coverage"],"findings":findings,"rule_evaluations":evaluations,
        "limitations":["Metadata consistency rules; no malware verdict or raw memory scan","Input checksums do not authenticate the analyst or acquisition","Overlap may reflect corruption, acquisition smear, lifecycle transitions or incorrect interpretation","Traversal findings repeat analyzer observations; raw list interpretation is not independently replayed"]
    }))
}

fn status<'a>(analysis: &'a Value, feature: &str) -> Result<&'a str> {
    analysis["feature_coverage"][feature]["status"]
        .as_str()
        .filter(|s| matches!(*s, "complete" | "partial" | "unsupported" | "not_requested"))
        .ok_or_else(|| Error::Invalid("invalid feature coverage for rule input".into()))
}
fn require_digest(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| {
            s.len() == 71
                && s.starts_with("sha256:")
                && s.as_bytes()[7..]
                    .iter()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
        .ok_or_else(|| Error::Invalid("invalid digest or observation ID".into()))
}
fn canonical(address: u64) -> bool {
    ((((address << 16) as i64) >> 16) as u64) == address
}

struct Range {
    id: String,
    start: u64,
    end: u64,
}

fn overlaps(
    analysis: &Value,
    analysis_digest: &str,
    limits: &Limits,
    findings: &mut Vec<Value>,
) -> Result<Value> {
    let source_status = status(analysis, "modules")?;
    if matches!(source_status, "not_requested" | "unsupported") {
        return Ok(
            json!({"rule_id":"REID-MODULE-OVERLAP","revision":"1","scope":"modules","status":"not_evaluated","reason":source_status,"finding_ids":[]}),
        );
    }
    let mut ranges = Vec::new();
    let mut ids = BTreeSet::new();
    let mut skipped = 0;
    let records = analysis["modules"]
        .as_array()
        .ok_or_else(|| Error::Invalid("missing module observations".into()))?;
    for record in records {
        let id = require_digest(&record["id"])?;
        if !ids.insert(id) {
            return Err(Error::Invalid("duplicate module observation ID".into()));
        }
        if record["kind"] != "module" || record["scope"] != "kernel" {
            return Err(Error::Invalid(
                "unsupported module observation kind/scope".into(),
            ));
        }
        for key in ["base", "size"] {
            if !matches!(
                record[key]["state"].as_str(),
                Some("known" | "unknown" | "invalid")
            ) {
                return Err(Error::Invalid("unsupported rule field state".into()));
            }
        }
        if record["base"]["state"] != "known" || record["size"]["state"] != "known" {
            skipped += 1;
            continue;
        }
        // The producer can preserve valid raw components whose combined range is invalid.
        // Exclude that derived observation without discarding other, usable records.
        if record
            .get("extent")
            .and_then(|value| value.get("state"))
            .and_then(Value::as_str)
            == Some("invalid")
        {
            skipped += 1;
            continue;
        }
        let start = record["base"]["value"]
            .as_str()
            .and_then(|v| v.strip_prefix("0x"))
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            .filter(|&v| v != 0 && canonical(v))
            .ok_or_else(|| Error::Invalid("malformed known module base".into()))?;
        let size = record["size"]["value"]
            .as_str()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0 && v <= u32::MAX as u64)
            .ok_or_else(|| Error::Invalid("malformed known module size".into()))?;
        let end = start
            .checked_add(size)
            .filter(|&v| canonical(v - 1))
            .ok_or_else(|| Error::Invalid("invalid known module range".into()))?;
        ranges.push(Range {
            id: id.into(),
            start,
            end,
        });
    }
    ranges.sort_by(|a, b| (a.start, a.end, &a.id).cmp(&(b.start, b.end, &b.id)));
    let mut checks = 0usize;
    let mut reason = "ranges_examined";
    let mut finding_ids = Vec::new();
    'pairs: for (i, left) in ranges.iter().enumerate() {
        for right in &ranges[i + 1..] {
            if checks >= limits.max_pair_checks {
                reason = "pair_check_limit";
                break 'pairs;
            }
            checks += 1;
            if right.start >= left.end {
                break;
            }
            if findings.len() >= limits.max_findings {
                reason = "finding_limit";
                break 'pairs;
            }
            let mut subjects = vec![left.id.clone(), right.id.clone()];
            subjects.sort();
            let evidence:Vec<_>=subjects.iter().map(|id|json!({"analysis_sha256":analysis_digest,"record_id":id,"fields":["base","size"]})).collect();
            let value = finding(
                "REID-MODULE-OVERLAP",
                "modules",
                subjects,
                json!({"start":hex(right.start),"end_exclusive":hex(left.end.min(right.end)),"interpretation":"overlapping_reported_virtual_ranges"}),
                evidence,
                analysis_digest,
            )?;
            finding_ids.push(value["id"].clone());
            findings.push(value);
        }
    }
    Ok(
        json!({"rule_id":"REID-MODULE-OVERLAP","revision":"1","scope":"modules","status":if reason=="ranges_examined"&&skipped==0&&source_status=="complete"{"complete"}else{"partial"},"reason":if skipped>0&&reason=="ranges_examined"{"unavailable_fields"}else{reason},"input_records":records.len().to_string(),"eligible_records":ranges.len().to_string(),"pair_checks":checks.to_string(),"finding_ids":finding_ids}),
    )
}

fn traversal(
    analysis: &Value,
    feature: &str,
    analysis_digest: &str,
    limits: &Limits,
    findings: &mut Vec<Value>,
) -> Result<Value> {
    let source_status = status(analysis, feature)?;
    let mut evaluation = json!({"rule_id":"REID-TRAVERSAL-ISSUE","revision":"1","scope":feature,"status":"not_evaluated","reason":source_status,"finding_ids":[]});
    if matches!(source_status, "not_requested" | "unsupported") {
        return Ok(evaluation);
    }
    let reason = analysis["feature_coverage"][feature]["stop_reason"]
        .as_str()
        .ok_or_else(|| Error::Invalid("missing traversal outcome".into()))?;
    if reason == "returned_to_head" {
        evaluation["status"] = json!("complete");
        evaluation["reason"] = json!("no_reported_traversal_issue");
        return Ok(evaluation);
    }
    if !matches!(
        reason,
        "cycle" | "nonreciprocal_link" | "invalid_list_pointer"
    ) {
        evaluation["reason"] = json!("insufficient_traversal");
        return Ok(evaluation);
    }
    if findings.len() >= limits.max_findings {
        evaluation["status"] = json!("partial");
        evaluation["reason"] = json!("finding_limit");
        return Ok(evaluation);
    }
    let value = finding(
        "REID-TRAVERSAL-ISSUE",
        feature,
        Vec::new(),
        json!({"stop_reason":reason,"interpretation":"analyzer_report"}),
        vec![
            json!({"analysis_sha256":analysis_digest,"path":format!("/feature_coverage/{feature}"),"related_records":feature,"related_field":"list_evidence"}),
        ],
        analysis_digest,
    )?;
    evaluation["status"] = json!("complete");
    evaluation["reason"] = json!("reported_traversal_issue");
    evaluation["finding_ids"] = json!([value["id"]]);
    findings.push(value);
    Ok(evaluation)
}

fn finding(
    rule: &str,
    scope: &str,
    subjects: Vec<String>,
    condition: Value,
    evidence: Vec<Value>,
    analysis_digest: &str,
) -> Result<Value> {
    let identity = json!({"domain":"reid.finding/1","rule_id":rule,"revision":"1","scope":scope,"subjects":subjects,"condition":condition,"analysis_sha256":analysis_digest});
    let id = digest(&serde_json::to_vec(&identity).map_err(|e| Error::Invalid(e.to_string()))?);
    Ok(
        json!({"id":id,"rule_id":rule,"revision":"1","severity":if rule=="REID-MODULE-OVERLAP"{"medium"}else{"low"},"scope":scope,"subjects":subjects,"condition":condition,"evidence":evidence,"alternative_explanations":["Acquisition smear or lifecycle changes","Corrupt data or incompatible interpretation","Intentional modification requires independent corroboration"],"assessment":"condition_for_review_not_malware_verdict"}),
    )
}
fn hex(value: u64) -> String {
    format!("0x{value:x}")
}
