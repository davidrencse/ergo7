//! Experimental immutable exports, not the planned transactional case database.
use reid_model::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub fn write_export(path: &Path, result: &Value) -> Result<()> {
    validate_payload_schema(result)?;
    let payload = serde_json::to_vec(result).map_err(|e| Error::Invalid(e.to_string()))?;
    let document = json!({"export_schema": "reid.export.m1/1", "payload": result, "export_sha256": digest(&payload)});
    write_document(path, &document)
}

fn write_document(path: &Path, document: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(&document).map_err(|e| Error::Invalid(e.to_string()))?;
    bytes.push(b'\n');
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::Budget("export bytes"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staging = tempfile::NamedTempFile::new_in(parent)?;
    staging.write_all(&bytes)?;
    staging.as_file().sync_all()?;
    staging
        .persist_noclobber(path)
        .map_err(|e| Error::Io(e.error))?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}
pub fn verify_export(path: &Path, image: Option<&Path>) -> Result<Value> {
    let result = read_document(path, "reid.export.m1/1")?;
    let modules = validate_payload_schema(&result)?;
    verify_source(result, modules, image)
}

fn read_document(path: &Path, schema: &str) -> Result<Value> {
    let document = parse_json(&read_metadata(path)?)?;
    if document.get("export_schema").and_then(Value::as_str) != Some(schema)
        || document.as_object().map_or(0, |v| v.len()) != 3
    {
        return Err(Error::Invalid("unsupported export envelope".into()));
    }
    let result = document
        .get("payload")
        .ok_or_else(|| Error::Invalid("missing payload".into()))?;
    let bytes = serde_json::to_vec(result).map_err(|e| Error::Invalid(e.to_string()))?;
    if document.get("export_sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str()) {
        return Err(Error::IdentityChanged);
    }
    Ok(result.clone())
}

pub fn write_findings(path: &Path, result: &Value) -> Result<()> {
    if result["schema"] != "reid.findings/1" {
        return Err(Error::Invalid("unsupported findings payload".into()));
    }
    let encoded = serde_json::to_vec(result).map_err(|e| Error::Invalid(e.to_string()))?;
    let envelope = json!({"export_schema":"reid.findings.export/1","payload":result,"export_sha256":digest(&encoded)});
    write_document(path, &envelope)
}

/// Checks the envelope, not rule semantics. The caller must reproduce linked results.
pub fn read_findings(path: &Path) -> Result<Value> {
    let payload = read_document(path, "reid.findings.export/1")?;
    if payload["schema"] != "reid.findings/1" {
        return Err(Error::Invalid("unsupported findings payload".into()));
    }
    Ok(payload)
}

fn verify_source(result: Value, modules: bool, image: Option<&Path>) -> Result<Value> {
    if let Some(path) = image {
        let mut file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(Error::Invalid("evidence must be a regular file".into()));
        }
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; MAX_READ];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        let actual = format!("sha256:{:x}", hasher.finalize());
        if result.get("source_sha256").and_then(Value::as_str) != Some(actual.as_str()) {
            return Err(Error::IdentityChanged);
        }
        if let Some(layout) = result.get("image_layout") {
            let headers = layout
                .get("headers")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::Invalid("missing container header evidence".into()))?;
            if headers.len() > 65_536 {
                return Err(Error::Budget("container ranges"));
            }
            for header in headers {
                if header.get("length").and_then(Value::as_str) != Some("32") {
                    return Err(Error::Invalid(
                        "unsupported container header evidence length".into(),
                    ));
                }
                let bytes = evidence_bytes(&mut file, &Value::Array(vec![header.clone()]))?;
                if header.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str()) {
                    return Err(Error::IdentityChanged);
                }
            }
        }
        verify_fields(&mut file, &result["processes"], &["pid", "name"])?;
        if modules {
            verify_fields(&mut file, &result["modules"], &["name", "base", "size"])?;
        }
    }
    Ok(result)
}

fn verify_fields(file: &mut File, records: &Value, fields: &[&str]) -> Result<()> {
    let records = records
        .as_array()
        .ok_or_else(|| Error::Invalid("missing artifact records".into()))?;
    for record in records {
        for field in fields {
            let value = record
                .get(*field)
                .ok_or_else(|| Error::Invalid("missing field state".into()))?;
            match value.get("state").and_then(Value::as_str) {
                Some("known" | "invalid") => {
                    let bytes = evidence_bytes(file, &value["data"])?;
                    if value.get("raw_sha256").and_then(Value::as_str)
                        != Some(digest(&bytes).as_str())
                    {
                        return Err(Error::IdentityChanged);
                    }
                    let walks = value
                        .get("walks")
                        .and_then(Value::as_array)
                        .ok_or_else(|| Error::Invalid("missing page walks".into()))?;
                    if walks.is_empty() {
                        return Err(Error::Invalid("empty page walks".into()));
                    }
                    for walk in walks {
                        let steps = walk
                            .get("steps")
                            .and_then(Value::as_array)
                            .ok_or_else(|| Error::Invalid("missing walk steps".into()))?;
                        if steps.is_empty() || steps.len() > 4 {
                            return Err(Error::Invalid("invalid walk length".into()));
                        }
                        for step in steps {
                            let bytes = evidence_bytes(file, &step["data"])?;
                            let pte = u64::from_le_bytes(
                                bytes
                                    .try_into()
                                    .map_err(|_| Error::Invalid("PTE byte width".into()))?,
                            );
                            if pte != hex_value(&step["entry"])? {
                                return Err(Error::IdentityChanged);
                            }
                        }
                    }
                }
                Some("unknown") => {}
                _ => return Err(Error::Invalid("unsupported field state".into())),
            }
        }
    }
    Ok(())
}

fn validate_payload_schema(result: &Value) -> Result<bool> {
    match result.get("schema").and_then(Value::as_str) {
        Some("reid.m1/1") if result.get("modules").is_none() => Ok(false),
        Some("reid.m2/1") => {
            let requested = result
                .get("requested_features")
                .and_then(Value::as_array)
                .ok_or_else(|| Error::Invalid("missing requested features".into()))?;
            if requested.is_empty() || requested.len() > 2 {
                return Err(Error::Invalid("invalid requested features".into()));
            }
            let mut selected = std::collections::BTreeSet::new();
            for feature in requested {
                let name = feature
                    .as_str()
                    .filter(|name| matches!(*name, "processes" | "modules"))
                    .ok_or_else(|| Error::Invalid("unsupported result feature".into()))?;
                if !selected.insert(name) {
                    return Err(Error::Invalid("duplicate requested feature".into()));
                }
            }
            let mut complete = true;
            for feature in ["processes", "modules"] {
                let records = result
                    .get(feature)
                    .and_then(Value::as_array)
                    .ok_or_else(|| Error::Invalid("missing artifact array".into()))?;
                let status = result
                    .get("feature_coverage")
                    .and_then(|value| value.get(feature))
                    .and_then(|value| value.get("status"))
                    .and_then(Value::as_str);
                if selected.contains(feature) {
                    if !matches!(status, Some("complete" | "partial" | "unsupported")) {
                        return Err(Error::Invalid("invalid requested-feature coverage".into()));
                    }
                    complete &= status == Some("complete");
                    if status == Some("unsupported") && !records.is_empty() {
                        return Err(Error::Invalid(
                            "unsupported feature contains records".into(),
                        ));
                    }
                } else if status != Some("not_requested") || !records.is_empty() {
                    return Err(Error::Invalid(
                        "unrequested feature contains records or completion claim".into(),
                    ));
                }
            }
            let expected = if complete { "complete" } else { "partial" };
            if result
                .get("coverage")
                .and_then(|value| value.get("status"))
                .and_then(Value::as_str)
                != Some(expected)
            {
                return Err(Error::Invalid(
                    "aggregate coverage contradicts feature coverage".into(),
                ));
            }
            Ok(true)
        }
        _ => Err(Error::Invalid(
            "unsupported payload schema or legacy module extension".into(),
        )),
    }
}

fn hex_value(v: &Value) -> Result<u64> {
    let text = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or_else(|| Error::Invalid("invalid hex address".into()))?;
    u64::from_str_radix(text, 16).map_err(|_| Error::Invalid("invalid hex address".into()))
}
fn evidence_bytes(file: &mut File, spans: &Value) -> Result<Vec<u8>> {
    let spans = spans
        .as_array()
        .ok_or_else(|| Error::Invalid("missing evidence spans".into()))?;
    // Each span contributes at least one byte and aggregate bytes are capped below.
    // Match the reader's bound so fragmented valid reads remain verifiable.
    if spans.is_empty() || spans.len() > MAX_READ {
        return Err(Error::Invalid("invalid span count".into()));
    }
    let file_length = file.metadata()?.len();
    let mut result = Vec::new();
    for span in spans {
        let offset = hex_value(&span["file_offset"])?;
        let length = span["length"]
            .as_str()
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(|| Error::Invalid("invalid span length".into()))?;
        if length == 0
            || result.len().saturating_add(length) > MAX_READ
            || checked_end(offset, length as u64)? > file_length
        {
            return Err(Error::Invalid("out-of-bounds provenance span".into()));
        }
        file.seek(SeekFrom::Start(offset))?;
        let start = result.len();
        result.resize(start + length, 0);
        file.read_exact(&mut result[start..])?;
    }
    Ok(result)
}
