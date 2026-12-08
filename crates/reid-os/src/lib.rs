//! Explicit OS capabilities over a shared bounded session. No real target build is qualified.
mod modules;
mod processes;
use reid_core::{Captured, Limits, Profile, Session};
use reid_model::*;
use reid_symbols::LinuxSymbols;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Feature {
    Processes,
    Modules,
}
impl Feature {
    fn name(self) -> &'static str {
        match self {
            Self::Processes => "processes",
            Self::Modules => "modules",
        }
    }
}
struct Inventory {
    records: Vec<Value>,
    coverage: Value,
}

pub fn analyze(image: &Path, symbols: &[u8], profile: &Profile, limits: Limits) -> Result<Value> {
    analyze_features(image, symbols, profile, limits, &[Feature::Processes])
}

pub fn analyze_features(
    image: &Path,
    symbols: &[u8],
    profile: &Profile,
    limits: Limits,
    features: &[Feature],
) -> Result<Value> {
    let selected: BTreeSet<_> = features.iter().copied().collect();
    if selected.is_empty() || selected.len() != features.len() {
        return Err(Error::Invalid(
            "request one or more distinct features".into(),
        ));
    }
    if profile.schema != "reid.profile.m1/1"
        || profile.target_os != "linux"
        || profile.architecture != "x86_64"
    {
        return Err(Error::Invalid(
            "requires an explicit Linux x86_64 profile".into(),
        ));
    }
    if profile.expected_banner.is_empty()
        || profile.expected_banner.len() > 4096
        || profile.expected_banner.contains('\0')
    {
        return Err(Error::Invalid(
            "expected banner must contain 1..4096 non-NUL bytes".into(),
        ));
    }
    let symbols = LinuxSymbols::import(symbols, &profile.symbols_sha256)?;
    let proc_layout = selected
        .contains(&Feature::Processes)
        .then(|| symbols.processes());
    let mod_layout = selected
        .contains(&Feature::Modules)
        .then(|| symbols.modules());
    if !proc_layout.as_ref().is_some_and(Result::is_ok)
        && !mod_layout.as_ref().is_some_and(Result::is_ok)
    {
        return Err(Error::Invalid(
            "none of the requested features has a supported symbol layout".into(),
        ));
    }
    let (session, image_layout) = Session::open(image, profile, &limits)?;
    let image_layout = image_layout.report()?;
    let source_digest = session.identity()?;
    let banner_address = checked_end(symbols.banner_address()?, profile.kernel_slide)?;
    let banner = session.virtual_read(
        VirtualAddress(banner_address),
        profile.expected_banner.len() + 1,
    )?;
    if banner.bytes[..banner.bytes.len() - 1] != *profile.expected_banner.as_bytes()
        || banner.bytes.last() != Some(&0)
    {
        return Err(Error::Invalid("kernel banner mismatch".into()));
    }
    let image_layout_sha256 =
        digest(&serde_json::to_vec(&image_layout).map_err(|e| Error::Invalid(e.to_string()))?);
    let requested: Vec<_> = selected.iter().map(|feature| feature.name()).collect();
    let semantic_input = json!({"algorithm":"reid.linux.inventory/3","source":source_digest,"profile":profile,"limits":limits,"features":requested,"image_layout_sha256":image_layout_sha256});
    let fingerprint =
        digest(&serde_json::to_vec(&semantic_input).map_err(|e| Error::Invalid(e.to_string()))?);
    let mut coverage =
        json!({"processes":{"status":"not_requested"},"modules":{"status":"not_requested"}});
    let mut process_records = Vec::new();
    let mut module_records = Vec::new();
    let mut output_bytes = 0;
    if let Some(layout) = proc_layout {
        match layout {
            Ok(layout) => {
                let result = processes::enumerate(
                    &session,
                    &layout,
                    profile.kernel_slide,
                    limits.max_processes,
                    &fingerprint,
                    &mut output_bytes,
                )?;
                process_records = result.records;
                coverage["processes"] = result.coverage;
            }
            Err(error) => {
                coverage["processes"] = json!({"status":"unsupported","reason":"unsupported_layout","detail":error.to_string()})
            }
        }
    }
    if let Some(layout) = mod_layout {
        match layout {
            Ok(layout) => {
                let result = modules::enumerate(
                    &session,
                    &layout,
                    profile.kernel_slide,
                    limits.max_modules,
                    &fingerprint,
                    &mut output_bytes,
                )?;
                module_records = result.records;
                coverage["modules"] = result.coverage;
            }
            Err(error) => {
                coverage["modules"] = json!({"status":"unsupported","reason":"unsupported_layout","detail":error.to_string()})
            }
        }
    }
    if session.identity()? != source_digest {
        return Err(Error::IdentityChanged);
    }
    let complete = requested
        .iter()
        .all(|name| coverage[*name]["status"] == "complete");
    let aggregate = if requested.len() == 1 {
        coverage[requested[0]].clone()
    } else {
        json!({"status":if complete {"complete"} else {"partial"},"scope":"requested_features","stop_reason":if complete {"features_complete"} else {"feature_partial"}})
    };
    Ok(json!({
        "schema":"reid.m2/1","engine":"0.1.0","analysis_fingerprint":fingerprint,"source_sha256":source_digest,
        "symbols_sha256":symbols.digest(),"configuration":semantic_input,"image_layout":image_layout,
        "assurance":{"source_immutability":"unverified","isolation":"unverified","target_qualification":"none"},
        "limitations":["Experimental Linux task-list and legacy core_layout module metadata only","No process/thread-group reconciliation or hidden-module scanning","No qualified real OS builds or sandbox/protected-source assurance","No user modules, endpoint extraction, anomaly detection or checkpointed case store"],
        "kernel_banner":{"value":profile.expected_banner,"evidence":capture_json(&banner)},
        "requested_features":requested,"coverage":aggregate,"feature_coverage":coverage,"processes":process_records,"modules":module_records
    }))
}

fn push_record(records: &mut Vec<Value>, record: Value, output_bytes: &mut usize) -> Result<()> {
    *output_bytes = output_bytes.saturating_add(
        serde_json::to_vec(&record)
            .map_err(|e| Error::Invalid(e.to_string()))?
            .len(),
    );
    if *output_bytes > 32 * 1024 * 1024 {
        return Err(Error::Budget("semantic output bytes"));
    }
    records.push(record);
    Ok(())
}
fn pointer(bytes: &[u8], offset: u64) -> Result<u64> {
    let start = usize::try_from(offset).map_err(|_| Error::Invalid("pointer offset".into()))?;
    let end = start
        .checked_add(8)
        .ok_or_else(|| Error::Invalid("pointer offset overflow".into()))?;
    let value = bytes
        .get(start..end)
        .ok_or_else(|| Error::Invalid("short list pointer".into()))?;
    Ok(u64::from_le_bytes(
        value
            .try_into()
            .map_err(|_| Error::Invalid("pointer width".into()))?,
    ))
}
fn canonical(address: u64) -> bool {
    ((((address << 16) as i64) >> 16) as u64) == address
}
fn valid_object_link(address: u64, list_offset: u64, object_size: u64) -> bool {
    if !canonical(address) || address & 7 != 0 {
        return false;
    }
    address.checked_sub(list_offset).is_some_and(|object| {
        canonical(object)
            && object
                .checked_add(object_size)
                .is_some_and(|end| end > object && canonical(end - 1))
    })
}
fn target_gap(error: &Error) -> bool {
    matches!(error, Error::Unavailable { .. } | Error::Translation { .. })
}
fn read_field(
    session: &Session,
    address: u64,
    length: usize,
    decode: impl FnOnce(&[u8]) -> Result<Value>,
) -> Result<Value> {
    match session.virtual_read(VirtualAddress(address), length) {
        Ok(captured) => {
            let evidence = capture_json(&captured);
            match decode(&captured.bytes) {
                Ok(value) => Ok(
                    json!({"state":"known","value":value,"data":evidence["data"],"walks":evidence["walks"],"raw_sha256":digest(&captured.bytes)}),
                ),
                Err(error) => Ok(
                    json!({"state":"invalid","reason":error.to_string(),"data":evidence["data"],"walks":evidence["walks"],"raw_sha256":digest(&captured.bytes)}),
                ),
            }
        }
        Err(error) if target_gap(&error) => Ok(
            json!({"state":"unknown","reason":error.to_string(),"virtual_address":hex(address),"length":length.to_string()}),
        ),
        Err(error) => Err(error),
    }
}
fn string_value(bytes: &[u8]) -> Result<Value> {
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::Invalid("unterminated name".into()))?;
    let text = std::str::from_utf8(&bytes[..end])
        .map_err(|_| Error::Invalid("invalid UTF-8 name".into()))?;
    Ok(json!(text))
}
fn hex(value: u64) -> String {
    format!("0x{value:x}")
}
fn span_json(span: &EvidenceSpan) -> Value {
    json!({"physical_address":hex(span.physical_address.0),"file_offset":hex(span.file_offset.0),"length":span.length.to_string()})
}
fn capture_json(captured: &Captured) -> Value {
    json!({"data":captured.data.iter().map(span_json).collect::<Vec<_>>(),"walks":captured.walks.iter().map(|walk|json!({
        "physical_address":hex(walk.physical_address.0),"leaf_size":walk.leaf_size.to_string(),"permissions":walk.permissions,
        "steps":walk.walk.iter().map(|step|json!({"level":step.level,"entry":hex(step.entry),"data":step.evidence.iter().map(span_json).collect::<Vec<_>>()})).collect::<Vec<_>>()
    })).collect::<Vec<_>>()})
}
