use super::*;
use reid_symbols::LinuxModuleLayout;

pub(super) fn enumerate(
    session: &Session,
    layout: &LinuxModuleLayout,
    slide: u64,
    limit: usize,
    fingerprint: &str,
    output_bytes: &mut usize,
) -> Result<Inventory> {
    let head = checked_end(layout.modules, slide)?;
    let mut records = Vec::new();
    let mut visited = BTreeSet::new();
    let mut fields_partial = false;
    let anchor = match session.virtual_read(VirtualAddress(head), 16) {
        Ok(value) => value,
        Err(error) if target_gap(&error) => {
            return Ok(finish(records, "unavailable_list", false, Value::Null));
        }
        Err(error) => return Err(error),
    };
    let mut current = pointer(&anchor.bytes, layout.next_offset)?;
    let expected_tail = pointer(&anchor.bytes, layout.prev_offset)?;
    let mut previous = head;
    let mut stop_reason = "returned_to_head";
    while current != head {
        session.check_deadline()?;
        if !visited.insert(current) {
            stop_reason = "cycle";
            break;
        }
        if records.len() >= limit {
            stop_reason = "module_limit";
            break;
        }
        if !valid_object_link(current, layout.list_offset, layout.module_size) {
            stop_reason = "invalid_list_pointer";
            break;
        }
        let object = current - layout.list_offset;
        let links = match session.virtual_read(VirtualAddress(current), 16) {
            Ok(value) => value,
            Err(error) if target_gap(&error) => {
                stop_reason = "unavailable_list";
                break;
            }
            Err(error) => return Err(error),
        };
        if pointer(&links.bytes, layout.prev_offset)? != previous {
            stop_reason = "nonreciprocal_link";
            break;
        }
        let next = pointer(&links.bytes, layout.next_offset)?;
        let name = read_field(
            session,
            checked_end(object, layout.name_offset)?,
            layout.name_length,
            |bytes| {
                let value = string_value(bytes)?;
                if value.as_str() == Some("") {
                    return Err(Error::Invalid("empty module name".into()));
                }
                Ok(value)
            },
        )?;
        let base = read_field(
            session,
            checked_end(object, layout.base_offset)?,
            8,
            |bytes| {
                let address = u64::from_le_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| Error::Invalid("module pointer width".into()))?,
                );
                if address == 0 || !canonical(address) {
                    return Err(Error::Invalid("invalid module base".into()));
                }
                Ok(json!(hex(address)))
            },
        )?;
        let size = read_field(
            session,
            checked_end(object, layout.size_offset)?,
            4,
            |bytes| {
                let value = u32::from_le_bytes(
                    bytes
                        .try_into()
                        .map_err(|_| Error::Invalid("module size width".into()))?,
                );
                if value == 0 {
                    return Err(Error::Invalid("zero module size".into()));
                }
                Ok(json!(value.to_string()))
            },
        )?;
        let extent = derived_extent(&base, &size);
        fields_partial |= [&name, &base, &size, &extent]
            .iter()
            .any(|field| field["state"] != "known");
        let id = digest(format!("reid.module/1:{fingerprint}:{object:x}").as_bytes());
        push_record(
            &mut records,
            json!({"kind":"module","id":id,"scope":"kernel","object_address":hex(object),"method":"linux.module_list.core_layout","lifecycle":"listed_candidate","name":name,"base":base,"size":size,"extent":extent,"list_evidence":capture_json(&links),"layout_digest":layout.digest,"image_validation":"not_evaluated"}),
            output_bytes,
        )?;
        previous = current;
        current = next;
    }
    if stop_reason == "returned_to_head" && expected_tail != previous {
        stop_reason = "nonreciprocal_link";
    }
    Ok(finish(
        records,
        stop_reason,
        fields_partial,
        capture_json(&anchor),
    ))
}
fn finish(records: Vec<Value>, reason: &str, fields_partial: bool, anchor: Value) -> Inventory {
    let coverage = json!({"method":"linux.module_list.core_layout","status":if reason=="returned_to_head"&&!fields_partial{"complete"}else{"partial"},"stop_reason":reason,"scope":"supplied modules list only","examined_modules":records.len().to_string(),"anchor_evidence":anchor});
    Inventory { records, coverage }
}
fn derived_extent(base: &Value, size: &Value) -> Value {
    if base["state"] != "known" || size["state"] != "known" {
        return json!({"state":"unknown","reason":"dependent_field_unavailable","inputs":["base","size"]});
    }
    let start = base["value"]
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|s| u64::from_str_radix(s, 16).ok());
    let size = size["value"].as_str().and_then(|s| s.parse::<u64>().ok());
    let end = start
        .zip(size)
        .and_then(|(start, size)| start.checked_add(size))
        .filter(|&end| end > 0 && canonical(end - 1));
    match start.zip(end) {
        Some((start, end)) => {
            json!({"state":"known","value":{"physical":false,"start":hex(start),"end_exclusive":hex(end)},"derivation":"checked_virtual_range/1","inputs":["base","size"]})
        }
        None => {
            json!({"state":"invalid","reason":"invalid_or_overflowing_virtual_extent","inputs":["base","size"]})
        }
    }
}
