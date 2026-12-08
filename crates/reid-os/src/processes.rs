use super::*;
use reid_symbols::LinuxLayout;

pub(super) fn enumerate(
    session: &Session,
    layout: &LinuxLayout,
    slide: u64,
    limit: usize,
    fingerprint: &str,
    output_bytes: &mut usize,
) -> Result<Inventory> {
    let init_task = checked_end(layout.init_task, slide)?;
    let head = checked_end(init_task, layout.tasks_offset)?;
    let mut records = Vec::new();
    let mut visited = BTreeSet::new();
    let mut current = head;
    let mut stop_reason = "returned_to_head";
    let mut fields_partial = false;
    loop {
        if current == head && !visited.is_empty() {
            break;
        }
        if !visited.insert(current) {
            stop_reason = "cycle";
            break;
        }
        if records.len() >= limit {
            stop_reason = "process_limit";
            break;
        }
        session.check_deadline()?;
        if !valid_object_link(current, layout.tasks_offset, layout.task_size) {
            stop_reason = "invalid_list_pointer";
            break;
        }
        let task = current - layout.tasks_offset;
        let links = match session.virtual_read(VirtualAddress(current), 16) {
            Ok(value) => value,
            Err(error) if target_gap(&error) => {
                stop_reason = "unavailable_list";
                break;
            }
            Err(error) => return Err(error),
        };
        let next = pointer(&links.bytes, layout.next_offset)?;
        let pid = read_field(session, checked_end(task, layout.pid_offset)?, 4, |bytes| {
            let value = i32::from_le_bytes(
                bytes
                    .try_into()
                    .map_err(|_| Error::Invalid("PID width".into()))?,
            );
            if value < 0 {
                return Err(Error::Invalid("negative PID".into()));
            }
            Ok(json!(value))
        })?;
        let name = read_field(
            session,
            checked_end(task, layout.comm_offset)?,
            layout.comm_length,
            string_value,
        )?;
        fields_partial |= pid["state"] != "known" || name["state"] != "known";
        let id = digest(format!("reid.process/2:{fingerprint}:{task:x}").as_bytes());
        push_record(
            &mut records,
            json!({"kind":"process","id":id,"object_address":hex(task),"method":"linux.task_list","lifecycle":"listed_candidate","pid":pid,"name":name,"list_evidence":capture_json(&links),"layout_digest":layout.digest}),
            output_bytes,
        )?;
        if !valid_object_link(next, layout.tasks_offset, layout.task_size) {
            stop_reason = "invalid_list_pointer";
            break;
        }
        let next_prev =
            match session.virtual_read(VirtualAddress(checked_end(next, layout.prev_offset)?), 8) {
                Ok(value) => value,
                Err(error) if target_gap(&error) => {
                    stop_reason = "unavailable_list";
                    break;
                }
                Err(error) => return Err(error),
            };
        if pointer(&next_prev.bytes, 0)? != current {
            stop_reason = "nonreciprocal_link";
            break;
        }
        current = next;
    }
    let coverage = json!({"method":"linux.task_list","status":if stop_reason=="returned_to_head"&&!fields_partial{"complete"}else{"partial"},"stop_reason":stop_reason,"examined_processes":records.len().to_string(),"scope":"supplied init_task list only"});
    Ok(Inventory { records, coverage })
}
