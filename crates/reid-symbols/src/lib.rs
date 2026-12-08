//! Narrow, offline ISF 6.2.0 layout importer for the initial Linux slice.
mod modules;
pub use modules::LinuxModuleLayout;
use reid_model::*;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct LinuxLayout {
    pub digest: String,
    pub init_task: u64,
    pub linux_banner: u64,
    pub task_size: u64,
    pub tasks_offset: u64,
    pub next_offset: u64,
    pub prev_offset: u64,
    pub pid_offset: u64,
    pub comm_offset: u64,
    pub comm_length: usize,
}

pub struct LinuxSymbols {
    digest: String,
    value: Value,
}

impl LinuxSymbols {
    pub fn import(bytes: &[u8], expected_digest: &str) -> Result<Self> {
        let actual_digest = digest(bytes);
        if actual_digest != expected_digest {
            return Err(Error::Invalid("symbol digest mismatch".into()));
        }
        let value = parse_json(bytes)?;
        if value.pointer("/metadata/format").and_then(Value::as_str) != Some("6.2.0")
            || !value
                .pointer("/metadata/linux")
                .is_some_and(Value::is_object)
        {
            return Err(Error::Invalid("requires Linux ISF 6.2.0".into()));
        }
        Ok(Self {
            digest: actual_digest,
            value,
        })
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn banner_address(&self) -> Result<u64> {
        number(&self.value, "/symbols/linux_banner/address")
    }
    pub fn processes(&self) -> Result<LinuxLayout> {
        LinuxLayout::from_value(&self.value, &self.digest)
    }
    pub fn modules(&self) -> Result<LinuxModuleLayout> {
        LinuxModuleLayout::from_value(&self.value, &self.digest)
    }
}

impl LinuxLayout {
    pub fn import(bytes: &[u8], expected_digest: &str) -> Result<Self> {
        LinuxSymbols::import(bytes, expected_digest)?.processes()
    }

    fn from_value(v: &Value, actual_digest: &str) -> Result<Self> {
        let task = at(v, "/user_types/task_struct")?;
        let links = list_layout(v)?;
        let task_size = number(task, "/size")?;
        if at(task, "/kind")?.as_str() != Some("struct") || task_size > MAX_READ as u64 {
            return Err(Error::Invalid("unsupported task/list structure".into()));
        }
        let tasks = at(task, "/fields/tasks")?;
        descriptor(at(tasks, "/type")?, "struct", "list_head")?;
        let tasks_offset = field_offset(tasks, 16, task_size)?;
        let pid = at(task, "/fields/pid")?;
        validate_base(v, at(pid, "/type")?, "int", 4, Some(true))?;
        let pid_offset = field_offset(pid, 4, task_size)?;
        let comm = at(task, "/fields/comm")?;
        if at(comm, "/type/kind")?.as_str() != Some("array") {
            return Err(Error::Invalid("comm must be a fixed array".into()));
        }
        let comm_length = number(comm, "/type/count")?;
        if comm_length == 0 || comm_length > 65536 {
            return Err(Error::Invalid("comm length out of bounds".into()));
        }
        validate_base(v, at(comm, "/type/subtype")?, "char", 1, None)?;
        let comm_offset = field_offset(comm, comm_length, task_size)?;
        nonoverlapping(&[
            (tasks_offset, 16),
            (pid_offset, 4),
            (comm_offset, comm_length),
        ])?;
        Ok(Self {
            digest: actual_digest.into(),
            init_task: number(v, "/symbols/init_task/address")?,
            linux_banner: number(v, "/symbols/linux_banner/address")?,
            task_size,
            tasks_offset,
            next_offset: links.next,
            prev_offset: links.prev,
            pid_offset,
            comm_offset,
            comm_length: comm_length as usize,
        })
    }
}

struct ListLayout {
    next: u64,
    prev: u64,
}

fn list_layout(v: &Value) -> Result<ListLayout> {
    let list = at(v, "/user_types/list_head")?;
    if at(list, "/kind")?.as_str() != Some("struct") || number(list, "/size")? != 16 {
        return Err(Error::Invalid("unsupported list_head layout".into()));
    }
    let next = at(list, "/fields/next")?;
    let prev = at(list, "/fields/prev")?;
    for field in [next, prev] {
        validate_pointer(at(field, "/type")?)?;
        descriptor(at(field, "/type/subtype")?, "struct", "list_head")?;
    }
    let next = field_offset(next, 8, 16)?;
    let prev = field_offset(prev, 8, 16)?;
    nonoverlapping(&[(next, 8), (prev, 8)])?;
    Ok(ListLayout { next, prev })
}

fn validate_pointer(desc: &Value) -> Result<()> {
    if at(desc, "/kind")?.as_str() != Some("pointer")
        || desc.get("size").is_some_and(|n| n.as_u64() != Some(8))
    {
        return Err(Error::Invalid(
            "required x64 pointer encoding unavailable".into(),
        ));
    }
    Ok(())
}

fn at<'a>(v: &'a Value, path: &str) -> Result<&'a Value> {
    v.pointer(path)
        .ok_or_else(|| Error::Invalid(format!("missing required layout field {path}")))
}
fn number(v: &Value, path: &str) -> Result<u64> {
    at(v, path)?
        .as_u64()
        .ok_or_else(|| Error::Invalid(format!("invalid integer at {path}")))
}
fn descriptor(v: &Value, kind: &str, name: &str) -> Result<()> {
    if v.get("kind").and_then(Value::as_str) != Some(kind)
        || v.get("name").and_then(Value::as_str) != Some(name)
    {
        return Err(Error::Invalid(
            "unsupported required type descriptor".into(),
        ));
    }
    Ok(())
}
fn validate_base(
    v: &Value,
    desc: &Value,
    kind: &str,
    size: u64,
    signed: Option<bool>,
) -> Result<()> {
    if desc.get("kind").and_then(Value::as_str) != Some("base") {
        return Err(Error::Invalid("required base type missing".into()));
    }
    let name = desc
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Invalid("base name missing".into()))?;
    let base = v
        .get("base_types")
        .and_then(|b| b.get(name))
        .ok_or_else(|| Error::Invalid("unresolved base type".into()))?;
    if base.get("kind").and_then(Value::as_str) != Some(kind)
        || base.get("endian").and_then(Value::as_str) != Some("little")
        || base.get("size").and_then(Value::as_u64) != Some(size)
        || signed.is_some_and(|s| base.get("signed").and_then(Value::as_bool) != Some(s))
    {
        return Err(Error::Invalid("unsupported required base encoding".into()));
    }
    Ok(())
}
fn field_offset(field: &Value, size: u64, container: u64) -> Result<u64> {
    let offset = number(field, "/offset")?;
    if checked_end(offset, size)? > container {
        return Err(Error::Invalid("field exceeds containing type".into()));
    }
    Ok(offset)
}
fn nonoverlapping(fields: &[(u64, u64)]) -> Result<()> {
    let mut fields = fields.to_vec();
    fields.sort_unstable();
    for pair in fields.windows(2) {
        if checked_end(pair[0].0, pair[0].1)? > pair[1].0 {
            return Err(Error::Invalid("overlapping required fields".into()));
        }
    }
    Ok(())
}
