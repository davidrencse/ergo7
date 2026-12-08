use super::{
    LinuxSymbols, at, descriptor, field_offset, list_layout, nonoverlapping, number, validate_base,
    validate_pointer,
};
use reid_model::*;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct LinuxModuleLayout {
    pub digest: String,
    pub modules: u64,
    pub linux_banner: u64,
    pub module_size: u64,
    pub list_offset: u64,
    pub next_offset: u64,
    pub prev_offset: u64,
    pub name_offset: u64,
    pub name_length: usize,
    pub base_offset: u64,
    pub size_offset: u64,
}

impl LinuxModuleLayout {
    pub fn import(bytes: &[u8], expected_digest: &str) -> Result<Self> {
        LinuxSymbols::import(bytes, expected_digest)?.modules()
    }

    pub(super) fn from_value(v: &Value, digest: &str) -> Result<Self> {
        let module = at(v, "/user_types/module")?;
        let core = at(v, "/user_types/module_layout")?;
        let module_size = number(module, "/size")?;
        let core_size = number(core, "/size")?;
        if at(module, "/kind")?.as_str() != Some("struct")
            || at(core, "/kind")?.as_str() != Some("struct")
            || module_size > MAX_READ as u64
            || core_size > MAX_READ as u64
        {
            return Err(Error::Invalid(
                "unsupported module/core_layout structure".into(),
            ));
        }
        let links = list_layout(v)?;
        let list = at(module, "/fields/list")?;
        descriptor(at(list, "/type")?, "struct", "list_head")?;
        let list_offset = field_offset(list, 16, module_size)?;
        if list_offset & 7 != 0 {
            return Err(Error::Invalid("unaligned module list field".into()));
        }
        let name = at(module, "/fields/name")?;
        if at(name, "/type/kind")?.as_str() != Some("array") {
            return Err(Error::Invalid("module name is not a fixed array".into()));
        }
        let name_length = number(name, "/type/count")?;
        if name_length == 0 || name_length > 65536 {
            return Err(Error::Invalid("module name length out of bounds".into()));
        }
        validate_base(v, at(name, "/type/subtype")?, "char", 1, None)?;
        let name_offset = field_offset(name, name_length, module_size)?;
        let core_field = at(module, "/fields/core_layout")?;
        descriptor(at(core_field, "/type")?, "struct", "module_layout")?;
        let core_offset = field_offset(core_field, core_size, module_size)?;
        let base = at(core, "/fields/base")?;
        validate_pointer(at(base, "/type")?)?;
        validate_base(v, at(base, "/type/subtype")?, "void", 0, Some(false))?;
        let base_offset = field_offset(base, 8, core_size)?;
        let size = at(core, "/fields/size")?;
        validate_base(v, at(size, "/type")?, "int", 4, Some(false))?;
        let size_offset = field_offset(size, 4, core_size)?;
        nonoverlapping(&[(base_offset, 8), (size_offset, 4)])?;
        nonoverlapping(&[
            (list_offset, 16),
            (name_offset, name_length),
            (core_offset, core_size),
        ])?;
        Ok(Self {
            digest: digest.into(),
            modules: number(v, "/symbols/modules/address")?,
            linux_banner: number(v, "/symbols/linux_banner/address")?,
            module_size,
            list_offset,
            next_offset: links.next,
            prev_offset: links.prev,
            name_offset,
            name_length: name_length as usize,
            base_offset: checked_end(core_offset, base_offset)?,
            size_offset: checked_end(core_offset, size_offset)?,
        })
    }
}
