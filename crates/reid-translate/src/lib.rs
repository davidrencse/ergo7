//! Explicitly configured target translation; never uses host page tables.
use reid_model::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X64Profile {
    pub root: u64,
    pub physical_bits: u8,
    pub nx_enabled: bool,
    pub page_1g_enabled: bool,
    pub pcid_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Permissions {
    pub writable: bool,
    pub user: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WalkStep {
    pub level: u8,
    pub entry: u64,
    pub evidence: Vec<EvidenceSpan>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Translation {
    pub physical_address: PhysicalAddress,
    pub leaf_size: u64,
    pub permissions: Permissions,
    pub walk: Vec<WalkStep>,
}

pub fn translate(
    reader: &dyn PhysicalRead,
    profile: &X64Profile,
    address: VirtualAddress,
) -> Result<Translation> {
    if !(32..=52).contains(&profile.physical_bits) {
        return Err(Error::Invalid(
            "physical address width must be 32..52".into(),
        ));
    }
    let physical_mask = ((1u64 << profile.physical_bits) - 1) & !0xfff;
    let allowed_root_low = if profile.pcid_enabled { 0xfff } else { 0x18 };
    if profile.root & !(physical_mask | allowed_root_low) != 0 {
        return Err(Error::Invalid(
            "invalid root bits for configured paging mode".into(),
        ));
    }
    let canonical = (((address.0 << 16) as i64) >> 16) as u64;
    if canonical != address.0 {
        return Err(Error::Translation {
            address: address.0,
            reason: "noncanonical",
        });
    }
    let mut table = profile.root & physical_mask;
    let mut permissions = Permissions {
        writable: true,
        user: true,
        executable: true,
    };
    let mut walk = Vec::new();
    for level in (1u8..=4).rev() {
        let shift = 12 + 9 * (level - 1);
        let index = (address.0 >> shift) & 0x1ff;
        let entry_address = checked_end(table, index * 8)?;
        let (bytes, evidence) = reader.read(PhysicalAddress(entry_address), 8)?.exact()?;
        let entry = u64::from_le_bytes(
            bytes
                .try_into()
                .map_err(|_| Error::Invalid("short PTE read".into()))?,
        );
        if entry & 1 == 0 {
            return Err(Error::Translation {
                address: address.0,
                reason: "not_present",
            });
        }
        let reserved_physical = entry & 0x000f_ffff_ffff_f000 & !physical_mask;
        if reserved_physical != 0 || (!profile.nx_enabled && entry & (1 << 63) != 0) {
            return Err(Error::Translation {
                address: address.0,
                reason: "reserved_bits",
            });
        }
        permissions.writable &= entry & 2 != 0;
        permissions.user &= entry & 4 != 0;
        permissions.executable &= entry & (1 << 63) == 0;
        walk.push(WalkStep {
            level,
            entry,
            evidence,
        });
        let large = entry & 0x80 != 0 && level != 1;
        if large && (level == 4 || (level == 3 && !profile.page_1g_enabled)) {
            return Err(Error::Translation {
                address: address.0,
                reason: "unsupported_large_page",
            });
        }
        if level == 1 || large {
            let leaf_size = 1u64 << shift;
            // Bit 12 is PAT for large leaves, not part of their base address.
            let reserved_alignment = (leaf_size - 1) & !0x1fff;
            if large && entry & reserved_alignment != 0 {
                return Err(Error::Translation {
                    address: address.0,
                    reason: "misaligned_leaf",
                });
            }
            let base = entry & physical_mask & !(leaf_size - 1);
            return Ok(Translation {
                physical_address: PhysicalAddress(base | (address.0 & (leaf_size - 1))),
                leaf_size,
                permissions,
                walk,
            });
        }
        table = entry & physical_mask;
    }
    Err(Error::Invalid("page walk did not terminate".into()))
}
