use reid_model::*;
use reid_translate::*;

struct Tables(Vec<u8>);
impl Tables {
    fn new() -> Self {
        let mut t = Self(vec![0; 0x5000]);
        t.set(0x1000, 0x2007);
        t.set(0x1800, 0x2007);
        t.set(0x2000, 0x3007);
        t.set(0x3010, 0x4007);
        t.set(0x4010, 0xa007);
        t
    }
    fn set(&mut self, address: usize, value: u64) {
        self.0[address..address + 8].copy_from_slice(&value.to_le_bytes());
    }
}
impl PhysicalRead for Tables {
    fn read(&self, address: PhysicalAddress, length: usize) -> Result<ReadReport> {
        let start = address.0 as usize;
        match self.0.get(start..start + length) {
            Some(bytes) => Ok(ReadReport {
                spans: vec![ReadSpan::Available {
                    evidence: EvidenceSpan {
                        physical_address: address,
                        file_offset: FileOffset(address.0),
                        length,
                    },
                    bytes: bytes.to_vec(),
                }],
            }),
            None => Err(Error::Unavailable {
                address: address.0,
                length,
            }),
        }
    }
}
fn profile() -> X64Profile {
    X64Profile {
        root: 0x1000,
        physical_bits: 48,
        nx_enabled: true,
        page_1g_enabled: true,
        pcid_enabled: false,
    }
}

#[test]
fn four_level_walk_preserves_offset_and_every_table_decision() {
    let translation = translate(&Tables::new(), &profile(), VirtualAddress(0x402123)).unwrap();
    assert_eq!(translation.physical_address, PhysicalAddress(0xa123));
    assert_eq!(translation.leaf_size, 4096);
    let offsets: Vec<_> = translation
        .walk
        .iter()
        .map(|s| s.evidence[0].file_offset.0)
        .collect();
    assert_eq!(offsets, vec![0x1000, 0x2000, 0x3010, 0x4010]);
    assert_eq!(
        translation.permissions,
        Permissions {
            writable: true,
            user: true,
            executable: true
        }
    );
    assert_eq!(
        translate(
            &Tables::new(),
            &profile(),
            VirtualAddress(0xffff800000402123)
        )
        .unwrap()
        .physical_address,
        PhysicalAddress(0xa123)
    );
}

#[test]
fn ancestor_permissions_are_combined_and_not_overwritten_by_leaf() {
    let mut tables = Tables::new();
    tables.set(0x1000, (1 << 63) | 0x2001);
    let translation = translate(&tables, &profile(), VirtualAddress(0x402123)).unwrap();
    assert_eq!(
        translation.permissions,
        Permissions {
            writable: false,
            user: false,
            executable: false
        }
    );
}

#[test]
fn huge_pages_preserve_offsets_and_allow_large_leaf_pat_bit() {
    let mut tables = Tables::new();
    tables.set(0x3010, 0x201087);
    let translation = translate(&tables, &profile(), VirtualAddress(0x402123)).unwrap();
    assert_eq!(translation.physical_address, PhysicalAddress(0x202123));
    assert_eq!(translation.leaf_size, 2 * 1024 * 1024);
    tables.set(0x2000, 0x40001087);
    let translation = translate(&tables, &profile(), VirtualAddress(0x402123)).unwrap();
    assert_eq!(translation.physical_address, PhysicalAddress(0x40402123));
    assert_eq!(translation.leaf_size, 1024 * 1024 * 1024);
}

#[test]
fn invalid_canonical_addresses_and_missing_entries_fault() {
    assert!(
        translate(
            &Tables::new(),
            &profile(),
            VirtualAddress(0x0000800000402123)
        )
        .is_err()
    );
    let mut tables = Tables::new();
    tables.set(0x4010, 0);
    assert!(matches!(
        translate(&tables, &profile(), VirtualAddress(0x402123)),
        Err(Error::Translation {
            reason: "not_present",
            ..
        })
    ));
}

#[test]
fn reserved_bits_unsupported_huge_pages_and_bad_alignment_fault() {
    for (slot, entry) in [
        (0x1000, 0x2087),
        (0x4010, (1u64 << 48) | 0xa007),
        (0x3010, 0x202087),
    ] {
        let mut tables = Tables::new();
        tables.set(slot, entry);
        assert!(translate(&tables, &profile(), VirtualAddress(0x402123)).is_err());
    }
    let mut tables = Tables::new();
    tables.set(0x2000, 0x40000087);
    let mut p = profile();
    p.page_1g_enabled = false;
    assert!(translate(&tables, &p, VirtualAddress(0x402123)).is_err());
    let mut tables = Tables::new();
    tables.set(0x4010, (1 << 63) | 0xa007);
    p = profile();
    p.nx_enabled = false;
    assert!(translate(&tables, &p, VirtualAddress(0x402123)).is_err());
}

#[test]
fn roots_with_pcid_are_decoded_only_under_explicit_configuration() {
    let mut p = profile();
    p.root = 0x1123;
    assert!(translate(&Tables::new(), &p, VirtualAddress(0x402123)).is_err());
    p.pcid_enabled = true;
    assert_eq!(
        translate(&Tables::new(), &p, VirtualAddress(0x402123))
            .unwrap()
            .physical_address,
        PhysicalAddress(0xa123)
    );
    p.physical_bits = 63;
    assert!(translate(&Tables::new(), &p, VirtualAddress(0x402123)).is_err());
}

#[test]
fn unavailable_table_bytes_remain_an_unavailable_memory_error() {
    let mut tables = Tables::new();
    tables.set(0x1000, 0x7007);
    assert!(matches!(
        translate(&tables, &profile(), VirtualAddress(0x402123)),
        Err(Error::Unavailable { .. })
    ));
}

#[test]
fn page_offset_property_uses_literal_independent_mapping() {
    for offset in [0, 1, 127, 1024, 4095] {
        assert_eq!(
            translate(
                &Tables::new(),
                &profile(),
                VirtualAddress(0x402000 + offset)
            )
            .unwrap()
            .physical_address,
            PhysicalAddress(0xa000 + offset)
        );
    }
}
