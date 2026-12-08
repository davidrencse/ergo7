use reid_core::formats::*;
use reid_core::{Limits, ReadBudget};
use reid_memory::Extent;
use reid_model::*;
use std::io::Write;

fn header(start: u64, end: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(0x4c694d45u32.to_le_bytes());
    bytes.extend(1u32.to_le_bytes());
    bytes.extend(start.to_le_bytes());
    bytes.extend(end.to_le_bytes());
    bytes.extend([0; 8]);
    bytes
}

fn source(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(bytes).unwrap();
    file.flush().unwrap();
    file
}

fn open(bytes: &[u8]) -> Result<(reid_memory::Image, ImageLayout)> {
    let file = source(bytes);
    open_image(
        file.reopen().unwrap(),
        ImageFormat::Lime,
        &[],
        &ReadBudget::new(&Limits::default()).unwrap(),
    )
}

#[test]
fn lime_headers_preserve_inclusive_ends_file_offsets_and_unavailable_gaps() {
    let mut bytes = header(0x1000, 0x1002);
    bytes.extend([0, 7, 9]);
    bytes.extend(header(0x1008, 0x1008));
    bytes.push(42);
    let (image, layout) = open(&bytes).unwrap();
    assert_eq!(layout.format, ImageFormat::Lime);
    assert_eq!(layout.source_length, 68);
    let map: Vec<_> = layout
        .extents
        .iter()
        .map(|e| (e.physical_start, e.file_offset, e.length))
        .collect();
    assert_eq!(map, vec![(0x1000, 32, 3), (0x1008, 67, 1)]);
    let read = image.read(PhysicalAddress(0x1000), 9).unwrap();
    assert_eq!(
        read.spans,
        vec![
            ReadSpan::Available {
                evidence: EvidenceSpan {
                    physical_address: PhysicalAddress(0x1000),
                    file_offset: FileOffset(32),
                    length: 3
                },
                bytes: vec![0, 7, 9]
            },
            ReadSpan::Missing {
                address: PhysicalAddress(0x1003),
                length: 5
            },
            ReadSpan::Available {
                evidence: EvidenceSpan {
                    physical_address: PhysicalAddress(0x1008),
                    file_offset: FileOffset(67),
                    length: 1
                },
                bytes: vec![42]
            },
        ]
    );
    assert_eq!(layout.headers[1].file_offset, 35);
    assert_eq!(layout.headers[0].sha256, digest(&bytes[..32]));
    assert_eq!(layout.report().unwrap()["interior_gaps"][0]["length"], "5");
    assert_eq!(layout.report().unwrap()["source_identity_verified"], false);
}

#[test]
fn out_of_order_nonoverlapping_ranges_are_normalized_without_relocating_payloads() {
    let mut bytes = header(0x8000, 0x8000);
    bytes.push(8);
    bytes.extend(header(0x1000, 0x1000));
    bytes.push(1);
    let (image, layout) = open(&bytes).unwrap();
    assert_eq!(layout.extents[0].physical_start, 0x1000);
    assert_eq!(layout.extents[0].file_offset, 65);
    assert_eq!(
        image
            .read(PhysicalAddress(0x8000), 1)
            .unwrap()
            .exact()
            .unwrap()
            .0,
        vec![8]
    );
}

#[test]
fn highest_representable_half_open_range_remains_readable() {
    let mut bytes = header(u64::MAX - 1, u64::MAX - 1);
    bytes.push(8);
    let (image, _) = open(&bytes).unwrap();
    assert_eq!(
        image
            .read(PhysicalAddress(u64::MAX - 1), 1)
            .unwrap()
            .exact()
            .unwrap()
            .0,
        vec![8]
    );
}

#[test]
fn reserved_bytes_are_preserved_as_header_evidence_without_becoming_extensions() {
    let mut bytes = header(0, 0);
    bytes[24] = 0x80;
    bytes.push(8);
    let (_, layout) = open(&bytes).unwrap();
    assert!(layout.headers[0].reserved_nonzero);
    assert_eq!(layout.headers[0].sha256, digest(&bytes[..32]));
}

#[test]
fn truncated_headers_and_trailing_bytes_do_not_fall_back_to_raw() {
    let full = header(0, 0);
    for n in 0..32 {
        assert!(open(&full[..n]).is_err(), "accepted header length {n}");
    }
    for n in 1..32 {
        let mut bytes = full.clone();
        bytes.push(1);
        bytes.extend(vec![0; n]);
        assert!(open(&bytes).is_err(), "accepted trailing length {n}");
    }
}

#[test]
fn versions_endianness_bad_magic_and_compressed_data_are_not_guessed() {
    for prefix in [
        0x4c694d45u32.to_be_bytes(),
        0x12345678u32.to_le_bytes(),
        [0x78, 0x9c, 0, 0],
    ] {
        let mut bytes = header(0, 0);
        bytes[..4].copy_from_slice(&prefix);
        bytes.push(1);
        let error = open(&bytes).err().unwrap().to_string();
        assert!(error.contains("unsupported"), "{error}");
    }
    let mut bytes = header(0, 0);
    bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
    bytes.push(1);
    assert!(
        open(&bytes)
            .err()
            .unwrap()
            .to_string()
            .contains("unsupported")
    );
}

#[test]
fn reversed_overlapping_and_overflowing_ranges_reject() {
    for (start, end) in [(2, 1), (u64::MAX, u64::MAX), (0, u64::MAX)] {
        assert!(open(&header(start, end)).is_err());
    }
    let mut bytes = header(0x1000, 0x1001);
    bytes.extend([0, 0]);
    bytes.extend(header(0x1001, 0x1001));
    bytes.push(0);
    assert!(open(&bytes).is_err());
}

#[test]
fn oversized_advertised_payload_rejects_without_reading_or_allocating_it() {
    let bytes = header(0, (1u64 << 40) - 1);
    assert!(open(&bytes).is_err());
    let mut bytes = header(0, 3);
    bytes.extend([1, 2, 3]);
    assert!(open(&bytes).is_err());
}

#[test]
fn explicit_maps_cannot_override_lime_headers_and_raw_requires_a_map() {
    let mut bytes = header(0x1000, 0x1000);
    bytes.push(7);
    let file = source(&bytes);
    let budget = ReadBudget::new(&Limits::default()).unwrap();
    let map = vec![Extent {
        physical_start: 0,
        file_offset: 0,
        length: 1,
    }];
    assert!(open_image(file.reopen().unwrap(), ImageFormat::Lime, &map, &budget).is_err());
    assert!(open_image(file.reopen().unwrap(), ImageFormat::Raw, &[], &budget).is_err());
    let (image, layout) =
        open_image(file.reopen().unwrap(), ImageFormat::Raw, &map, &budget).unwrap();
    assert_eq!(
        image
            .read(PhysicalAddress(0), 1)
            .unwrap()
            .exact()
            .unwrap()
            .0,
        vec![0x45]
    );
    assert!(layout.headers.is_empty());
}

#[test]
fn header_reads_obey_the_job_byte_budget() {
    let mut bytes = header(0, 0);
    bytes.push(7);
    let file = source(&bytes);
    let limits = Limits {
        max_read_bytes: 31,
        ..Limits::default()
    };
    assert!(matches!(
        open_image(
            file.reopen().unwrap(),
            ImageFormat::Lime,
            &[],
            &ReadBudget::new(&limits).unwrap()
        ),
        Err(Error::Budget("read bytes"))
    ));
}

#[test]
fn excess_range_count_is_bounded_before_consuming_all_headers() {
    let mut bytes = Vec::new();
    for pa in 0..65_537 {
        bytes.extend(header(pa, pa));
        bytes.push(0);
    }
    assert!(matches!(
        open(&bytes),
        Err(Error::Budget("container ranges"))
    ));
}

#[test]
fn metadata_report_uses_validated_raw_mapping_and_has_no_invented_outer_holes() {
    let file = source(&[4, 5, 6]);
    let map = vec![Extent {
        physical_start: 0x8000,
        file_offset: 0,
        length: 3,
    }];
    let layout = inspect_image(file.path(), ImageFormat::Raw, &map, &Limits::default()).unwrap();
    let report = layout.report().unwrap();
    assert_eq!(report["mapped_bytes"], "3");
    assert_eq!(report["mapped_bounds"]["end_exclusive"], "0x8003");
    assert!(report["interior_gaps"].as_array().unwrap().is_empty());
}

#[test]
fn container_probe_and_hashing_share_one_budget_instead_of_resetting_it() {
    let mut bytes = header(0, 0);
    bytes.push(7);
    let file = source(&bytes);
    let profile = reid_core::Profile {
        schema: "reid.profile.m1/1".into(),
        target_os: "linux".into(),
        architecture: "x86_64".into(),
        symbols_sha256: String::new(),
        expected_banner: String::new(),
        kernel_slide: 0,
        translation: reid_translate::X64Profile {
            root: 0,
            physical_bits: 48,
            nx_enabled: true,
            page_1g_enabled: true,
            pcid_enabled: false,
        },
        image_format: ImageFormat::Lime,
        extents: Vec::new(),
    };
    let limits = Limits {
        max_read_bytes: 65,
        ..Limits::default()
    };
    let (session, _) = reid_core::Session::open(file.path(), &profile, &limits).unwrap();
    assert_eq!(session.identity().unwrap(), digest(&bytes));
    assert!(matches!(
        session.read(PhysicalAddress(0), 1),
        Err(Error::Budget("read bytes"))
    ));
}
