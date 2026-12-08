use reid_memory::*;
use reid_model::*;
use std::io::Write;

fn source() -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
    file.flush().unwrap();
    file
}

#[test]
fn physical_map_preserves_holes_and_actual_zero_bytes() {
    let file = source();
    let image = Image::open(
        file.path(),
        vec![
            Extent {
                physical_start: 0x1000,
                file_offset: 0,
                length: 4,
            },
            Extent {
                physical_start: 0x1008,
                file_offset: 4,
                length: 4,
            },
        ],
    )
    .unwrap();
    let report = image.read(PhysicalAddress(0x1000), 12).unwrap();
    assert_eq!(
        report.spans,
        vec![
            ReadSpan::Available {
                evidence: EvidenceSpan {
                    physical_address: PhysicalAddress(0x1000),
                    file_offset: FileOffset(0),
                    length: 4
                },
                bytes: vec![0, 1, 2, 3]
            },
            ReadSpan::Missing {
                address: PhysicalAddress(0x1004),
                length: 4
            },
            ReadSpan::Available {
                evidence: EvidenceSpan {
                    physical_address: PhysicalAddress(0x1008),
                    file_offset: FileOffset(4),
                    length: 4
                },
                bytes: vec![4, 5, 6, 7]
            },
        ]
    );
    assert!(matches!(report.exact(), Err(Error::Unavailable { .. })));
}

#[test]
fn invalid_maps_reject_overlap_overflow_and_beyond_eof() {
    let file = source();
    for extents in [
        vec![Extent {
            physical_start: u64::MAX,
            file_offset: 0,
            length: 2,
        }],
        vec![Extent {
            physical_start: 0,
            file_offset: 7,
            length: 2,
        }],
        vec![
            Extent {
                physical_start: 0,
                file_offset: 0,
                length: 5,
            },
            Extent {
                physical_start: 4,
                file_offset: 0,
                length: 2,
            },
        ],
        vec![Extent {
            physical_start: 0,
            file_offset: 0,
            length: 0,
        }],
    ] {
        assert!(Image::open(file.path(), extents).is_err());
    }
}

#[test]
fn read_bounds_are_checked_before_allocation() {
    let file = source();
    let image = Image::open(
        file.path(),
        vec![Extent {
            physical_start: 0,
            file_offset: 0,
            length: 8,
        }],
    )
    .unwrap();
    assert!(image.read(PhysicalAddress(u64::MAX), 2).is_err());
    assert!(image.read(PhysicalAddress(0), MAX_READ + 1).is_err());
    assert!(image.read(PhysicalAddress(0), 0).unwrap().spans.is_empty());
}

#[test]
fn truncation_is_io_failure_not_missing_or_zero_data() {
    let file = source();
    let image = Image::open(
        file.path(),
        vec![Extent {
            physical_start: 0,
            file_offset: 0,
            length: 8,
        }],
    )
    .unwrap();
    file.as_file().set_len(1).unwrap();
    assert!(matches!(
        image.read(PhysicalAddress(0), 8),
        Err(Error::Io(_))
    ));
    assert!(matches!(image.identity(), Err(Error::IdentityChanged)));
}

#[test]
fn concurrent_reads_do_not_share_a_file_cursor() {
    let file = source();
    let image = Image::open(
        file.path(),
        vec![Extent {
            physical_start: 0x8000,
            file_offset: 0,
            length: 8,
        }],
    )
    .unwrap();
    std::thread::scope(|s| {
        for n in 0..8 {
            let image = &image;
            s.spawn(move || {
                for _ in 0..100 {
                    assert_eq!(
                        image
                            .read(PhysicalAddress(0x8000 + n), 1)
                            .unwrap()
                            .exact()
                            .unwrap()
                            .0,
                        vec![n as u8]
                    );
                }
            });
        }
    });
}
