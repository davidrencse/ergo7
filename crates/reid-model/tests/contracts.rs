use reid_model::*;

#[test]
fn interval_rejects_overflow_without_rejecting_valid_empty_interval() {
    assert_eq!(checked_end(42, 0).unwrap(), 42);
    assert!(checked_end(u64::MAX, 1).is_err());
}

#[test]
fn missing_bytes_cannot_be_returned_as_zeros_by_exact_read() {
    let report = ReadReport {
        spans: vec![ReadSpan::Missing {
            address: PhysicalAddress(8),
            length: 4,
        }],
    };
    assert!(matches!(
        report.exact(),
        Err(Error::Unavailable {
            address: 8,
            length: 4
        })
    ));
}

#[test]
fn exact_read_retains_bytes_and_source_locations() {
    let span = EvidenceSpan {
        physical_address: PhysicalAddress(0x1000),
        file_offset: FileOffset(32),
        length: 2,
    };
    let report = ReadReport {
        spans: vec![ReadSpan::Available {
            evidence: span.clone(),
            bytes: vec![0, 7],
        }],
    };
    assert_eq!(report.exact().unwrap(), (vec![0, 7], vec![span]));
}

#[test]
fn sha256_matches_independent_standard_vector() {
    assert_eq!(
        digest(b"abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
