use reid_memory::{Extent, Image};
use reid_model::{PhysicalAddress, PhysicalRead};

#[test]
fn retained_file_handle_does_not_follow_a_replaced_pathname() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("evidence.bin");
    std::fs::write(&path, [1, 2, 3]).unwrap();
    let selected = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, [9, 9, 9]).unwrap();
    let image = Image::from_file(
        selected,
        vec![Extent {
            physical_start: 0x1000,
            file_offset: 0,
            length: 3,
        }],
    )
    .unwrap();
    assert_eq!(
        image
            .read(PhysicalAddress(0x1000), 3)
            .unwrap()
            .exact()
            .unwrap()
            .0,
        vec![1, 2, 3]
    );
}
