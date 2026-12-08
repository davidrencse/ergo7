#![allow(dead_code)]
use reid_core::{Limits, Profile};
use reid_memory::Extent;
use reid_model::digest;
use reid_translate::X64Profile;
use serde_json::json;
use std::io::Write;

pub const KERNEL: u64 = 0xffff800000400000;
pub const BANNER: &str = "Linux version Reid synthetic fixture\n";

pub struct Fixture {
    pub image: tempfile::NamedTempFile,
    pub symbols: Vec<u8>,
    pub profile: Profile,
}

pub fn write_u64(image: &mut [u8], pa: usize, value: u64) {
    image[pa..pa + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn fixture() -> Fixture {
    let mut bytes = vec![0u8; 0xd000];
    write_u64(&mut bytes, 0x1800, 0x2007);
    write_u64(&mut bytes, 0x2000, 0x3007);
    write_u64(&mut bytes, 0x3010, 0x4007);
    for index in 0..5 {
        write_u64(
            &mut bytes,
            0x4000 + index * 8,
            (0x8000 + index * 4096) as u64 | 7,
        );
    }
    for (i, (pid, name)) in [
        (0u32, "swapper/0"),
        (42, "reid-demo"),
        (1337, "fixture-worker"),
    ]
    .iter()
    .enumerate()
    {
        let pa = 0x8000 + i * 0x100;
        write_u64(
            &mut bytes,
            pa + 8,
            KERNEL + (((i + 1) % 3) * 0x100 + 8) as u64,
        );
        write_u64(
            &mut bytes,
            pa + 16,
            KERNEL + (((i + 2) % 3) * 0x100 + 8) as u64,
        );
        bytes[pa + 24..pa + 28].copy_from_slice(&pid.to_le_bytes());
        bytes[pa + 28..pa + 28 + name.len()].copy_from_slice(name.as_bytes());
    }
    bytes[0xc000..0xc000 + BANNER.len()].copy_from_slice(BANNER.as_bytes());
    let symbols = serde_json::to_vec(&json!({
        "metadata": {"format": "6.2.0", "linux": {}},
        "base_types": {
            "int": {"kind": "int", "size": 4, "signed": true, "endian": "little"},
            "char": {"kind": "char", "size": 1, "signed": true, "endian": "little"}
        },
        "user_types": {
            "task_struct": {"kind": "struct", "size": 64, "fields": {
                "tasks": {"offset": 8, "type": {"kind": "struct", "name": "list_head"}},
                "pid": {"offset": 24, "type": {"kind": "base", "name": "int"}},
                "comm": {"offset": 28, "type": {"kind": "array", "count": 16, "subtype": {"kind": "base", "name": "char"}}}
            }},
            "list_head": {"kind": "struct", "size": 16, "fields": {
                "next": {"offset": 0, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}},
                "prev": {"offset": 8, "type": {"kind": "pointer", "subtype": {"kind": "struct", "name": "list_head"}}}
            }}
        },
        "symbols": {"init_task": {"address": KERNEL}, "linux_banner": {"address": KERNEL + 0x4000}}, "enums": {}
    })).unwrap();
    let mut image = tempfile::NamedTempFile::new().unwrap();
    image.write_all(&[0x52; 0x200]).unwrap();
    image.write_all(&bytes[0x1000..]).unwrap();
    image.flush().unwrap();
    let profile = Profile {
        image_format: reid_core::formats::ImageFormat::Raw,
        schema: "reid.profile.m1/1".into(),
        target_os: "linux".into(),
        architecture: "x86_64".into(),
        symbols_sha256: digest(&symbols),
        expected_banner: BANNER.into(),
        kernel_slide: 0,
        translation: X64Profile {
            root: 0x1000,
            physical_bits: 48,
            nx_enabled: true,
            page_1g_enabled: true,
            pcid_enabled: false,
        },
        extents: vec![Extent {
            physical_start: 0x1000,
            file_offset: 0x200,
            length: 0xc000,
        }],
    };
    Fixture {
        image,
        symbols,
        profile,
    }
}

pub fn defaults() -> Limits {
    Limits::default()
}

pub fn lime_fixture() -> Fixture {
    into_lime(fixture())
}

pub fn into_lime(mut fixture: Fixture) -> Fixture {
    let raw = std::fs::read(fixture.image.path()).unwrap();
    let mut bytes = Vec::new();
    for (start, length) in [(0x1000u64, 0x4000u64), (0x8000, 0x1000), (0xc000, 0x1000)] {
        bytes.extend(0x4c694d45u32.to_le_bytes());
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(start.to_le_bytes());
        bytes.extend((start + length - 1).to_le_bytes());
        bytes.extend([0; 8]);
        let offset = (start - 0xe00) as usize;
        bytes.extend(&raw[offset..offset + length as usize]);
    }
    let mut image = tempfile::NamedTempFile::new().unwrap();
    image.write_all(&bytes).unwrap();
    image.flush().unwrap();
    fixture.image = image;
    fixture.profile.extents.clear();
    fixture.profile.image_format = reid_core::formats::ImageFormat::Lime;
    fixture
}

pub fn modules_fixture() -> Fixture {
    let mut f = fixture();
    let mut raw = std::fs::read(f.image.path()).unwrap();
    let index = |pa: usize| pa - 0xe00;
    write_u64(&mut raw, index(0x8500), KERNEL + 0x608);
    write_u64(&mut raw, index(0x8508), KERNEL + 0x708);
    for (i, (name, base, size)) in [
        ("reid_alpha", KERNEL + 0x100000, 0x3000u32),
        ("reid_beta", KERNEL + 0x200000, 0x5000u32),
    ]
    .iter()
    .enumerate()
    {
        let pa = 0x8600 + i * 0x100;
        write_u64(
            &mut raw,
            index(pa + 8),
            if i == 0 {
                KERNEL + 0x708
            } else {
                KERNEL + 0x500
            },
        );
        write_u64(
            &mut raw,
            index(pa + 16),
            if i == 0 {
                KERNEL + 0x500
            } else {
                KERNEL + 0x608
            },
        );
        raw[index(pa + 24)..index(pa + 24) + name.len()].copy_from_slice(name.as_bytes());
        write_u64(&mut raw, index(pa + 64), *base);
        raw[index(pa + 72)..index(pa + 76)].copy_from_slice(&size.to_le_bytes());
    }
    std::fs::write(f.image.path(), raw).unwrap();
    let mut symbols: serde_json::Value = serde_json::from_slice(&f.symbols).unwrap();
    symbols["base_types"]["unsigned int"] =
        json!({"kind":"int","size":4,"signed":false,"endian":"little"});
    symbols["base_types"]["void"] =
        json!({"kind":"void","size":0,"signed":false,"endian":"little"});
    symbols["user_types"]["module"] = json!({"kind":"struct","size":128,"fields": {
        "list":{"offset":8,"type":{"kind":"struct","name":"list_head"}},
        "name":{"offset":24,"type":{"kind":"array","count":32,"subtype":{"kind":"base","name":"char"}}},
        "core_layout":{"offset":64,"type":{"kind":"struct","name":"module_layout"}}
    }});
    symbols["user_types"]["module_layout"] = json!({"kind":"struct","size":24,"fields": {
        "base":{"offset":0,"type":{"kind":"pointer","subtype":{"kind":"base","name":"void"}}},
        "size":{"offset":8,"type":{"kind":"base","name":"unsigned int"}}
    }});
    symbols["symbols"]["modules"] = json!({"address":KERNEL+0x500});
    f.symbols = serde_json::to_vec(&symbols).unwrap();
    f.profile.symbols_sha256 = digest(&f.symbols);
    f
}
