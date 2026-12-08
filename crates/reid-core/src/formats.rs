//! Explicit, bounded container parsing; no automatic raw fallback.
use crate::{Limits, ReadBudget};
use reid_memory::{Extent, Image};
use reid_model::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    #[default]
    Raw,
    Lime,
}

#[derive(Debug, Clone)]
pub struct HeaderEvidence {
    pub file_offset: u64,
    pub physical_start: u64,
    pub physical_end_inclusive: u64,
    pub sha256: String,
    pub reserved_nonzero: bool,
}

#[derive(Debug, Clone)]
pub struct ImageLayout {
    pub format: ImageFormat,
    pub source_length: u64,
    pub extents: Vec<Extent>,
    pub headers: Vec<HeaderEvidence>,
}

impl ImageLayout {
    pub fn report(&self) -> Result<Value> {
        let mut mapped_bytes = 0u64;
        let mut gaps = Vec::new();
        let mut ranges = Vec::new();
        let mut previous_end = None;
        for extent in &self.extents {
            let end = checked_end(extent.physical_start, extent.length)?;
            if let Some(previous) = previous_end {
                if extent.physical_start < previous {
                    return Err(Error::Invalid("overlapping report extents".into()));
                }
                if extent.physical_start > previous {
                    gaps.push(json!({"physical_start": hex(previous), "end_exclusive": hex(extent.physical_start), "length": (extent.physical_start - previous).to_string()}));
                }
            }
            mapped_bytes = checked_end(mapped_bytes, extent.length)?;
            ranges.push(json!({"physical_start": hex(extent.physical_start), "end_exclusive": hex(end), "length": extent.length.to_string(), "file_offset": hex(extent.file_offset)}));
            previous_end = Some(end);
        }
        let first = self
            .extents
            .first()
            .ok_or_else(|| Error::Invalid("empty image layout".into()))?;
        Ok(json!({
            "schema": "reid.image-layout/1", "format": self.format, "parser_revision": "1",
            "file_length": self.source_length.to_string(), "mapped_bytes": mapped_bytes.to_string(),
            "mapped_bounds": {"physical_start": hex(first.physical_start), "end_exclusive": hex(previous_end.unwrap_or(first.physical_start))},
            "ranges": ranges, "interior_gaps": gaps,
            "headers": self.headers.iter().map(|header| json!({"file_offset": hex(header.file_offset), "length": "32", "physical_start": hex(header.physical_start), "physical_end_inclusive": hex(header.physical_end_inclusive), "sha256": header.sha256, "reserved_nonzero": header.reserved_nonzero})).collect::<Vec<_>>(),
            "source_identity_verified": false, "capture_completeness": "not_assessed",
            "limitations": ["Metadata-only inspection; no OS reconstruction or whole-file digest", "Gaps are reported only between captured ranges; total system RAM is unknown"]
        }))
    }
}

pub fn open_image(
    mut file: File,
    format: ImageFormat,
    extents: &[Extent],
    budget: &ReadBudget,
) -> Result<(Image, ImageLayout)> {
    budget.check_deadline()?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::Invalid("evidence must be a regular file".into()));
    }
    let source_length = metadata.len();
    let (mut extents, headers) = match format {
        ImageFormat::Raw => (extents.to_vec(), Vec::new()),
        ImageFormat::Lime => {
            if !extents.is_empty() {
                return Err(Error::Invalid(
                    "explicit map conflicts with LiME container".into(),
                ));
            }
            parse_lime(&mut file, source_length, budget)?
        }
    };
    if file.metadata()?.len() != source_length {
        return Err(Error::IdentityChanged);
    }
    extents.sort_by_key(|extent| extent.physical_start);
    let image = Image::from_file(file, extents.clone())?;
    Ok((
        image,
        ImageLayout {
            format,
            source_length,
            extents,
            headers,
        },
    ))
}

fn parse_lime(
    file: &mut File,
    length: u64,
    budget: &ReadBudget,
) -> Result<(Vec<Extent>, Vec<HeaderEvidence>)> {
    let mut cursor = 0u64;
    let mut extents = Vec::new();
    let mut headers = Vec::new();
    if length == 0 {
        return Err(malformed(0, "missing header"));
    }
    while cursor < length {
        budget.check_deadline()?;
        if extents.len() >= 65_536 {
            return Err(Error::Budget("container ranges"));
        }
        let payload = cursor
            .checked_add(32)
            .filter(|&n| n <= length)
            .ok_or_else(|| malformed(cursor, "truncated header"))?;
        budget.charge(32)?;
        file.seek(SeekFrom::Start(cursor))?;
        let mut h = [0u8; 32];
        file.read_exact(&mut h).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::IdentityChanged
            } else {
                Error::Io(e)
            }
        })?;
        let magic = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let version = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        if magic != 0x4c694d45 {
            return Err(Error::UnsupportedFormat {
                format: "LiME",
                reason: "requires uncompressed little-endian LiME headers; no raw fallback",
            });
        }
        if version != 1 {
            return Err(Error::UnsupportedFormat {
                format: "LiME",
                reason: "only version 1 is supported",
            });
        }
        let start = u64::from_le_bytes(std::array::from_fn(|i| h[8 + i]));
        let end = u64::from_le_bytes(std::array::from_fn(|i| h[16 + i]));
        let end_exclusive = end
            .checked_add(1)
            .ok_or_else(|| malformed(cursor, "inclusive physical end overflows"))?;
        let range_length = end_exclusive
            .checked_sub(start)
            .filter(|&n| n > 0)
            .ok_or_else(|| malformed(cursor, "reversed physical range"))?;
        let next = payload
            .checked_add(range_length)
            .filter(|&n| n <= length)
            .ok_or_else(|| malformed(cursor, "truncated or overflowing payload"))?;
        extents.push(Extent {
            physical_start: start,
            file_offset: payload,
            length: range_length,
        });
        headers.push(HeaderEvidence {
            file_offset: cursor,
            physical_start: start,
            physical_end_inclusive: end,
            sha256: digest(&h),
            reserved_nonzero: h[24..].iter().any(|&b| b != 0),
        });
        cursor = next;
    }
    Ok((extents, headers))
}

fn malformed(offset: u64, reason: &'static str) -> Error {
    Error::MalformedInput {
        format: "LiME",
        offset,
        reason,
    }
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

pub fn inspect_image(
    path: &Path,
    format: ImageFormat,
    extents: &[Extent],
    limits: &Limits,
) -> Result<ImageLayout> {
    let budget = ReadBudget::new(limits)?;
    open_image(File::open(path)?, format, extents, &budget).map(|(_, layout)| layout)
}
