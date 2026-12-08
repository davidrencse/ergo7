//! Validated physical maps over read-only positioned file access.
use reid_model::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extent {
    pub physical_start: u64,
    pub file_offset: u64,
    pub length: u64,
}

pub struct Image {
    file: File,
    length: u64,
    extents: Vec<Extent>,
}

impl Image {
    pub fn open(path: &Path, extents: Vec<Extent>) -> Result<Self> {
        Self::from_file(File::open(path)?, extents)
    }

    /// Construct from the handle already selected by format parsing, never a reopened path.
    pub fn from_file(file: File, mut extents: Vec<Extent>) -> Result<Self> {
        if !file.metadata()?.is_file() {
            return Err(Error::Invalid("evidence must be a regular file".into()));
        }
        let length = file.metadata()?.len();
        if length == 0 || extents.is_empty() || extents.len() > 1_000_000 {
            return Err(Error::Invalid(
                "empty evidence or invalid extent count".into(),
            ));
        }
        extents.sort_by_key(|e| e.physical_start);
        let mut previous_end = 0;
        for extent in &extents {
            let end = checked_end(extent.physical_start, extent.length)?;
            let file_end = checked_end(extent.file_offset, extent.length)?;
            if extent.length == 0 || extent.physical_start < previous_end || file_end > length {
                return Err(Error::Invalid(
                    "overlapping, empty, or out-of-file extent".into(),
                ));
            }
            previous_end = end;
        }
        Ok(Self {
            file,
            length,
            extents,
        })
    }
    pub fn identity(&self) -> Result<String> {
        self.identity_with(|_| Ok(()))
    }

    pub fn identity_with(&self, mut charge: impl FnMut(usize) -> Result<()>) -> Result<String> {
        if self.file.metadata()?.len() != self.length {
            return Err(Error::IdentityChanged);
        }
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; MAX_READ];
        let mut offset = 0;
        while offset < self.length {
            let length = (self.length - offset).min(MAX_READ as u64) as usize;
            charge(length)?;
            positioned_exact(&self.file, &mut buffer[..length], offset)?;
            hasher.update(&buffer[..length]);
            offset += length as u64;
        }
        if self.file.metadata()?.len() != self.length {
            return Err(Error::IdentityChanged);
        }
        Ok(format!("sha256:{:x}", hasher.finalize()))
    }
}

impl PhysicalRead for Image {
    fn read(&self, address: PhysicalAddress, length: usize) -> Result<ReadReport> {
        if length > MAX_READ {
            return Err(Error::Budget("single read"));
        }
        let end = checked_end(address.0, length as u64)?;
        let mut current = address.0;
        let mut spans = Vec::new();
        let mut index = self
            .extents
            .partition_point(|e| e.physical_start + e.length <= current);
        while current < end {
            let extent = self.extents.get(index);
            if let Some(e) = extent.filter(|e| e.physical_start <= current) {
                let n = (end.min(e.physical_start + e.length) - current) as usize;
                let offset = e.file_offset + (current - e.physical_start);
                let mut bytes = vec![0; n];
                positioned_exact(&self.file, &mut bytes, offset)?;
                spans.push(ReadSpan::Available {
                    evidence: EvidenceSpan {
                        physical_address: PhysicalAddress(current),
                        file_offset: FileOffset(offset),
                        length: n,
                    },
                    bytes,
                });
                current += n as u64;
                index += 1;
            } else {
                let next = extent.map_or(end, |e| end.min(e.physical_start));
                spans.push(ReadSpan::Missing {
                    address: PhysicalAddress(current),
                    length: (next - current) as usize,
                });
                current = next;
            }
        }
        Ok(ReadReport { spans })
    }
}

fn positioned_exact(file: &File, mut buffer: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    while !buffer.is_empty() {
        #[cfg(windows)]
        let read = {
            use std::os::windows::fs::FileExt;
            file.seek_read(buffer, offset)
        };
        #[cfg(unix)]
        let read = {
            use std::os::unix::fs::FileExt;
            file.read_at(buffer, offset)
        };
        let n = match read {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "evidence truncated during read",
            ));
        }
        offset += n as u64;
        buffer = &mut buffer[n..];
    }
    Ok(())
}
