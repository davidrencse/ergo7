//! Initial experimental analysis pipeline. No real OS tuple is qualified.
pub mod formats;
use reid_memory::Extent;
use reid_memory::Image;
use reid_model::*;
use reid_translate::X64Profile;
use reid_translate::{Translation, translate};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema: String,
    pub target_os: String,
    pub architecture: String,
    pub symbols_sha256: String,
    pub expected_banner: String,
    pub kernel_slide: u64,
    pub translation: X64Profile,
    #[serde(default)]
    pub image_format: formats::ImageFormat,
    #[serde(default)]
    pub extents: Vec<Extent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_processes: usize,
    pub max_modules: usize,
    pub max_read_bytes: u64,
    pub timeout_seconds: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_processes: 4096,
            max_modules: 4096,
            max_read_bytes: 64 * 1024 * 1024,
            timeout_seconds: 60,
        }
    }
}

pub struct ReadBudget {
    remaining_bytes: AtomicU64,
    deadline: Instant,
}

impl ReadBudget {
    pub fn new(limits: &Limits) -> Result<Self> {
        if limits.max_processes == 0
            || limits.max_processes > 100_000
            || limits.max_modules == 0
            || limits.max_modules > 100_000
            || limits.max_read_bytes == 0
            || limits.timeout_seconds == 0
            || limits.timeout_seconds > 3600
        {
            return Err(Error::Invalid("limits outside admitted M1 bounds".into()));
        }
        Ok(Self {
            remaining_bytes: AtomicU64::new(limits.max_read_bytes),
            deadline: Instant::now() + Duration::from_secs(limits.timeout_seconds),
        })
    }

    pub fn check_deadline(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(Error::Budget("deadline"));
        }
        Ok(())
    }

    pub(crate) fn charge(&self, length: usize) -> Result<()> {
        self.check_deadline()?;
        self.remaining_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_sub(length as u64)
            })
            .map_err(|_| Error::Budget("read bytes"))?;
        Ok(())
    }
}

pub struct Session {
    image: Image,
    profile: X64Profile,
    budget: ReadBudget,
}

pub struct Captured {
    pub bytes: Vec<u8>,
    pub data: Vec<EvidenceSpan>,
    pub walks: Vec<Translation>,
}

impl Session {
    pub fn open(
        path: &std::path::Path,
        profile: &Profile,
        limits: &Limits,
    ) -> Result<(Self, formats::ImageLayout)> {
        let budget = ReadBudget::new(limits)?;
        let (image, layout) = formats::open_image(
            std::fs::File::open(path)?,
            profile.image_format,
            &profile.extents,
            &budget,
        )?;
        Ok((
            Self {
                image,
                profile: profile.translation.clone(),
                budget,
            },
            layout,
        ))
    }

    pub fn new(image: Image, profile: X64Profile, limits: &Limits) -> Result<Self> {
        Ok(Self {
            image,
            profile,
            budget: ReadBudget::new(limits)?,
        })
    }

    pub fn check_deadline(&self) -> Result<()> {
        self.budget.check_deadline()
    }

    fn charge(&self, length: usize) -> Result<()> {
        self.budget.charge(length)
    }

    pub fn identity(&self) -> Result<String> {
        self.image.identity_with(|n| self.charge(n))
    }

    pub fn virtual_read(&self, address: VirtualAddress, length: usize) -> Result<Captured> {
        if length > MAX_READ {
            return Err(Error::Budget("virtual read"));
        }
        checked_end(address.0, length as u64)?;
        let mut captured = Captured {
            bytes: Vec::with_capacity(length),
            data: Vec::new(),
            walks: Vec::new(),
        };
        while captured.bytes.len() < length {
            let va = address.0 + captured.bytes.len() as u64;
            let translation = translate(self, &self.profile, VirtualAddress(va))?;
            let available = translation.leaf_size - (va & (translation.leaf_size - 1));
            let n = available.min((length - captured.bytes.len()) as u64) as usize;
            let (bytes, data) = self.read(translation.physical_address, n)?.exact()?;
            captured.bytes.extend(bytes);
            captured.data.extend(data);
            captured.walks.push(translation);
        }
        Ok(captured)
    }
}

impl PhysicalRead for Session {
    fn read(&self, address: PhysicalAddress, length: usize) -> Result<ReadReport> {
        self.charge(length)?;
        self.image.read(address, length)
    }
}
