//! Static AArch64 ELF boot-image validation and early physical staging.
//! No relocations, interpreter, TLS, or general ELF process loader.
use core::ops::Range;
use ruzt_abi::ErrorCode;
pub(super) use ruzt_elf::ImagePage as Page;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "none")))]
use ruzt_elf::Machine;
use ruzt_elf::{read_u32, Elf64, FixedLayout};

pub(super) const PAGE: usize = 4096;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const STAGED_AT: usize = 0x4040_0000;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const STAGED_BYTES: usize = 0x10_0000;
const PACKAGE_MAGIC: &[u8; 8] = b"RZARMELF";
const HEADER: usize = 16;
pub(super) const APP_MIN: usize = 0x401e_0000;
pub(super) const APP_MAX: usize = 0x401f_0000;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const STACK: Range<usize> = 0x401f_1000..0x401f_2000;
const PAGES: usize = (APP_MAX - APP_MIN) / PAGE;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const STACK_PHYS_OFFSET: usize = APP_MAX - APP_MIN;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const BOOT_WINDOW: u64 = 0x20_0000;

pub(super) struct InitialImage {
    pub entry: usize,
    pub executable: Range<usize>,
    pub pages: [Page; PAGES],
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    frames: [Option<FrameLease>; 3],
}

fn image_header(buf: &[u8]) -> Result<&[u8], ErrorCode> {
    if buf.get(..8) != Some(PACKAGE_MAGIC) || read_u32(buf, 12)? != 0 {
        return Err(ErrorCode::BadMessage);
    }
    let length = read_u32(buf, 8)? as usize;
    let end = HEADER.checked_add(length).ok_or(ErrorCode::BadMessage)?;
    buf.get(HEADER..end).ok_or(ErrorCode::BadMessage)
}

impl InitialImage {
    fn inspect(elf: &Elf64<'_>) -> Result<Self, ErrorCode> {
        let plan = FixedLayout::<PAGES>::plan(elf, APP_MIN as u64, PAGE as u64, 4)?;
        // The fixed plan already bounds these addresses to APP_MIN..APP_MAX.
        Ok(Self {
            entry: plan.entry as usize,
            executable: plan.executable.start as usize..plan.executable.end as usize,
            pages: plan.pages,
            #[cfg(all(target_arch = "aarch64", target_os = "none"))]
            frames: [None, None, None],
        })
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    pub(super) fn stage(platform: &super::fdt::Platform) -> Result<Self, ErrorCode> {
        use crate::boot_memory::{BootFrameRanges, MapError, Region};
        let ram = platform.ram;
        if ram.start > APP_MIN as u64
            || ram.end < (STAGED_AT + STAGED_BYTES) as u64
            || ram.end > 1 << 32
        {
            return Err(ErrorCode::NoMemory);
        }
        // Keep firmware's reservations and the kernel's reservations
        // separate. A full firmware table still has room for the mandatory
        // boot and image handoff exclusions, all handled by the same rules.
        let local_reservations = [
            Region {
                start: ram.start,
                end: ram.start + BOOT_WINDOW,
            },
            Region {
                start: STAGED_AT as u64,
                end: (STAGED_AT + STAGED_BYTES) as u64,
            },
        ];
        let reserved = &[platform.reserved.as_slice(), &local_reservations];
        // At most one more free extent than reservations in a single bank.
        const MAX_FREE_EXTENTS: usize = super::fdt::MAX_RESERVED + 2 + 1;
        let mut allocator =
            BootFrameRanges::<MAX_FREE_EXTENTS>::from_firmware(&[ram], reserved, PAGE as u64)
                .map_err(|error| match error {
                    MapError::InvalidGeometry => ErrorCode::BadMessage,
                    MapError::Capacity => ErrorCode::NoMemory,
                })?;
        // SAFETY: The FDT bounds the RAM range. The QEMU harness places the
        // read-only handoff in this physical window. It is disjoint from the
        // kernel artifact, FDT, user copy destinations and stack.
        let bytes = unsafe { core::slice::from_raw_parts(STAGED_AT as *const u8, STAGED_BYTES) };
        let elf = Elf64::parse(image_header(bytes)?, Machine::AArch64, 2)?;
        let mut result = Self::inspect(&elf)?;
        for index in 0..2 {
            let region = allocator
                .take(LEASE_PAGES as u64, 1)
                .ok_or(ErrorCode::NoMemory)?;
            let base = usize::try_from(region.start).map_err(|_| ErrorCode::NoMemory)?;
            // SAFETY: The allocator just leased this disjoint RAM window
            // before enabling translation. The QEMU staging input is reserved.
            let target = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, LEASE_BYTES) };
            target.fill(0);
            result.copy_elf(&elf, target)?;
            result.frames[index] = Some(FrameLease { base });
        }
        Ok(result)
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    fn copy_elf(&self, elf: &Elf64<'_>, target: &mut [u8]) -> Result<(), ErrorCode> {
        // Complete validation before copying even the first segment.
        let plan = Self::inspect(elf)?;
        if target.len() != LEASE_BYTES
            || plan.entry != self.entry
            || plan.executable != self.executable
            || plan.pages != self.pages
        {
            return Err(ErrorCode::BadMessage);
        }
        // Both callers zero the whole lease before installation, not just BSS
        // or mapped pages. File segment bytes are the only writes here.
        for segment in elf.load_segments(PAGE as u64, APP_MAX as u64) {
            let segment = segment?;
            let start = segment.vaddr as usize - APP_MIN;
            target[start..start + segment.data.len()].copy_from_slice(segment.data);
        }
        Ok(())
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    pub(super) fn reload(&self, staged: &[u8], target: &mut [u8]) -> Result<(), ErrorCode> {
        self.copy_elf(
            &Elf64::parse(image_header(staged)?, Machine::AArch64, 2)?,
            target,
        )
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    pub(super) fn physical(&self, index: usize) -> Option<usize> {
        self.frames[index].as_ref().map(FrameLease::base)
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    pub(super) fn retire(&mut self, index: usize) -> FrameLease {
        self.frames[index]
            .take()
            .expect("retiring live frame lease")
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    pub(super) fn publish(&mut self, index: usize, frames: FrameLease) {
        assert!(self.frames[index].is_none());
        self.frames[index] = Some(frames);
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const LEASE_PAGES: usize = PAGES + 1;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const LEASE_BYTES: usize = LEASE_PAGES * PAGE;

/// Exclusive early RAM ownership. Not copyable and never minted from a
/// user-supplied physical address. Retiring moves it out of the process.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) struct FrameLease {
    base: usize,
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
impl FrameLease {
    pub(super) fn base(&self) -> usize {
        self.base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user_elf(second: usize, flags: u32, kind: u32) -> [u8; 192] {
        let mut b = [0; 192];
        for (start, data) in [
            (0, b"\x7fELF\x02\x01\x01".as_slice()),
            (16, &2_u16.to_le_bytes()),
            (18, &(Machine::AArch64 as u16).to_le_bytes()),
            (20, &1_u32.to_le_bytes()),
            (24, &(APP_MIN as u64).to_le_bytes()),
            (32, &64_u64.to_le_bytes()),
            (52, &64_u16.to_le_bytes()),
            (54, &56_u16.to_le_bytes()),
            (56, &2_u16.to_le_bytes()),
            (64, &1_u32.to_le_bytes()),
            (68, &5_u32.to_le_bytes()),
            (72, &176_u64.to_le_bytes()),
            (80, &(APP_MIN as u64).to_le_bytes()),
            (96, &16_u64.to_le_bytes()),
            (104, &16_u64.to_le_bytes()),
            (120, &kind.to_le_bytes()),
            (124, &flags.to_le_bytes()),
            (128, &192_u64.to_le_bytes()),
            (136, &(second as u64).to_le_bytes()),
            (160, &16_u64.to_le_bytes()),
        ] {
            b[start..start + data.len()].copy_from_slice(data);
        }
        b
    }

    #[test]
    fn validates_all_pages_before_staging_a_static_image() {
        let good = user_elf(APP_MIN + PAGE, 6, 1);
        let image =
            InitialImage::inspect(&Elf64::parse(&good, Machine::AArch64, 2).unwrap()).unwrap();
        assert_eq!(image.entry, APP_MIN);
        assert_eq!(image.executable, APP_MIN..APP_MIN + 16);
        assert_eq!(
            &image.pages[..3],
            &[Page::Execute, Page::ReadWrite, Page::Absent]
        );
        for bytes in [
            user_elf(APP_MIN, 6, 1),        // overlaps the executable page
            user_elf(APP_MIN + PAGE, 7, 1), // writable-executable
            user_elf(APP_MIN + PAGE, 6, 3), // interpreter
            user_elf(APP_MAX, 6, 1),        // past the staging window
        ] {
            let elf = Elf64::parse(&bytes, Machine::AArch64, 2).unwrap();
            assert!(InitialImage::inspect(&elf).is_err());
        }
    }

    #[test]
    fn checks_staged_image_length_and_reserved_field() {
        let mut package = [0u8; HEADER + 16];
        package[..8].copy_from_slice(PACKAGE_MAGIC);
        package[8..12].copy_from_slice(&16_u32.to_le_bytes());
        assert_eq!(image_header(&package).unwrap().len(), 16);
        assert_eq!(image_header(&package[..31]), Err(ErrorCode::BadMessage));
        package[12] = 1;
        assert_eq!(image_header(&package), Err(ErrorCode::BadMessage));
    }
}
