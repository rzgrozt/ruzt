//! Static AArch64 ELF boot-image validation and early physical staging.
//! No relocations, interpreter, TLS, allocator or general ELF process loader.
use core::ops::Range;
use ruzt_abi::ErrorCode;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "none")))]
use ruzt_elf::Machine;
use ruzt_elf::{read_u32, Elf64};

const PAGE: usize = 4096;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const STAGED_AT: usize = 0x4040_0000;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const STAGED_BYTES: usize = 0x10_0000;
const PACKAGE_MAGIC: &[u8; 8] = b"RZARMELF";
const HEADER: usize = 16;
pub(super) const APP_MIN: usize = 0x401e_0000;
pub(super) const APP_MAX: usize = 0x401f_0000;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const STACK: Range<usize> = 0x401f_1000..0x401f_2000;
const PAGES: usize = (APP_MAX - APP_MIN) / PAGE;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const TASK_PHYS: [usize; 2] = [0x4020_0000, 0x4022_0000];
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub(super) const STACK_PHYS_OFFSET: usize = APP_MAX - APP_MIN;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
const _: () = assert!(
    TASK_PHYS[0] >= STACK.end
        && TASK_PHYS[0] + STACK_PHYS_OFFSET + PAGE <= TASK_PHYS[1]
        && TASK_PHYS[1] + STACK_PHYS_OFFSET + PAGE <= STAGED_AT
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Page {
    Absent,
    ReadOnly,
    ReadWrite,
    Execute,
}

pub(super) struct InitialImage {
    pub entry: usize,
    pub executable: Range<usize>,
    pub pages: [Page; PAGES],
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
        for header in elf.program_headers() {
            // Null/LOAD/NOTE/PHDR/GNU_STACK only. In particular no interpreter,
            // dynamic linking metadata, TLS, or executable stack opt-in.
            let kind = read_u32(header, 0)?;
            if !matches!(kind, 0 | 1 | 4 | 6 | 0x6474_e551)
                || (kind == 0x6474_e551 && read_u32(header, 4)? & 1 != 0)
            {
                return Err(ErrorCode::BadMessage);
            }
        }

        let entry = usize::try_from(elf.entry).map_err(|_| ErrorCode::BadMessage)?;
        let mut executable = None;
        let mut pages = [Page::Absent; PAGES];
        for segment in elf.load_segments(PAGE as u64, APP_MAX as u64) {
            let segment = segment?;
            let start = segment.vaddr as usize;
            let mem_bytes = segment.mem_size as usize;
            if start < APP_MIN
                || !start.is_multiple_of(PAGE)
                || !segment.readable
                || mem_bytes == 0
                || (segment.alignment > 1
                    && (!segment.alignment.is_power_of_two()
                        || segment.alignment > PAGE as u64
                        || segment.vaddr % segment.alignment
                            != segment.file_offset % segment.alignment))
            {
                return Err(ErrorCode::BadMessage);
            }
            let end = start + mem_bytes;
            let occupied =
                &mut pages[(start - APP_MIN) / PAGE..(end.next_multiple_of(PAGE) - APP_MIN) / PAGE];
            if occupied.iter().any(|&page| page != Page::Absent) {
                return Err(ErrorCode::BadMessage);
            }
            let protection = if segment.executable {
                if executable.is_some() {
                    return Err(ErrorCode::BadMessage);
                }
                executable = Some(start..start + segment.data.len());
                Page::Execute
            } else if segment.writable {
                Page::ReadWrite
            } else {
                Page::ReadOnly
            };
            occupied.fill(protection);
        }
        let executable = executable.ok_or(ErrorCode::BadMessage)?;
        if !entry.is_multiple_of(4) || !executable.contains(&entry) {
            return Err(ErrorCode::BadMessage);
        }
        Ok(Self {
            entry,
            executable,
            pages,
        })
    }

    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    pub(super) fn stage(ram: crate::fdt::Region) -> Result<Self, ErrorCode> {
        if ram.start > APP_MIN as u64 || ram.end < (STAGED_AT + STAGED_BYTES) as u64 {
            return Err(ErrorCode::NoMemory);
        }
        // SAFETY: The FDT bounds the RAM range. The QEMU harness places the
        // read-only handoff in this physical window. It is disjoint from the
        // kernel artifact, FDT, user copy destinations and stack.
        let bytes = unsafe { core::slice::from_raw_parts(STAGED_AT as *const u8, STAGED_BYTES) };
        let elf = Elf64::parse(image_header(bytes)?, Machine::AArch64, 2)?;
        let result = Self::inspect(&elf)?;
        // This pass starts only after validating all page ownership and image
        // metadata. The single CPU owns the staged bytes and all target pages.
        for physical_base in TASK_PHYS {
            for segment in elf.load_segments(PAGE as u64, APP_MAX as u64) {
                let segment = segment?;
                // SAFETY: The physical windows are in FDT RAM, disjoint from
                // one another and the staged input. The validated image
                // owns disjoint ranges relative to each physical base.
                unsafe {
                    let target = (physical_base + (segment.vaddr as usize - APP_MIN)) as *mut u8;
                    core::ptr::write_bytes(
                        target,
                        0,
                        (segment.mem_size as usize).next_multiple_of(PAGE),
                    );
                    core::ptr::copy_nonoverlapping(
                        segment.data.as_ptr(),
                        target,
                        segment.data.len(),
                    );
                }
            }
        }
        Ok(result)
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
