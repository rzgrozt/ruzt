//! A strict static image policy for an early fixed-size loader. This does not
//! modify architecture-specific policies of general-purpose ELF loaders.
use crate::{read_u16, read_u32, Elf64};
use core::ops::Range;
use ruzt_abi::ErrorCode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImagePage {
    Absent,
    ReadOnly,
    ReadWrite,
    Execute,
}

/// Address plan with no pointers or references into the ELF. Construction
/// validates *all* pages before a caller writes or maps any segment.
pub struct FixedLayout<const PAGES: usize> {
    pub entry: u64,
    pub executable: Range<u64>,
    pub pages: [ImagePage; PAGES],
}

impl<const PAGES: usize> FixedLayout<PAGES> {
    /// Build a plan for one static ET_EXEC inside a fixed, page-aligned
    /// window. Supports one file-backed executable segment, disjoint
    /// segment page ranges, and no interpreter, dynamic linking or TLS.
    /// The caller selects the ELF machine and machine entry alignment.
    pub fn plan(
        elf: &Elf64<'_>,
        base: u64,
        page_size: u64,
        entry_alignment: u64,
    ) -> Result<Self, ErrorCode> {
        if PAGES == 0
            || !page_size.is_power_of_two()
            || !base.is_multiple_of(page_size)
            || !entry_alignment.is_power_of_two()
            || entry_alignment > page_size
            || read_u16(elf.bytes, 16)? != 2
        {
            return Err(ErrorCode::BadMessage);
        }
        let limit = u64::try_from(PAGES)
            .map_err(|_| ErrorCode::BadMessage)?
            .checked_mul(page_size)
            .and_then(|length| base.checked_add(length))
            .ok_or(ErrorCode::BadMessage)?;

        for header in elf.program_headers() {
            // PT_NULL, PT_LOAD, PT_NOTE, PT_PHDR, and non-exec GNU_STACK only.
            let kind = read_u32(header, 0)?;
            if !matches!(kind, 0 | 1 | 4 | 6 | 0x6474_e551)
                || (kind == 0x6474_e551 && read_u32(header, 4)? & 1 != 0)
            {
                return Err(ErrorCode::BadMessage);
            }
        }

        let mut executable = None;
        let mut pages = [ImagePage::Absent; PAGES];
        for segment in elf.load_segments(page_size, limit) {
            let segment = segment?;
            if segment.vaddr < base
                || !segment.vaddr.is_multiple_of(page_size)
                || !segment.readable
                || segment.mem_size == 0
                || (segment.alignment > 1
                    && (!segment.alignment.is_power_of_two()
                        || segment.alignment > page_size
                        || segment.vaddr % segment.alignment
                            != segment.file_offset % segment.alignment))
            {
                return Err(ErrorCode::BadMessage);
            }
            // load_segments() already bounds this arithmetic by limit.
            let end = (segment.vaddr + segment.mem_size).next_multiple_of(page_size);
            let first = usize::try_from((segment.vaddr - base) / page_size)
                .map_err(|_| ErrorCode::BadMessage)?;
            let last =
                usize::try_from((end - base) / page_size).map_err(|_| ErrorCode::BadMessage)?;
            let occupied = pages.get_mut(first..last).ok_or(ErrorCode::BadMessage)?;
            if occupied.iter().any(|&page| page != ImagePage::Absent) {
                return Err(ErrorCode::BadMessage);
            }
            let flags = if segment.executable {
                if executable.is_some() {
                    return Err(ErrorCode::BadMessage);
                }
                executable = Some(segment.vaddr..segment.vaddr + segment.data.len() as u64);
                ImagePage::Execute
            } else if segment.writable {
                ImagePage::ReadWrite
            } else {
                ImagePage::ReadOnly
            };
            occupied.fill(flags);
        }

        let executable = executable.ok_or(ErrorCode::BadMessage)?;
        if !elf.entry.is_multiple_of(entry_alignment) || !executable.contains(&elf.entry) {
            return Err(ErrorCode::BadMessage);
        }
        Ok(Self {
            entry: elf.entry,
            executable,
            pages,
        })
    }
}
