//! Safe ELF64 executable parsing.

#![deny(unsafe_code)]

use alloc::vec::Vec;
use ruzt_abi::ErrorCode;
use ruzt_hal::mem::PageFlags;

use ruzt_elf::{read, read_u16, read_u32, read_u64, Elf64, Machine};

const USER_ADDRESS_LIMIT: u64 = 1 << 47;

/// A parsed executable image ready for address-space construction.
#[derive(Debug)]
pub struct LoadedElf {
    /// Initial user instruction pointer.
    pub entry_point: u64,
    /// Loadable image segments.
    pub segments: Vec<LoadedSegment>,
    /// Initial user stack allocation in bytes.
    pub stack_size: usize,
}

/// One validated `PT_LOAD` segment.
#[derive(Debug)]
pub struct LoadedSegment {
    /// First virtual byte occupied by the segment.
    pub vaddr: u64,
    /// In-memory segment size, including zero-filled bytes.
    pub mem_size: u64,
    /// File-backed bytes copied into the segment.
    pub data: &'static [u8],
    /// Kernel page permissions derived from the ELF flags.
    pub flags: PageFlags,
}

/// Parse a little-endian x86_64 ELF executable without pointer reinterpretation.
/// # Errors
/// Returns [`ErrorCode::BadMessage`] for malformed or unsupported input and
/// [`ErrorCode::NoMemory`] if segment metadata cannot be allocated.
pub fn load_elf(bytes: &'static [u8]) -> Result<LoadedElf, ErrorCode> {
    let elf = Elf64::parse(bytes, Machine::X86_64, 2)?;
    let mut segments = Vec::new();
    segments
        .try_reserve(elf.program_headers().len())
        .map_err(|_| ErrorCode::NoMemory)?;
    let mut entry_is_executable = false;
    for segment in elf.load_segments(4096, USER_ADDRESS_LIMIT) {
        let segment = segment?;
        let end = segment
            .vaddr
            .checked_add(segment.mem_size)
            .ok_or(ErrorCode::BadMessage)?;
        let mut flags = PageFlags::PRESENT;
        if segment.writable {
            flags |= PageFlags::WRITABLE;
        }
        if segment.executable {
            flags |= PageFlags::EXECUTABLE;
        }
        entry_is_executable |= segment.executable && (segment.vaddr..end).contains(&elf.entry);
        segments.push(LoadedSegment {
            vaddr: segment.vaddr,
            mem_size: segment.mem_size,
            data: segment.data,
            flags,
        });
    }
    if !entry_is_executable {
        return Err(ErrorCode::BadMessage);
    }
    Ok(LoadedElf {
        entry_point: elf.entry,
        segments,
        stack_size: 128 * 1024,
    })
}

pub(crate) fn has_kernel_ibt(bytes: &[u8]) -> bool {
    kernel_ibt_property(bytes).unwrap_or(false)
}

fn kernel_ibt_property(bytes: &[u8]) -> Result<bool, ErrorCode> {
    const PT_GNU_PROPERTY: u32 = 0x6474_e553;
    const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
    let kind = read_u16(bytes, 16)?;
    if !matches!(kind, 2 | 3) {
        return Err(ErrorCode::BadMessage);
    }
    let elf = Elf64::parse(bytes, Machine::X86_64, kind)?;
    for ph in elf.program_headers() {
        if read_u32(ph, 0)? != PT_GNU_PROPERTY {
            continue;
        }
        let start = usize::try_from(read_u64(ph, 8)?).map_err(|_| ErrorCode::BadMessage)?;
        let size = usize::try_from(read_u64(ph, 32)?).map_err(|_| ErrorCode::BadMessage)?;
        let end = start.checked_add(size).ok_or(ErrorCode::BadMessage)?;
        let note = bytes.get(start..end).ok_or(ErrorCode::BadMessage)?;
        if read_u32(note, 0)? != 4 || read_u32(note, 8)? != 5 || read::<4>(note, 12)? != *b"GNU\0" {
            return Err(ErrorCode::BadMessage);
        }
        let size = read_u32(note, 4)? as usize;
        if size != note.len() - 16 || size % 8 != 0 {
            return Err(ErrorCode::BadMessage);
        }
        let mut properties = &note[16..];
        while !properties.is_empty() {
            let kind = read_u32(properties, 0)?;
            let length = read_u32(properties, 4)? as usize;
            let end = 8 + length.next_multiple_of(8);
            let property = properties.get(..end).ok_or(ErrorCode::BadMessage)?;
            if kind == GNU_PROPERTY_X86_FEATURE_1_AND {
                return Ok(length == 4 && read_u32(property, 8)? & 1 != 0);
            }
            properties = &properties[end..];
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests;
