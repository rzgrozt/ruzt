//! Allocation-free validation of little-endian ELF64 load segments.
//! Machine policy, final address-space publication and relocation behavior
//! remain the caller's responsibility.
#![no_std]
#![forbid(unsafe_code)]

use ruzt_abi::ErrorCode;

mod fixed;
pub use fixed::{FixedLayout, ImagePage};

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Machine {
    X86_64 = 62,
    AArch64 = 183,
}

pub struct Elf64<'a> {
    bytes: &'a [u8],
    headers: &'a [u8],
    pub entry: u64,
}
impl<'a> Elf64<'a> {
    pub fn parse(bytes: &'a [u8], machine: Machine, kind: u16) -> Result<Self, ErrorCode> {
        if bytes.len() < ELF_HEADER_SIZE
            || bytes[..4] != *b"\x7fELF"
            || bytes[4..7] != [2, 1, 1] // ELF64, little endian, current version
            || read_u16(bytes, 16)? != kind
            || read_u16(bytes, 18)? != machine as u16
            || read_u32(bytes, 20)? != 1
            || usize::from(read_u16(bytes, 52)?) != ELF_HEADER_SIZE
            || usize::from(read_u16(bytes, 54)?) != PROGRAM_HEADER_SIZE
        {
            return Err(ErrorCode::BadMessage);
        }

        let start = usize::try_from(read_u64(bytes, 32)?).map_err(|_| ErrorCode::BadMessage)?;
        let table_size = usize::from(read_u16(bytes, 56)?)
            .checked_mul(PROGRAM_HEADER_SIZE)
            .ok_or(ErrorCode::BadMessage)?;
        let end = start.checked_add(table_size).ok_or(ErrorCode::BadMessage)?;
        Ok(Self {
            bytes,
            headers: bytes.get(start..end).ok_or(ErrorCode::BadMessage)?,
            entry: read_u64(bytes, 24)?,
        })
    }

    pub fn program_headers(&self) -> impl ExactSizeIterator<Item = &'a [u8]> {
        self.headers.chunks_exact(PROGRAM_HEADER_SIZE)
    }

    pub fn load_segments(
        &self,
        page_size: u64,
        address_limit: u64,
    ) -> impl Iterator<Item = Result<Segment<'a>, ErrorCode>> {
        let bytes = self.bytes;
        self.program_headers()
            .filter(|header| read_u32(header, 0) == Ok(PT_LOAD))
            .map(move |h| Segment::parse(bytes, h, page_size, address_limit))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    pub vaddr: u64,
    pub mem_size: u64,
    pub data: &'a [u8],
    pub file_offset: u64,
    pub alignment: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}
impl<'a> Segment<'a> {
    fn parse(
        bytes: &'a [u8],
        header: &[u8],
        page_size: u64,
        address_limit: u64,
    ) -> Result<Self, ErrorCode> {
        let flags = read_u32(header, 4)?;
        if flags & !(PF_X | PF_W | PF_R) != 0
            || flags & (PF_X | PF_W) == PF_X | PF_W
            || !page_size.is_power_of_two()
        {
            return Err(ErrorCode::BadMessage);
        }
        let file_offset = read_u64(header, 8)?;
        let vaddr = read_u64(header, 16)?;
        let file_size = read_u64(header, 32)?;
        let mem_size = read_u64(header, 40)?;
        if file_size > mem_size || vaddr >= address_limit {
            return Err(ErrorCode::BadMessage);
        }
        vaddr
            .checked_add(mem_size)
            .and_then(|end| end.checked_next_multiple_of(page_size))
            .filter(|end| *end <= address_limit)
            .ok_or(ErrorCode::BadMessage)?;
        let start = usize::try_from(file_offset).map_err(|_| ErrorCode::BadMessage)?;
        let length = usize::try_from(file_size).map_err(|_| ErrorCode::BadMessage)?;
        let end = start.checked_add(length).ok_or(ErrorCode::BadMessage)?;
        Ok(Self {
            vaddr,
            mem_size,
            data: bytes.get(start..end).ok_or(ErrorCode::BadMessage)?,
            file_offset,
            alignment: read_u64(header, 48)?,
            readable: flags & PF_R != 0,
            writable: flags & PF_W != 0,
            executable: flags & PF_X != 0,
        })
    }
}

pub fn read<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], ErrorCode> {
    let end = offset.checked_add(N).ok_or(ErrorCode::BadMessage)?;
    bytes
        .get(offset..end)
        .ok_or(ErrorCode::BadMessage)?
        .try_into()
        .map_err(|_| ErrorCode::BadMessage)
}

pub fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, ErrorCode> {
    Ok(u16::from_le_bytes(read(bytes, offset)?))
}
pub fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ErrorCode> {
    Ok(u32::from_le_bytes(read(bytes, offset)?))
}
pub fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, ErrorCode> {
    Ok(u64::from_le_bytes(read(bytes, offset)?))
}

#[cfg(test)]
mod tests;
