//! CPU-only client frame; the device never receives this mapping.

use ruzt_abi::ErrorCode;
use ruzt_virtio::block::Error;

const SHARED_ADDRESS: u64 = 0x6500_0000;

/// A retained CPU-only IPC frame, separate from the device's DMA arena.
pub struct SharedFrame {
    _mapped: (),
}

impl SharedFrame {
    pub fn map(cap: u64) -> Result<Self, ErrorCode> {
        ruzt_ipc::map_frame(cap, SHARED_ADDRESS, true)?;
        Ok(Self { _mapped: () })
    }

    pub fn read(&self, output: &mut [u8]) -> Result<(), Error> {
        if output.len() > ruzt_abi::FRAME_BYTES {
            return Err(Error::Bounds);
        }
        for (index, byte) in output.iter_mut().enumerate() {
            // SAFETY: This retained shared mapping covers the bounded copy.
            // A client can change bytes concurrently without creating aliases
            // to Rust references in this process.
            *byte =
                unsafe { core::ptr::read_volatile((SHARED_ADDRESS as usize + index) as *const u8) };
        }
        Ok(())
    }

    pub fn write(&self, input: &[u8]) -> Result<(), Error> {
        if input.len() > ruzt_abi::FRAME_BYTES {
            return Err(Error::Bounds);
        }
        for (index, byte) in input.iter().enumerate() {
            // SAFETY: The retained frame is writable and this index is bounded.
            unsafe {
                core::ptr::write_volatile((SHARED_ADDRESS as usize + index) as *mut u8, *byte)
            };
        }
        Ok(())
    }
}
