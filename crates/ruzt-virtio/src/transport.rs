//! Capability-adapter interfaces for modern virtqueues and coherent DMA.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Transport,
    Unsupported,
    Bounds,
    ReadOnly,
    Busy,
    Device,
    Io,
    Failed,
}

/// Access to live modern PCI common/device/notification windows.
/// Implementations must validate mapping bounds and register access widths.
pub trait Transport {
    fn read8(&self, offset: u64) -> Result<u8, Error>;
    fn read16(&self, offset: u64) -> Result<u16, Error>;
    fn read32(&self, offset: u64) -> Result<u32, Error>;
    fn write8(&mut self, offset: u64, value: u8) -> Result<(), Error>;
    fn write16(&mut self, offset: u64, value: u16) -> Result<(), Error>;
    fn write32(&mut self, offset: u64, value: u32) -> Result<(), Error>;
    fn device32(&self, offset: u64) -> Result<u32, Error>;
    fn notify(&mut self) -> Result<(), Error>;
}

/// Access to a cache-coherent DMA arena with a device-visible IOVA base.
/// Reads and writes must copy bytes without creating references into DMA memory.
/// The mapping and DMA lease must remain live until device reset or kernel DMA
/// teardown, including after an error or after this accessor is dropped.
pub trait Dma {
    fn bytes(&self) -> usize;
    fn iova(&self) -> u64;
    fn read(&self, offset: usize, output: &mut [u8]) -> Result<(), Error>;
    fn write(&mut self, offset: usize, input: &[u8]) -> Result<(), Error>;
    /// Naturally aligned, single-copy ring index accesses, without byte tearing.
    fn read_index(&self, offset: usize) -> Result<u16, Error>;
    fn write_index(&mut self, offset: usize, value: u16) -> Result<(), Error>;
}
