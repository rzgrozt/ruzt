//! Isolated process adapter for modern PCI queue zero. Device-specific command
//! encoding stays in safe Rust; this module owns volatile MMIO and DMA access.
use crate::{map_mmio, open_pci_bar, MmioRegion};
use ruzt_abi::{ErrorCode, DMA_READ, DMA_WRITE};
use ruzt_virtio::{
    pci::{Capabilities, Region},
    transport::{Dma, Error, Transport},
};

const COMMON: u64 = 4;
const DEVICE_CONFIG: u64 = 5;
const NOTIFY: u64 = 6;
pub const IRQ: u64 = 7;
pub const DMA: u64 = 8;
const DMA_ADDRESS: u64 = 0x6400_0000;
struct Window {
    mapping: MmioRegion,
    offset: u64,
}

impl Window {
    fn map(device: u64, slot: u64, region: Region, address: u64) -> Result<Self, ErrorCode> {
        let start = region.offset & !4095;
        let offset = region.offset - start;
        let pages = (offset + region.bytes).div_ceil(4096);
        open_pci_bar(device, slot, region.bar, start / 4096, pages)?;
        Ok(Self {
            mapping: map_mmio(slot, address, true)?,
            offset,
        })
    }
}

pub struct PciTransport {
    common: Window,
    config: Window,
    notify: Window,
    queue_offset: u16,
    config_bytes: u64,
}

impl PciTransport {
    fn common_register(&self, at: u64, bytes: u64) -> Result<u64, Error> {
        if at.checked_add(bytes).is_none_or(|end| end > 56) {
            return Err(Error::Bounds);
        }
        Ok(at)
    }
    /// Device-specific configuration access relative to the selected window.
    fn check_config(&self, at: u64, size: u64) -> Result<u64, Error> {
        if at
            .checked_add(size)
            .is_none_or(|end| end > self.config_bytes)
        {
            return Err(Error::Bounds);
        }
        Ok(self.config.offset + at)
    }
    pub fn config_read8(&self, at: u64) -> Result<u8, Error> {
        let at = self.check_config(at, 1)?;
        // SAFETY: The live mapping covers the checked config byte.
        unsafe { self.config.mapping.read_u8(at) }.map_err(|_| Error::Transport)
    }
    pub fn config_write8(&mut self, at: u64, value: u8) -> Result<(), Error> {
        let at = self.check_config(at, 1)?;
        // SAFETY: This service retains the exclusive device lease.
        unsafe { self.config.mapping.write_u8(at, value) }.map_err(|_| Error::Transport)
    }
    pub fn config_read16(&self, at: u64) -> Result<u16, Error> {
        let at = self.check_config(at, 2)?;
        // SAFETY: The mapping checks natural alignment and bounds.
        unsafe { self.config.mapping.read_u16(at) }.map_err(|_| Error::Transport)
    }
    pub fn config_read32(&self, at: u64) -> Result<u32, Error> {
        let at = self.check_config(at, 4)?;
        // SAFETY: The mapping checks natural alignment and bounds.
        unsafe { self.config.mapping.read_u32(at) }.map_err(|_| Error::Transport)
    }
}

impl Transport for PciTransport {
    fn read8(&self, offset: u64) -> Result<u8, Error> {
        let offset = self.common_register(offset, 1)?;
        // SAFETY: The process retains this mapping; offsets name byte registers.
        unsafe { self.common.mapping.read_u8(self.common.offset + offset) }
            .map_err(|_| Error::Transport)
    }
    fn read16(&self, offset: u64) -> Result<u16, Error> {
        let offset = self.common_register(offset, 2)?;
        // SAFETY: The process retains the mapping of modern common registers.
        unsafe { self.common.mapping.read_u16(self.common.offset + offset) }
            .map_err(|_| Error::Transport)
    }
    fn read32(&self, offset: u64) -> Result<u32, Error> {
        let offset = self.common_register(offset, 4)?;
        // SAFETY: The process retains the mapping of modern common registers.
        unsafe { self.common.mapping.read_u32(self.common.offset + offset) }
            .map_err(|_| Error::Transport)
    }
    fn write8(&mut self, offset: u64, value: u8) -> Result<(), Error> {
        let offset = self.common_register(offset, 1)?;
        // SAFETY: This service exclusively owns device state and the live mapping.
        unsafe {
            self.common
                .mapping
                .write_u8(self.common.offset + offset, value)
        }
        .map_err(|_| Error::Transport)
    }
    fn write16(&mut self, offset: u64, value: u16) -> Result<(), Error> {
        let offset = self.common_register(offset, 2)?;
        // SAFETY: This service exclusively owns device state and the live mapping.
        unsafe {
            self.common
                .mapping
                .write_u16(self.common.offset + offset, value)
        }
        .map_err(|_| Error::Transport)
    }
    fn write32(&mut self, offset: u64, value: u32) -> Result<(), Error> {
        let offset = self.common_register(offset, 4)?;
        // SAFETY: This service exclusively owns device state and the live mapping.
        unsafe {
            self.common
                .mapping
                .write_u32(self.common.offset + offset, value)
        }
        .map_err(|_| Error::Transport)
    }
    fn device32(&self, offset: u64) -> Result<u32, Error> {
        self.config_read32(offset)
    }
    fn notify(&mut self) -> Result<(), Error> {
        if self.read16(30)? != self.queue_offset {
            return Err(Error::Device);
        }
        // SAFETY: The checked notification subrange is queue zero's doorbell.
        unsafe { self.notify.mapping.write_u16(self.notify.offset, 0) }
            .map_err(|_| Error::Transport)
    }
}

/// Non-owning accessor. Dropping it does not release the process's DMA cap.
pub struct Arena {
    bytes: usize,
    iova: u64,
}
impl Dma for Arena {
    fn bytes(&self) -> usize {
        self.bytes
    }
    fn iova(&self) -> u64 {
        self.iova
    }
    fn read(&self, offset: usize, output: &mut [u8]) -> Result<(), Error> {
        if offset
            .checked_add(output.len())
            .is_none_or(|end| end > self.bytes())
        {
            return Err(Error::Bounds);
        }
        for (index, byte) in output.iter_mut().enumerate() {
            // SAFETY: The retained mapping covers this bounded address. Bytewise
            // volatile copies never form Rust references into device-owned RAM.
            *byte = unsafe {
                core::ptr::read_volatile((DMA_ADDRESS as usize + offset + index) as *const u8)
            };
        }
        Ok(())
    }
    fn write(&mut self, offset: usize, input: &[u8]) -> Result<(), Error> {
        if offset
            .checked_add(input.len())
            .is_none_or(|end| end > self.bytes())
        {
            return Err(Error::Bounds);
        }
        for (index, byte) in input.iter().enumerate() {
            // SAFETY: Bounds checked above. Queue ownership and fences in the
            // core prohibit CPU writes while a request is device-owned.
            unsafe {
                core::ptr::write_volatile((DMA_ADDRESS as usize + offset + index) as *mut u8, *byte)
            };
        }
        Ok(())
    }
    fn read_index(&self, offset: usize) -> Result<u16, Error> {
        if !offset.is_multiple_of(2) || offset.checked_add(2).is_none_or(|end| end > self.bytes()) {
            return Err(Error::Bounds);
        }
        // SAFETY: This aligned index lies inside the retained coherent mapping.
        Ok(u16::from_le(unsafe {
            core::ptr::read_volatile((DMA_ADDRESS as usize + offset) as *const u16)
        }))
    }
    fn write_index(&mut self, offset: usize, value: u16) -> Result<(), Error> {
        if !offset.is_multiple_of(2) || offset.checked_add(2).is_none_or(|end| end > self.bytes()) {
            return Err(Error::Bounds);
        }
        // SAFETY: Publish the aligned available index with one 16-bit store.
        unsafe {
            core::ptr::write_volatile((DMA_ADDRESS as usize + offset) as *mut u16, value.to_le())
        };
        Ok(())
    }
}

/// Open queue zero of an exclusively leased modern device. Call only once per
/// process; slots 4..=8 and the fixed driver mapping window are reserved.
/// The device starts with DMA disabled, and is reset before binding either
/// DMA or MSI-X. Failure is terminal: exit the service to release its leases.
/// `config_bytes` selects a bounded prefix of the device-specific window.
pub fn open(
    device: u64,
    memory: u64,
    device_type: u16,
    dma_bits: u8,
    config_bytes: u64,
) -> Result<(PciTransport, Arena), Error> {
    let bytes = 1usize
        .checked_shl(u32::from(dma_bits))
        .ok_or(Error::Bounds)?;
    if !(4096..=16 * 1024 * 1024).contains(&bytes) || !(1..=4096).contains(&config_bytes) {
        return Err(Error::Bounds);
    }
    let caps = Capabilities::read(
        |offset| crate::read_device_config(device, offset),
        device_type,
    )
    .map_err(|_| Error::Transport)?;
    let common = Window::map(
        device,
        COMMON,
        caps.common.subrange(0, 56).map_err(|_| Error::Bounds)?,
        0x6000_0000,
    )
    .map_err(|_| Error::Transport)?;
    // Stop firmware queues while PCI bus mastering is still disabled. The
    // block core repeats reset during negotiation, before publishing its queue.
    // SAFETY: The claimed lease owns this modern device's live common window.
    unsafe { common.mapping.write_u8(common.offset + 20, 0) }.map_err(|_| Error::Transport)?;
    let mut reset = false;
    for _ in 0..1000 {
        // SAFETY: device_status is a byte register in the retained mapping.
        if unsafe { common.mapping.read_u8(common.offset + 20) }.map_err(|_| Error::Transport)? == 0
        {
            reset = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !reset {
        return Err(Error::Failed);
    }
    // SAFETY: The live modern common window is exclusively owned by this service.
    unsafe { common.mapping.write_u16(common.offset + 22, 0) }.map_err(|_| Error::Transport)?;
    // SAFETY: queue_notify_off is a naturally aligned read-only common register.
    let queue_offset =
        unsafe { common.mapping.read_u16(common.offset + 30) }.map_err(|_| Error::Transport)?;
    let notify = Window::map(
        device,
        NOTIFY,
        caps.notification(queue_offset).map_err(|_| Error::Bounds)?,
        0x6002_0000,
    )
    .map_err(|_| Error::Transport)?;
    let config = Window::map(
        device,
        DEVICE_CONFIG,
        caps.device
            .subrange(0, config_bytes)
            .map_err(|_| Error::Bounds)?,
        0x6001_0000,
    )
    .map_err(|_| Error::Transport)?;
    crate::allocate_dma_buffer(memory, DMA, dma_bits).map_err(|_| Error::Transport)?;
    crate::map_dma_buffer(DMA, DMA_ADDRESS, true).map_err(|_| Error::Transport)?;
    let iova = crate::bind_dma(device, DMA, DMA_READ | DMA_WRITE).map_err(|_| Error::Transport)?;
    crate::claim_msix(device, IRQ, 0).map_err(|_| Error::Transport)?;
    crate::bind_irq(IRQ).map_err(|_| Error::Transport)?;
    Ok((
        PciTransport {
            common,
            config,
            notify,
            queue_offset,
            config_bytes,
        },
        Arena { iova, bytes },
    ))
}
