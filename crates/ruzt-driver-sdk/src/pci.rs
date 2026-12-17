use ruzt_abi::{CapOp, ErrorCode, PciAddress, SyscallNumber};
use ruzt_runtime::syscall::syscall;

/// Read an aligned configuration dword from the device designated by `device`.
/// This needs read authority on the device and selects no other PCI function.
pub fn read_device_config(device: u64, offset: u8) -> Result<u32, ErrorCode> {
    let mut value = 0u32;
    // SAFETY: The synchronous call writes exactly this live output word.
    let status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            device,
            CapOp::ReadDeviceConfig as u64,
            u64::from(offset),
            (&raw mut value) as u64,
            0,
            0,
        )
    };
    ErrorCode::from_u64(status)?;
    Ok(value)
}

/// Read one aligned dword from the conventional PCI configuration header.
pub fn read_pci_config(control: u64, address: PciAddress, offset: u8) -> Result<u32, ErrorCode> {
    let mut value = 0u32;
    // SAFETY: The result word is exclusively writable for the call.
    let status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            control,
            CapOp::ReadPciConfig as u64,
            u64::from(address.bits()),
            u64::from(offset),
            (&raw mut value) as u64,
            0,
        )
    };
    ErrorCode::from_u64(status)?;
    Ok(value)
}

/// Claim a firmware-configured PCI function into an empty slot.
pub fn claim_pci_device(
    control: u64,
    destination: u64,
    address: PciAddress,
) -> Result<(), ErrorCode> {
    // SAFETY: These arguments describe capabilities and a PCI function only.
    let status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            control,
            CapOp::ClaimPciDevice as u64,
            destination,
            u64::from(address.bits()),
            0,
            0,
        )
    };
    ErrorCode::from_u64(status)
}

/// Create a capability for a page-aligned portion of a claimed memory BAR.
pub fn open_pci_bar(
    device: u64,
    destination: u64,
    bar: u8,
    first_page: u64,
    pages: u64,
) -> Result<(), ErrorCode> {
    // SAFETY: These arguments name only slots, a BAR index and a page range.
    let status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            device,
            CapOp::OpenPciBar as u64,
            destination,
            u64::from(bar),
            first_page,
            pages,
        )
    };
    ErrorCode::from_u64(status)
}

/// Map the capability's entire MMIO range at a page-aligned virtual address.
pub fn map_mmio(cap: u64, address: u64, writable: bool) -> Result<MmioRegion, ErrorCode> {
    let mut bytes = 0u64;
    // SAFETY: The resulting length is written to this local word.
    let size_status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            cap,
            CapOp::MmioSize as u64,
            (&raw mut bytes) as u64,
            0,
            0,
            0,
        )
    };
    ErrorCode::from_u64(size_status)?;
    // SAFETY: The address describes a mapping destination and is not dereferenced.
    let map_status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            cap,
            CapOp::MapMmio as u64,
            address,
            u64::from(writable),
            0,
            0,
        )
    };
    ErrorCode::from_u64(map_status)?;
    Ok(MmioRegion {
        address,
        bytes,
        writable,
    })
}

/// Unmap the region associated with this capability in the caller.
pub fn unmap_mmio(cap: u64) -> Result<(), ErrorCode> {
    // SAFETY: UnmapMmio only looks up the capability and its recorded mapping.
    let status = unsafe {
        syscall(
            SyscallNumber::Invoke,
            cap,
            CapOp::UnmapMmio as u64,
            0,
            0,
            0,
            0,
        )
    };
    ErrorCode::from_u64(status)
}

/// A mapped device register window. Its capability can be revoked.
#[derive(Debug, PartialEq, Eq)]
pub struct MmioRegion {
    address: u64,
    bytes: u64,
    writable: bool,
}

impl MmioRegion {
    /// Read one byte-sized device register.
    ///
    /// # Safety
    /// The mapping must remain live and the device must support this read.
    pub unsafe fn read_u8(&self, offset: u64) -> Result<u8, ErrorCode> {
        let address = self.register(offset, 1)?;
        // SAFETY: Bounds were checked and the caller guarantees device validity.
        Ok(unsafe { core::ptr::read_volatile(core::ptr::without_provenance(address)) })
    }

    /// Write one byte-sized device register.
    ///
    /// # Safety
    /// The mapping must remain live and the caller must permit the side effects.
    pub unsafe fn write_u8(&self, offset: u64, value: u8) -> Result<(), ErrorCode> {
        if !self.writable {
            return Err(ErrorCode::CapRightsViolation);
        }
        let address = self.register(offset, 1)?;
        // SAFETY: Bounds and write access were checked.
        unsafe { core::ptr::write_volatile(core::ptr::without_provenance_mut(address), value) };
        Ok(())
    }

    /// Read one naturally aligned 16-bit device register.
    ///
    /// # Safety
    /// The mapping must remain live and the device must support this read.
    pub unsafe fn read_u16(&self, offset: u64) -> Result<u16, ErrorCode> {
        let address = self.register(offset, 2)?;
        // SAFETY: Bounds and alignment were checked.
        Ok(unsafe { core::ptr::read_volatile(core::ptr::without_provenance(address)) })
    }

    /// Write one naturally aligned 16-bit device register.
    ///
    /// # Safety
    /// The mapping must remain live and the caller must permit the side effects.
    pub unsafe fn write_u16(&self, offset: u64, value: u16) -> Result<(), ErrorCode> {
        if !self.writable {
            return Err(ErrorCode::CapRightsViolation);
        }
        let address = self.register(offset, 2)?;
        // SAFETY: Bounds, alignment and write access were checked.
        unsafe { core::ptr::write_volatile(core::ptr::without_provenance_mut(address), value) };
        Ok(())
    }

    /// Read one naturally aligned 32-bit device register.
    ///
    /// # Safety
    /// The mapping must remain live and the device must support this read.
    pub unsafe fn read_u32(&self, offset: u64) -> Result<u32, ErrorCode> {
        let address = self.register(offset, 4)?;
        // SAFETY: Bounds and alignment were checked, with device and mapping
        // validity guaranteed by the caller.
        Ok(unsafe { core::ptr::read_volatile(core::ptr::without_provenance(address)) })
    }

    /// Write one naturally aligned 32-bit device register.
    ///
    /// # Safety
    /// The mapping must remain live and the device must support this write
    /// and all of its side effects.
    pub unsafe fn write_u32(&self, offset: u64, value: u32) -> Result<(), ErrorCode> {
        if !self.writable {
            return Err(ErrorCode::CapRightsViolation);
        }
        let address = self.register(offset, 4)?;
        // SAFETY: Bounds, alignment and write access were checked.
        unsafe { core::ptr::write_volatile(core::ptr::without_provenance_mut(address), value) };
        Ok(())
    }

    /// Read one naturally aligned 64-bit device register.
    ///
    /// # Safety
    /// The mapping must remain live and the device must support this read.
    pub unsafe fn read_u64(&self, offset: u64) -> Result<u64, ErrorCode> {
        let address = self.register(offset, 8)?;
        // SAFETY: Bounds and alignment were checked, and the caller guarantees
        // the mapping and operation are valid.
        Ok(unsafe { core::ptr::read_volatile(core::ptr::without_provenance(address)) })
    }

    /// Write one naturally aligned 64-bit device register.
    ///
    /// # Safety
    /// The mapping must remain live and the device must support this write
    /// and all of its side effects.
    pub unsafe fn write_u64(&self, offset: u64, value: u64) -> Result<(), ErrorCode> {
        if !self.writable {
            return Err(ErrorCode::CapRightsViolation);
        }
        let address = self.register(offset, 8)?;
        // SAFETY: Bounds, alignment and write access were checked.
        unsafe { core::ptr::write_volatile(core::ptr::without_provenance_mut(address), value) };
        Ok(())
    }

    fn register(&self, offset: u64, width: u64) -> Result<usize, ErrorCode> {
        if offset % width != 0 || offset.checked_add(width).is_none_or(|end| end > self.bytes) {
            return Err(ErrorCode::BadMessage);
        }
        Ok((self.address + offset) as usize)
    }
}
