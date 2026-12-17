//! Optional platform resource for the Q35 TIS TPM. No generic BAR or DMA lease.
use ruzt_hal::boot::{BootInfo, FirmwareTables, MemoryRegionKind};
use ruzt_hal_x86_64::{mapper, pci::MemoryBar};
use spin::Once;

const BASE: u64 = 0xfed4_0000;
const BYTES: u64 = 4096;
const RANGE: MemoryBar = MemoryBar {
    base: BASE,
    bytes: BYTES,
};
const FIFO_START_METHOD: u32 = 6;
static LOCALITY: Once<usize> = Once::new();

pub(crate) fn ready() -> bool {
    LOCALITY.get().is_some()
}
pub(crate) fn range() -> Option<MemoryBar> {
    ready().then_some(RANGE)
}
#[cfg(feature = "qemu-tpm-test")]
pub(crate) fn alias() -> Option<usize> {
    LOCALITY.get().copied()
}

pub(crate) fn init(boot: &BootInfo) {
    let FirmwareTables::Acpi { rsdp_addr } = boot.firmware_tables else {
        return;
    };
    let Ok(Some(tpm2)) =
        crate::acpi::Firmware::new(boot.memory_map).find(rsdp_addr.as_u64(), *b"TPM2")
    else {
        return;
    };
    if tpm2.get(48..52) != Some(&FIFO_START_METHOD.to_le_bytes())
        || boot.memory_map.iter().any(|region| {
            BASE < region.end.as_u64()
                && region.start.as_u64() < BASE + BYTES
                && !matches!(
                    region.kind,
                    MemoryRegionKind::Reserved | MemoryRegionKind::Mmio
                )
        })
        || crate::iommu::overlaps_mmio(BASE, BASE + BYTES)
        || crate::apic::overlaps_mmio(BASE, BASE + BYTES)
    {
        return;
    }

    let alias = mapper::with_mapper(|mapper| {
        let addr = mapper.physmap_alias(BASE, BYTES)?;
        #[allow(unsafe_code)]
        // SAFETY: TPM2 advertises FIFO; this fixed chipset page is excluded
        // from allocation and PCI BARs and does not overlap another boot aperture.
        unsafe {
            mapper.make_device_physmap_uncached(BASE, BYTES).ok()?;
        }
        Some(addr.as_u64() as usize)
    });
    if let Some(alias) = alias {
        #[allow(unsafe_code)]
        // SAFETY: This is the validated uncached read-only probe of DID_VID and ACCESS.
        let (vendor, access) = unsafe {
            (
                core::ptr::read_volatile((alias + 0xf00) as *const u32),
                core::ptr::read_volatile(alias as *const u8),
            )
        };
        if vendor != 0 && vendor != u32::MAX && access != u8::MAX {
            LOCALITY.call_once(|| alias);
        }
    }
}
