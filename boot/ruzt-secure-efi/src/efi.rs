use bootloader_api::info::{FrameBufferInfo, MemoryRegionKind};
use bootloader_boot_config::{BootConfig, LevelFilter};
use bootloader_x86_64_common::{
    legacy_memory_region::{LegacyFrameAllocator, LegacyMemoryRegion},
    Kernel, PageTables, RawFrameBufferInfo, SystemInfo,
};
use uefi::{
    cstr16,
    prelude::{entry, Boot, Handle, Status, SystemTable},
    proto::console::gop::{GraphicsOutput, PixelFormat},
    table::{
        boot::{AllocateType, MemoryDescriptor, MemoryType},
        cfg::{ACPI2_GUID, ACPI_GUID},
        runtime::VariableVendor,
    },
};
use x86_64::{
    registers::control::{Cr3, Cr3Flags},
    structures::paging::{FrameAllocator, OffsetPageTable, PageTable, Size4KiB},
    PhysAddr, VirtAddr,
};

const KERNEL: &[u8] = include_bytes!(env!("RUZT_AUTH_KERNEL"));
const ARCHIVE: &[u8] = include_bytes!(env!("RUZT_AUTH_INITRD"));

#[entry]
fn main(_image: Handle, mut system: SystemTable<Boot>) -> Status {
    if !secure_boot_active(&system) {
        let _ = system
            .stdout()
            .output_string(cstr16!("Ruzt: Secure Boot required\r\n"));
        return Status::SECURITY_VIOLATION;
    }
    // Fail closed rather than permitting removable media, shell/TFTP, or
    // unsigned ESP payloads to alter the admitted image's Ruzt boot.
    let Some(kernel) = copy_payload(&system, KERNEL) else {
        return Status::OUT_OF_RESOURCES;
    };
    let Some(archive) = copy_payload(&system, ARCHIVE) else {
        return Status::OUT_OF_RESOURCES;
    };
    let kernel = Kernel::parse(kernel);
    let framebuffer = framebuffer(&system);
    let _ = system
        .stdout()
        .output_string(cstr16!("Ruzt: admitted authenticated EFI capsule\r\n"));
    let (system, mut map) = system.exit_boot_services();
    map.sort();
    let mut frames = LegacyFrameAllocator::new(map.entries().copied().map(UefiRegion));
    let top = frames.max_phys_addr();
    let page_tables = page_tables(&mut frames, top, framebuffer.as_ref());
    let entries = system.config_table();
    let rsdp_addr = [ACPI2_GUID, ACPI_GUID]
        .into_iter()
        .find_map(|guid| entries.iter().find(|entry| entry.guid == guid))
        .map(|entry| PhysAddr::new(entry.address as u64));
    let system_info = SystemInfo {
        framebuffer,
        rsdp_addr,
        ramdisk_addr: Some(archive.as_ptr() as u64),
        ramdisk_len: archive.len() as u64,
    };
    let config = boot_config();
    bootloader_x86_64_common::load_and_switch_to_kernel(
        kernel,
        config,
        frames,
        page_tables,
        system_info,
    )
}

#[allow(
    clippy::field_reassign_with_default,
    reason = "the pinned bootloader exposes a non-exhaustive configuration"
)]
fn boot_config() -> BootConfig {
    let mut config = BootConfig::default();
    config.log_level = LevelFilter::Warn;
    config
}

fn secure_boot_active(system: &SystemTable<Boot>) -> bool {
    let mut value = [0u8];
    let runtime = system.runtime_services();
    let enabled = runtime
        .get_variable(
            cstr16!("SecureBoot"),
            &VariableVendor::GLOBAL_VARIABLE,
            &mut value,
        )
        .is_ok_and(|(bytes, _)| bytes == [1]);
    enabled
        && runtime
            .get_variable(
                cstr16!("SetupMode"),
                &VariableVendor::GLOBAL_VARIABLE,
                &mut value,
            )
            .is_ok_and(|(bytes, _)| bytes == [0])
}

fn copy_payload(system: &SystemTable<Boot>, payload: &[u8]) -> Option<&'static [u8]> {
    if payload.is_empty() {
        return None;
    }
    let pages = payload.len().div_ceil(4096);
    let address = system
        .boot_services()
        .allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
        .ok()?;
    // SAFETY: UEFI allocated fresh, identity-mapped page-aligned backing.
    // Zero the last page's tail, which the handoff may map in its entirety.
    let bytes = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, pages * 4096) };
    bytes[..payload.len()].copy_from_slice(payload);
    bytes[payload.len()..].fill(0);
    // The upstream handoff records these exact ranges as Bootloader memory.
    Some(&bytes[..payload.len()])
}

fn framebuffer(system: &SystemTable<Boot>) -> Option<RawFrameBufferInfo> {
    let bs = system.boot_services();
    let handle = bs.get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let mut gop = bs.open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let mode = gop.current_mode_info();
    let format = match mode.pixel_format() {
        PixelFormat::Rgb => bootloader_api::info::PixelFormat::Rgb,
        PixelFormat::Bgr => bootloader_api::info::PixelFormat::Bgr,
        _ => return None,
    };
    let mut fb = gop.frame_buffer();
    let (width, height) = mode.resolution();
    Some(RawFrameBufferInfo {
        addr: PhysAddr::new(fb.as_mut_ptr() as u64),
        info: FrameBufferInfo {
            byte_len: fb.size(),
            width,
            height,
            pixel_format: format,
            bytes_per_pixel: 4,
            stride: mode.stride(),
        },
    })
}

#[derive(Clone, Copy, Debug)]
struct UefiRegion(MemoryDescriptor);
impl LegacyMemoryRegion for UefiRegion {
    fn start(&self) -> PhysAddr {
        PhysAddr::new(self.0.phys_start)
    }
    fn len(&self) -> u64 {
        self.0.page_count * 4096
    }
    fn kind(&self) -> MemoryRegionKind {
        match self.0.ty {
            MemoryType::CONVENTIONAL => MemoryRegionKind::Usable,
            ty => MemoryRegionKind::UnknownUefi(ty.0),
        }
    }
    fn usable_after_bootloader_exit(&self) -> bool {
        matches!(
            self.0.ty,
            MemoryType::CONVENTIONAL
                | MemoryType::LOADER_CODE
                | MemoryType::LOADER_DATA
                | MemoryType::BOOT_SERVICES_CODE
                | MemoryType::BOOT_SERVICES_DATA
        )
    }
}

fn page_tables(
    alloc: &mut impl FrameAllocator<Size4KiB>,
    top: PhysAddr,
    fb: Option<&RawFrameBufferInfo>,
) -> PageTables {
    let firmware = Cr3::read().0;
    let loader = alloc.allocate_frame().expect("loader page table");
    let kernel = alloc.allocate_frame().expect("kernel page table");
    let offset = VirtAddr::zero();
    // SAFETY: Before handoff, OVMF identity maps RAM and the GOP framebuffer.
    // Firmware's root is read-only here. Both fresh frames are owned by this
    // loader and the bootloader handoff retains them.
    unsafe {
        let old = &*VirtAddr::new(firmware.start_address().as_u64()).as_ptr::<PageTable>();
        let new = VirtAddr::new(loader.start_address().as_u64()).as_mut_ptr::<PageTable>();
        new.write(PageTable::new());
        let new = &mut *new;
        let max_slot = usize::from(VirtAddr::new(top.as_u64() - 1).p4_index());
        for i in 0..=max_slot {
            new[i] = old[i].clone();
        }
        if let Some(fb) = fb {
            let start = VirtAddr::new(fb.addr.as_u64());
            let last = start + fb.info.byte_len.saturating_sub(1) as u64;
            for i in usize::from(start.p4_index())..=usize::from(last.p4_index()) {
                new[i] = old[i].clone();
            }
        }
        let root = VirtAddr::new(kernel.start_address().as_u64()).as_mut_ptr::<PageTable>();
        root.write(PageTable::new());
        Cr3::write(loader, Cr3Flags::empty());
        PageTables {
            bootloader: OffsetPageTable::new(new, offset),
            kernel: OffsetPageTable::new(&mut *root, offset),
            kernel_level_4_frame: kernel,
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        x86_64::instructions::interrupts::disable();
        x86_64::instructions::hlt();
    }
}
