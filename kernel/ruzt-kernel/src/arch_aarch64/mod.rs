//! AArch64 EL1/EL0 architecture backend for the constrained QEMU virt boot
//! contract. It does not yet hook the shared capability scheduler.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod bare;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_context;
mod boot_image;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_irq;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_smp;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_user;
mod fdt;

/// Start the AArch64 kernel architecture backend after its platform entry.
///
/// # Safety
///
/// Call once on the starting QEMU virt CPU in nonsecure EL1 with MMU off,
/// IRQs masked, a valid writable EL1 stack, the kernel BSS cleared, the
/// exception vectors installed and the documented ELF/FDT handoff present.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn boot_kernel_qemu_virt() -> ! {
    bare::boot_entry()
}

/// Report a fatal kernel panic using the early PL011 path.
///
/// # Safety
///
/// Only call inside the configured nonsecure EL1 QEMU virt kernel; its
/// PL011 register page must be accessible in the active translation root.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub unsafe fn boot_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    bare::panic(info)
}
