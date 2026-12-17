//! QEMU virt firmware entry wrapper around the maintained Ruzt kernel.
#![cfg_attr(all(target_arch = "aarch64", target_os = "none"), no_std, no_main)]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod qemu_entry {
    core::arch::global_asm!(include_str!("entry.S"));

    #[unsafe(no_mangle)]
    extern "C" fn rust_entry() -> ! {
        // SAFETY: _start has validated EL1, masked exceptions, installed the
        // stack and vector base, and cleared BSS before the only call here.
        unsafe { ruzt_kernel::aarch64::boot_kernel_qemu_virt() }
    }

    #[panic_handler]
    fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
        // SAFETY: The fixed QEMU virt PL011 page is reachable from reset
        // and mapped identically in every root installed by this backend.
        unsafe { ruzt_kernel::aarch64::boot_panic(info) }
    }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn main() {
    println!("Build the bare-metal kernel: cargo build -p boot-aarch64 --target aarch64-unknown-none-softfloat");
}
