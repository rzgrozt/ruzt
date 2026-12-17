//! QEMU virt bare-metal bootstrap. This is not the shared kernel's AArch64
//! backend yet. The host target only prints the cross-build command.
#![cfg_attr(all(target_arch = "aarch64", target_os = "none"), no_std, no_main)]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod bare;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_context;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "none")))]
mod boot_image;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_irq;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod boot_user;
#[cfg(any(test, all(target_arch = "aarch64", target_os = "none")))]
mod fdt;

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn main() {
    println!("Build the bare-metal bootstrap: cargo build -p boot-aarch64 --target aarch64-unknown-none-softfloat");
}
