//! Authenticated capsule: firmware authenticates a single PE/COFF image
//! containing this loader, the kernel ELF, and the complete boot archive.
//! No data is loaded from an EFI filesystem or the network after admission.
#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_os = "uefi")]
mod efi;

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("Build the authenticated capsule for x86_64-unknown-uefi.");
    std::process::exit(1);
}
