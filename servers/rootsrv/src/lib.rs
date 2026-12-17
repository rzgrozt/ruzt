//! Supervisor authority policy. There is no default encrypted login path.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(feature = "authorized-storage", test))]
pub mod admission;
#[cfg(all(feature = "authorized-storage", target_os = "none"))]
pub mod custody;
