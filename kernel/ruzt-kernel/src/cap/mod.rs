//! Capability subsystem — kernel object table, CSpace, and operations.

#![allow(unsafe_code)]

pub mod cspace;
mod metadata;
pub mod object;
pub mod ops;
mod region;
