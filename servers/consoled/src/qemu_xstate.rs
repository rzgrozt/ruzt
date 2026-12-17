//! Test only: a normal AVX instruction is unsupported when the guest
//! supervisor has not enabled the extended state it would need to preserve.

pub(super) fn verify_unsupported_avx() -> ! {
    const XSAVE: u32 = 1 << 26;
    const OSXSAVE: u32 = 1 << 27;
    const AVX: u32 = 1 << 28;
    let features = core::arch::x86_64::__cpuid(1).ecx;
    assert_eq!(
        features & (XSAVE | AVX | OSXSAVE),
        XSAVE | AVX,
        "test requires advertised AVX and XSAVE, with OSXSAVE disabled"
    );
    super::uart_write(b"consoled: AVX-capable CPU has OSXSAVE disabled\n");
    // SAFETY: This is a disposable guest fixture. The instruction touches
    // only this thread's own register and is expected to fault at ring 3.
    // If it returns, Rust safely exits with a distinct test failure.
    unsafe { try_avx() };
    panic!("AVX unexpectedly returned with OSXSAVE disabled");
}

#[unsafe(naked)]
unsafe extern "C" fn try_avx() {
    // The C ABI allows this helper to clobber vector register zero on return.
    core::arch::naked_asm!("endbr64", "vxorps ymm0, ymm0, ymm0", "ret");
}
