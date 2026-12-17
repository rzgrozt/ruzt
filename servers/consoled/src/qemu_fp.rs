//! Guest fixture only. Check a single task's explicitly initialized register
//! values through its own timed wait; this does not inspect any other task.
use ruzt_abi::{ErrorCode, SyscallNumber};
use ruzt_runtime::syscall::monotonic_ns;

#[repr(C)]
#[derive(Default)]
struct Observed {
    xmm: [u64; 2],
    x87_bits: u64,
    apic_before: u32,
    apic_after: u32,
    feature_bits: [u32; 2],
}

const _: () = {
    assert!(core::mem::offset_of!(Observed, x87_bits) == 16);
    assert!(core::mem::offset_of!(Observed, apic_before) == 24);
    assert!(core::mem::offset_of!(Observed, apic_after) == 28);
    assert!(core::mem::offset_of!(Observed, feature_bits) == 32);
};

pub(super) fn verify_round_trip() {
    let expected = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
    let mut observed = Observed::default();
    let deadline = monotonic_ns()
        .expect("read time")
        .checked_add(250_000_000)
        .expect("time out of range");
    // SAFETY: The input has 16 readable bytes, and the output is a private,
    // writable Observed for the full invocation. The kernel supports the
    // x87/SSE2 instruction state on x86-64, and this runs in the guest only.
    let result = unsafe { wait_with_state(&expected, &mut observed, deadline) };
    assert_eq!(ErrorCode::from_u64(result), Err(ErrorCode::TimedOut));
    assert!(monotonic_ns().expect("read time after wait") >= deadline);
    assert_eq!(observed.xmm, expected);
    assert_eq!(observed.x87_bits, 1.0_f64.to_bits());
    const OSXSAVE: u32 = 1 << 27;
    assert!(
        observed.feature_bits.iter().all(|bits| bits & OSXSAVE == 0),
        "OSXSAVE was exposed to the guest task"
    );
    #[cfg(feature = "qemu-fp-migration-test")]
    assert_ne!(
        observed.apic_before, observed.apic_after,
        "timed wait did not return on a different guest CPU"
    );
}

#[unsafe(naked)]
unsafe extern "C" fn wait_with_state(
    _expected: *const [u64; 2],
    _observed: *mut Observed,
    _deadline: u64,
) -> u64 {
    // System V input: RDI, RSI, RDX. The wait has no sources or output and
    // its absolute deadline is R9. Preserve r12/RBX as required by the ABI.
    // Leaf 1 contains the initial eight-bit APIC ID on these four-vCPU guests.
    // All FP instructions stay within this one assembly function: no Rust
    // code can treat the tested registers as call-clobbered across the trap.
    core::arch::naked_asm!(
        "endbr64",
        "push rbx",
        "push r12",
        "movdqu xmm15, xmmword ptr [rdi]",
        "fld1",
        "mov r12, rsi",
        "mov r9, rdx",
        "mov eax, 1",
        "cpuid",
        "mov dword ptr [r12 + 32], ecx",
        "shr ebx, 24",
        "mov dword ptr [r12 + 24], ebx",
        "xor edi, edi",
        "xor esi, esi",
        "xor edx, edx",
        "xor r10d, r10d",
        "xor r8d, r8d",
        "mov eax, {wait}",
        "int 0x80",
        "mov r10, rax",
        "mov eax, 1",
        "cpuid",
        "mov dword ptr [r12 + 36], ecx",
        "shr ebx, 24",
        "mov dword ptr [r12 + 28], ebx",
        "mov rax, r10",
        "movdqu xmmword ptr [r12], xmm15",
        "fstp qword ptr [r12 + 16]",
        "pop r12",
        "pop rbx",
        "ret",
        wait = const SyscallNumber::WaitAnyUntil as u64,
    )
}
