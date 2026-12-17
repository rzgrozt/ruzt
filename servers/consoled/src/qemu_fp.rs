//! Guest fixture only. Check a single task's explicitly initialized register
//! values through its own timed wait; this does not inspect any other task.
use ruzt_abi::{ErrorCode, SyscallNumber};
use ruzt_runtime::syscall::monotonic_ns;

#[repr(C)]
#[derive(Default)]
struct Observed {
    xmm: [u64; 2],
    x87_bits: u64,
}

const _: () = assert!(core::mem::offset_of!(Observed, x87_bits) == 16);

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
}

#[unsafe(naked)]
unsafe extern "C" fn wait_with_state(
    _expected: *const [u64; 2],
    _observed: *mut Observed,
    _deadline: u64,
) -> u64 {
    // System V input: RDI, RSI, RDX. The wait has no sources or output and
    // its absolute deadline is R9. Ruzt preserves RCX in the trap frame.
    // All FP instructions stay within this one assembly function: no Rust
    // code can treat the tested registers as call-clobbered across the trap.
    core::arch::naked_asm!(
        "endbr64",
        "movdqu xmm15, xmmword ptr [rdi]",
        "fld1",
        "mov rcx, rsi",
        "mov r9, rdx",
        "xor edi, edi",
        "xor esi, esi",
        "xor edx, edx",
        "xor r10d, r10d",
        "xor r8d, r8d",
        "mov eax, {wait}",
        "int 0x80",
        "movdqu xmmword ptr [rcx], xmm15",
        "fstp qword ptr [rcx + 16]",
        "ret",
        wait = const SyscallNumber::WaitAnyUntil as u64,
    )
}
