//! Test only: the peer keeps its own FP values live across the regular
//! console receive. Only expected values are checked; no registers are logged.
use ruzt_abi::{CapOp, ErrorCode, IpcMessage, SyscallNumber, ROOTSRV_CONSOLE_REPLY};

pub(super) fn receive(message: &mut IpcMessage) -> Result<(), ErrorCode> {
    let expected = [0x17ab_032d_18ce_ce57, 0xceb1_4417_197b_ffff];
    let mut observed = [0u64; 3];
    // SAFETY: The sole mutable message borrow covers the receive syscall.
    // Expected and observed are disjoint private input and output buffers;
    // this test process uses the platform's supported legacy FP state.
    let status = unsafe { receive_with_state(message, &expected, &mut observed) };
    ErrorCode::from_u64(status)?;
    assert!(
        observed[..2] == expected && observed[2] == (-1.0_f64).to_bits(),
        "peer FP state did not survive the console receive"
    );
    Ok(())
}

#[unsafe(naked)]
unsafe extern "C" fn receive_with_state(
    _message: *mut IpcMessage,
    _expected: *const [u64; 2],
    _observed: *mut [u64; 3],
) -> u64 {
    core::arch::naked_asm!(
        "endbr64",
        "push r12",
        "mov r12, rdx",
        "movdqu xmm15, xmmword ptr [rsi]",
        "fld1",
        "fchs",
        // Same no-grant Receive ABI as the ordinary rootsrv call.
        "mov rdx, rdi",
        "mov edi, {reply}",
        "mov esi, {receive}",
        "xor r10d, r10d",
        "xor r8d, r8d",
        "xor r9d, r9d",
        "mov eax, {invoke}",
        "int 0x80",
        "movdqu xmmword ptr [r12], xmm15",
        "fstp qword ptr [r12 + 16]",
        "pop r12",
        "ret",
        reply = const ROOTSRV_CONSOLE_REPLY,
        receive = const CapOp::Recv as u64,
        invoke = const SyscallNumber::Invoke as u64,
    );
}
