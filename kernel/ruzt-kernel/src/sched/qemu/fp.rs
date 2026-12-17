//! Test only: verify a worker's own explicitly set FP state across a real
//! scheduler yield. No production kernel or IRQ path can use this module.
use ruzt_hal::cpu::CpuOps;
use ruzt_hal_x86_64::cpu::X86_64Cpu;

#[derive(Default, PartialEq, Eq)]
#[repr(C)]
struct Registers {
    xmm0: [u64; 2],
    xmm15: [u64; 2],
    x87: u64,
    mxcsr: u32,
    x87_control: u16,
}

const _: () = {
    assert!(core::mem::offset_of!(Registers, xmm0) == 0);
    assert!(core::mem::offset_of!(Registers, xmm15) == 16);
    assert!(core::mem::offset_of!(Registers, x87) == 32);
    assert!(core::mem::offset_of!(Registers, mxcsr) == 40);
    assert!(core::mem::offset_of!(Registers, x87_control) == 44);
};

#[allow(
    unsafe_code,
    reason = "invoke an assembly probe with owned fixture buffers"
)]
pub(super) fn verify_yield(id: usize) -> bool {
    // Sample both CPUs with interrupts disabled, so the only possible move
    // between the samples is the scheduler switch exercised by the probe.
    let _interrupts = X86_64Cpu::disable_interrupts();
    let before = super::current_cpu();
    let rounding = (before as u16 % 3) + 1;
    let expected = Registers {
        xmm0: [0x0123_4567_89ab_cdef ^ id as u64, 0x1357_2468_dead_beef],
        xmm15: [0xfedc_ba98_7654_3210, !(id as u64)],
        // An exact finite binary64 value, distinct per initial CPU.
        x87: 0x3ff0_0000_0000_0000 + before as u64,
        mxcsr: 0x1f80 | (u32::from(rounding) << 13),
        x87_control: 0x037f | (rounding << 10),
    };
    let mut observed = Registers::default();
    // SAFETY: Both buffers are valid, disjoint and live on our retained
    // stack, the CPU supports legacy FP/SSE, and kernel scheduling and IRQ
    // code use the soft-float target. Interrupts are off for the yield.
    unsafe { yield_with_state(&expected, &mut observed) };
    assert!(
        observed == expected,
        "worker FP state did not survive the yield"
    );
    let after = super::current_cpu();
    before != after
}

extern "C" fn scheduler_yield() {
    super::super::yield_thread();
}

#[unsafe(naked)]
#[allow(
    unsafe_code,
    reason = "exercise explicit guest FP state only in the SMP fixture"
)]
unsafe extern "C" fn yield_with_state(_expected: *const Registers, _observed: *mut Registers) {
    // System V: r12 retains our private output pointer across scheduling.
    // The stack is 16-byte aligned before the call. The test worker starts
    // with no outstanding FP values and returns to default FP controls.
    core::arch::naked_asm!(
        "endbr64",
        "push r12",
        "mov r12, rsi",
        "movdqu xmm0, xmmword ptr [rdi]",
        "movdqu xmm15, xmmword ptr [rdi + 16]",
        "fldcw word ptr [rdi + 44]",
        "fld qword ptr [rdi + 32]",
        "ldmxcsr dword ptr [rdi + 40]",
        "call {yield_thread}",
        "movdqu xmmword ptr [r12], xmm0",
        "movdqu xmmword ptr [r12 + 16], xmm15",
        "fstp qword ptr [r12 + 32]",
        "stmxcsr dword ptr [r12 + 40]",
        "fnstcw word ptr [r12 + 44]",
        "fninit",
        "sub rsp, 16",
        "mov dword ptr [rsp], 0x1f80",
        "ldmxcsr dword ptr [rsp]",
        "add rsp, 16",
        "pxor xmm0, xmm0",
        "pxor xmm15, xmm15",
        "pop r12",
        "ret",
        yield_thread = sym scheduler_yield,
    )
}
