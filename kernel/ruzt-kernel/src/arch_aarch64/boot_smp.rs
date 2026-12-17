//! Bounded PSCI/GICv3 SMP bootstrap proof for at most two QEMU virt CPUs.
//! No scheduler state or EL0 task is admitted to the secondary yet.
use super::{bare, boot_irq, fdt::Platform};
use core::{
    arch::{asm, global_asm},
    mem::MaybeUninit,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

global_asm!(include_str!("secondary.S"));
pub(super) const REQUEST_SGI: u32 = 1;
pub(super) const RESPONSE_SGI: u32 = 2;
const PSCI_CPU_ON: u64 = 0xc400_0003;
const PSCI_CPU_OFF: u64 = 0x8400_0002;
const PSCI_AFFINITY_INFO: u64 = 0xc400_0004;

#[repr(C, align(16))]
struct SecondaryStack([u8; 16384]);
#[repr(C)]
struct SecondaryArgs {
    stack: usize,
    root: u64,
    boot_cpu: u64,
    secondary: u64,
    platform: Platform,
}
const _: () = assert!(core::mem::offset_of!(SecondaryArgs, stack) == 0);

static mut STACK: SecondaryStack = SecondaryStack([0; 16384]);
static mut ARGS: MaybeUninit<SecondaryArgs> = MaybeUninit::uninit();
static BOOT_AFFINITY: AtomicU64 = AtomicU64::new(u64::MAX);
static SECOND_AFFINITY: AtomicU64 = AtomicU64::new(u64::MAX);
static ONLINE: AtomicBool = AtomicBool::new(false);
static RECEIVED: AtomicBool = AtomicBool::new(false);
static REPLIED: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    static arm_secondary_start: u8;
}

fn psci(number: u64, a: u64, b: u64, c: u64) -> i64 {
    let status: u64;
    // SAFETY: FDT requires the PSCI HVC conduit. This bootstrap uses only
    // CPU requests for a firmware-described affinity and owned storage.
    unsafe {
        asm!(
            "hvc #0",
            inlateout("x0") number => status, in("x1") a, in("x2") b, in("x3") c,
            lateout("x4") _, lateout("x5") _, lateout("x6") _, lateout("x7") _,
            lateout("x8") _, lateout("x9") _, lateout("x10") _, lateout("x11") _,
            lateout("x12") _, lateout("x13") _, lateout("x14") _, lateout("x15") _,
            lateout("x16") _, lateout("x17") _, options(nostack),
        );
    }
    status as i64
}

fn wait_for(flag: &AtomicBool, name: &str) {
    let deadline = boot_irq::counter().saturating_add(boot_irq::frequency());
    while !flag.load(Ordering::Acquire) {
        assert!(boot_irq::counter() < deadline, "{name} timed out");
        core::hint::spin_loop();
    }
}

pub(super) fn on_sgi(intid: u32) {
    let cpu = boot_irq::cpu_affinity();
    match intid {
        REQUEST_SGI => {
            assert_eq!(cpu, SECOND_AFFINITY.load(Ordering::Acquire));
            assert!(!RECEIVED.swap(true, Ordering::AcqRel));
        }
        RESPONSE_SGI => {
            assert_eq!(cpu, BOOT_AFFINITY.load(Ordering::Acquire));
            assert!(RECEIVED.load(Ordering::Acquire));
            assert!(!REPLIED.swap(true, Ordering::AcqRel));
        }
        _ => panic!("unhandled software interrupt"),
    }
}

#[unsafe(no_mangle)]
extern "C" fn arm_secondary_entry(args: &SecondaryArgs) -> ! {
    assert_eq!(boot_irq::cpu_affinity(), args.secondary);
    // SAFETY: PSCI started this CPU at EL1 with translation off and the
    // assembly installed its dedicated stack/vector page. They already have
    // identity mappings in this immutable, supervisor-only root.
    unsafe { bare::install_cpu_root(args.root) };
    boot_irq::enable_local(&args.platform, REQUEST_SGI);
    ONLINE.store(true, Ordering::Release);
    // SAFETY: The per-CPU IRQ stack, vectors, and target SGI are ready.
    unsafe { asm!("msr daifclr, #2", "isb", options(nostack)) };
    wait_for(&RECEIVED, "BSP-to-secondary IPI");
    boot_irq::send_sgi(args.boot_cpu, RESPONSE_SGI);
    // SAFETY: Mask local IRQs before retiring the one-shot secondary.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
    let error = psci(PSCI_CPU_OFF, 0, 0, 0);
    panic!("PSCI CPU_OFF returned {error}");
}

pub(super) fn verify_secondary(platform: &Platform) -> bool {
    let boot_cpu = boot_irq::cpu_affinity();
    assert!(platform.cpus.contains(&Some(boot_cpu)));
    let Some(secondary) = platform
        .cpus
        .iter()
        .flatten()
        .copied()
        .find(|&id| id != boot_cpu)
    else {
        return false;
    };
    BOOT_AFFINITY.store(boot_cpu, Ordering::Release);
    SECOND_AFFINITY.store(secondary, Ordering::Release);
    boot_irq::enable_local(platform, RESPONSE_SGI);

    // SAFETY: One boot CPU publishes immutable arguments before PSCI starts
    // the peer. This stack and argument block have stable identity mappings.
    let args = unsafe {
        let args = (&raw mut ARGS).cast::<SecondaryArgs>();
        let stack = (&raw const STACK.0).addr() + size_of::<SecondaryStack>();
        args.write(SecondaryArgs {
            stack,
            root: bare::supervisor_root(),
            boot_cpu,
            secondary,
            platform: *platform,
        });
        asm!("dsb sy", options(nostack));
        args
    };
    assert_eq!(
        psci(
            PSCI_CPU_ON,
            secondary,
            (&raw const arm_secondary_start).addr() as u64,
            args.addr() as u64
        ),
        0,
        "PSCI CPU_ON failed"
    );
    wait_for(&ONLINE, "secondary startup");
    // SAFETY: Allow the response only after configuring the BSP local GIC.
    unsafe { asm!("msr daifclr, #2", "isb", options(nostack)) };
    boot_irq::send_sgi(secondary, REQUEST_SGI);
    wait_for(&REPLIED, "secondary-to-BSP IPI");
    // SAFETY: Return to the boot contract with all asynchronous masks set.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
    let deadline = boot_irq::counter().saturating_add(boot_irq::frequency());
    loop {
        match psci(PSCI_AFFINITY_INFO, secondary, 0, 0) {
            1 => break,
            0 | 2 => assert!(
                boot_irq::counter() < deadline,
                "secondary did not power off"
            ),
            code => panic!("PSCI AFFINITY_INFO returned {code}"),
        }
    }
    true
}
