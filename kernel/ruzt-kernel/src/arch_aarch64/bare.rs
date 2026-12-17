//! Minimal EL1 state and identity mappings for the QEMU virt bootstrap only.
use super::boot_image::{InitialImage, Page, APP_MIN, PAGE, STACK, STACK_PHYS_OFFSET};
use core::{
    arch::asm,
    fmt::{self, Write},
};
use ruzt_hal::io::Console;
use ruzt_hal_aarch64::console::Pl011Uart;

const RAM: usize = 0x4000_0000;
const UART: usize = 0x0900_0000;
const TABLE: u64 = 0b11;
const AF: u64 = 1 << 10;
const INNER_SHAREABLE: u64 = 0b11 << 8;
const NORMAL_MEMORY: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 7;
const USER_ACCESS: u64 = 1 << 6;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

#[repr(C, align(4096))]
struct Table([u64; PAGE / size_of::<u64>()]);
struct Root {
    l1: Table,
    l2_ram: Table,
    l3_image: Table,
}
impl Root {
    const fn zero() -> Self {
        Self {
            l1: Table([0; 512]),
            l2_ram: Table([0; 512]),
            l3_image: Table([0; 512]),
        }
    }
}
static mut SUPERVISOR: Root = Root::zero();
static mut FIRST_TASK: Root = Root::zero();
static mut SECOND_TASK: Root = Root::zero();
static mut REPLACEMENT_TASK: Root = Root::zero();
fn roots() -> [*mut Root; 4] {
    [
        &raw mut SUPERVISOR,
        &raw mut FIRST_TASK,
        &raw mut SECOND_TASK,
        &raw mut REPLACEMENT_TASK,
    ]
}
static mut L2_DEVICE: Table = Table([0; 512]);
static mut L3_UART: Table = Table([0; 512]);
static mut L3_GIC: Table = Table([0; 512]);

mod frame_reuse;

unsafe extern "C" {
    static __text_start: u8;
    static __ro_start: u8;
    static __rw_start: u8;
    static __image_end: u8;
}

pub(super) struct Serial;
impl Write for Serial {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        Pl011Uart.write_bytes(value.as_bytes());
        Ok(())
    }
}

fn init_uart() {
    // SAFETY: This entry only runs on QEMU virt before asynchronous interrupts
    // or any other CPU. Every accessed register belongs to its PL011 page.
    unsafe {
        for (offset, value) in [
            (0x30, 0), // disable while changing the divisors/framing
            (0x44, 0x7ff),
            (0x24, 13), // 115200 baud from a 24 MHz UART input clock
            (0x28, 1),
            (0x2c, 0x70), // 8N1, FIFO enabled
            (0x38, 0),    // IRQs remain masked
            (0x30, 0x301),
        ] {
            core::ptr::write_volatile((UART + offset) as *mut u32, value);
        }
    }
}

unsafe fn entry(table: *mut Table, index: usize, descriptor: u64) {
    debug_assert!(index < 512);
    // SAFETY: Caller owns a known aligned, previously zeroed table. Index
    // arithmetic stays within its 512 descriptor slots.
    unsafe { table.cast::<u64>().add(index).write(descriptor) };
}

fn enable_identity_map(platform: &super::fdt::Platform, image: &InitialImage) {
    let text = (&raw const __text_start).addr();
    let ro = (&raw const __ro_start).addr();
    let rw = (&raw const __rw_start).addr();
    let end = (&raw const __image_end).addr();
    assert!(RAM <= text && text < ro && ro <= rw && rw < end && end <= APP_MIN);
    const { assert!(STACK.end <= RAM + 0x20_0000) };
    let (l2_device, l3_uart) = (&raw mut L2_DEVICE, &raw mut L3_UART);
    let gic_frames = super::boot_irq::frames(platform);
    let gic_block = gic_frames[0].expect("GIC distributor") >> 21;
    // This bootstrap supports the QEMU virt distributor and redistributor
    // pages within one 2 MiB device block; map only their register pages.
    assert!(gic_block < RAM >> 21 && gic_block != UART >> 21);
    assert!(gic_frames
        .iter()
        .flatten()
        .all(|&a| a.is_multiple_of(PAGE) && a >> 21 == gic_block));
    let l3_gic = &raw mut L3_GIC;
    // SAFETY: Entry assembly cleared the bootstrap tables as part of BSS.
    // On this one CPU with interrupts masked, Rust has sole table ownership.
    // Linker-defined ranges bound every mapped image page to one L3 table.
    unsafe {
        entry(l2_device, UART >> 21, l3_uart.addr() as u64 | TABLE);
        entry(l3_uart, 0, UART as u64 | TABLE | AF | PXN | UXN);
        entry(l2_device, gic_block, l3_gic.addr() as u64 | TABLE);
        for address in gic_frames.into_iter().flatten() {
            entry(
                l3_gic,
                (address >> 12) & 511,
                address as u64 | TABLE | AF | PXN | UXN,
            );
        }
        for (index, root) in roots().into_iter().enumerate() {
            let l1 = &raw mut (*root).l1;
            let l2_ram = &raw mut (*root).l2_ram;
            let l3_image = &raw mut (*root).l3_image;
            entry(l1, 0, l2_device.addr() as u64 | TABLE);
            entry(l1, 1, l2_ram.addr() as u64 | TABLE);
            entry(l2_ram, 0, l3_image.addr() as u64 | TABLE);
            for page in (text..end).step_by(PAGE) {
                let protection = if page < ro {
                    READ_ONLY | UXN
                } else if page < rw {
                    READ_ONLY | PXN | UXN
                } else {
                    PXN | UXN
                };
                entry(
                    l3_image,
                    (page - RAM) / PAGE,
                    page as u64 | TABLE | AF | INNER_SHAREABLE | NORMAL_MEMORY | protection,
                );
            }
            if let Some(task) = index.checked_sub(1) {
                if let Some(base) = image.physical(task) {
                    install_user(l3_image, image, base);
                }
            } else {
                frame_reuse::reserve_windows(l2_ram);
            }
        }

        install_cpu_root(supervisor_root());
    }
}

/// Install mappings into a root with blank user leaves.
unsafe fn install_user(table: *mut Table, image: &InitialImage, base: usize) {
    const NOT_GLOBAL: u64 = 1 << 11;
    // SAFETY: The caller exclusively owns this inactive table or is building
    // it with translation disabled. The validated plan confines user entries
    // to the image window plus a single private RW/NX stack above the guard.
    unsafe {
        for (offset, kind) in image.pages.iter().enumerate() {
            let address = APP_MIN + offset * PAGE;
            let permissions = match kind {
                Page::Absent => continue,
                Page::ReadOnly => USER_ACCESS | READ_ONLY | UXN | PXN,
                Page::ReadWrite => USER_ACCESS | UXN | PXN,
                Page::Execute => USER_ACCESS | READ_ONLY | PXN,
            };
            entry(
                table,
                (address - RAM) / PAGE,
                (base + offset * PAGE) as u64
                    | TABLE
                    | AF
                    | INNER_SHAREABLE
                    | NORMAL_MEMORY
                    | NOT_GLOBAL
                    | permissions,
            );
        }
        entry(
            table,
            (STACK.start - RAM) / PAGE,
            (base + STACK_PHYS_OFFSET) as u64
                | TABLE
                | AF
                | INNER_SHAREABLE
                | NORMAL_MEMORY
                | USER_ACCESS
                | NOT_GLOBAL
                | UXN
                | PXN,
        );
    }
}

pub(super) fn supervisor_root() -> u64 {
    // SAFETY: This locates an immutable address, never dereferences the table.
    unsafe { (&raw const SUPERVISOR.l1).addr() as u64 }
}

/// Install the already-built kernel root on an entering bootstrap CPU.
///
/// # Safety
/// Run once per CPU at EL1 with translation off, IRQs masked, and an owned
/// aligned stack mapped identically by this permanent kernel root.
pub(super) unsafe fn install_cpu_root(root: u64) {
    // SAFETY: The caller provides the initialized, exclusively built root.
    unsafe {
        // MAIR[0]=Device-nGnRnE; MAIR[1]=normal write-back, RW allocate.
        // 4 GiB VA, 4 KiB granules, inner-shareable WB walks, TTBR1 disabled.
        const TCR: u64 = 32 | (1 << 8) | (1 << 10) | (3 << 12) | (32 << 16) | (1 << 23) | (2 << 30);
        // Armv8-A EL1 RES1, WXN, data cache, instruction cache, translation.
        const SCTLR: u64 = 0x30d0_0800 | (1 << 19) | (1 << 12) | (1 << 2) | 1;
        asm!(
            "dsb sy",
            "ic iallu",
            "dsb sy",
            "isb",
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {table}",
            "msr ttbr1_el1, xzr",
            "isb",
            "tlbi vmalle1",
            "dsb sy",
            "isb",
            "msr sctlr_el1, {sctlr}",
            "isb",
            mair = in(reg) 0xff00u64,
            tcr = in(reg) TCR,
            table = in(reg) root,
            sctlr = in(reg) SCTLR,
            options(nostack),
        );
    }
}

fn translate<const WRITE: bool, const EL0: bool>(address: usize) -> Option<u64> {
    let par: u64;
    // SAFETY: EL1 permits non-accessing stage-1 translation queries. No
    // guessed virtual address is dereferenced; a fault is only reported in PAR.
    unsafe {
        if EL0 && WRITE {
            asm!("at s1e0w, {addr}", "isb", "mrs {par}, par_el1",
                 addr = in(reg) address, par = out(reg) par, options(nostack));
        } else if EL0 {
            asm!("at s1e0r, {addr}", "isb", "mrs {par}, par_el1",
                 addr = in(reg) address, par = out(reg) par, options(nostack));
        } else if WRITE {
            asm!("at s1e1w, {addr}", "isb", "mrs {par}, par_el1",
                 addr = in(reg) address, par = out(reg) par, options(nostack));
        } else {
            asm!("at s1e1r, {addr}", "isb", "mrs {par}, par_el1",
                 addr = in(reg) address, par = out(reg) par, options(nostack));
        }
    }
    (par & 1 == 0).then_some(par & 0x0000_ffff_ffff_f000)
}

fn mapped<const WRITE: bool, const EL0: bool>(address: usize) -> bool {
    translate::<WRITE, EL0>(address).is_some()
}

pub(super) fn select_task(index: Option<usize>, image: &InitialImage) {
    // A retired or not-yet-published index must not be selected.
    let physical = index.map(|id| image.physical(id).expect("active task frame lease"));
    select_root(index);
    assert!(!mapped::<false, true>(UART));
    if let Some(physical) = physical {
        assert_eq!(
            translate::<false, true>(image.entry),
            Some((physical + (image.entry - APP_MIN) / PAGE * PAGE) as u64)
        );
        assert_eq!(
            translate::<true, true>(STACK.start),
            Some((physical + STACK_PHYS_OFFSET) as u64)
        );
        assert!(!mapped::<true, true>(image.entry));
    } else {
        assert!(!mapped::<false, true>(image.entry) && !mapped::<false, true>(STACK.start));
    }
}

fn select_root(index: Option<usize>) {
    let table = roots()[index.map_or(0, |id| id + 1)];
    // SAFETY: All roots have identical supervisor code/stack mappings at EL1.
    // Only the boot CPU uses task roots, and IRQs are masked at each handoff.
    unsafe { ruzt_hal_aarch64::context::select_ttbr0((&raw const (*table).l1).addr() as u64) };
}

/// Check each user page before copying the bounded bootstrap syscall data.
pub(super) fn user_buffer<const WRITE: bool>(address: u64, bytes: usize) -> Option<usize> {
    let start = usize::try_from(address).ok()?;
    let end = start.checked_add(bytes.checked_sub(1)?)?;
    if start == 0 || !start.is_multiple_of(8) {
        return None;
    }
    let first = start & !(PAGE - 1);
    let last = end & !(PAGE - 1);
    (first..=last)
        .step_by(PAGE)
        .all(mapped::<WRITE, true>)
        .then_some(start)
}

fn check_early_map(image: &InitialImage) {
    let text = (&raw const __text_start).addr();
    let ro = (&raw const __ro_start).addr();
    let rw = (&raw const __rw_start).addr();
    assert!(mapped::<false, false>(text) && !mapped::<true, false>(text));
    assert!(mapped::<false, false>(ro) && !mapped::<true, false>(ro));
    assert!(mapped::<true, false>(rw) && mapped::<true, false>(UART));
    assert!(!mapped::<false, true>(text) && !mapped::<false, true>(rw));
    assert!(!mapped::<false, true>(UART));
    assert!(!mapped::<false, false>(RAM) && !mapped::<false, false>(UART + PAGE));
    assert!(!mapped::<false, true>(image.entry) && !mapped::<false, true>(STACK.start));
    assert!(!mapped::<false, true>(STACK.start - PAGE));
}

fn discover_platform() -> super::fdt::Platform {
    let image_start = (&raw const __text_start).addr();
    let image_end = (&raw const __image_end).addr();
    assert_eq!(image_start, RAM + 0x10_0000);
    // SAFETY: QEMU's direct virt ELF boot places the FDT in reset RAM.
    // The linker reserves all RAM before this EL1 artifact, and the fixture
    // requires at least 128 MiB. The parser bounds every read by this window.
    let fdt = unsafe { core::slice::from_raw_parts(RAM as *const u8, image_start - RAM) };
    let platform = super::fdt::discover(fdt).expect("invalid or unsupported QEMU virt FDT");
    assert_eq!(platform.ram.start, RAM as u64);
    assert!(platform.ram.end >= image_end as u64);
    assert_eq!(platform.uart.start, UART as u64);
    assert!(platform.uart.end >= (UART + PAGE) as u64);
    platform
}

pub(super) fn boot_entry() -> ! {
    init_uart();
    let _ = writeln!(Serial, "ruzt-aarch64: entered EL1 on QEMU virt");
    let platform = discover_platform();
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: FDT RAM {:#x}..{:#x}, GICv3 redistributor at {:#x}, virtual timer INTID {}",
        platform.ram.start, platform.ram.end, platform.gicr.start, platform.virtual_timer_intid,
    );
    let mut image = InitialImage::stage(&platform).expect("invalid initial AArch64 ELF");
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: staged separate native ELF at {:#x}",
        image.entry
    );
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: allocated task frames {:#x} and {:#x} outside {} FDT reservations",
        image.physical(0).expect("first task allocation"),
        image.physical(1).expect("second task allocation"),
        platform.reserved.as_slice().len(),
    );
    enable_identity_map(&platform, &image);
    let sctlr: u64;
    // SAFETY: This is an EL1 status read after installing TTBR0_EL1.
    unsafe { asm!("mrs {sctlr}, sctlr_el1", sctlr = out(reg) sctlr, options(nomem, nostack)) };
    assert_eq!(sctlr & ((1 << 19) | 1), (1 << 19) | 1);
    check_early_map(&image);
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: EL1 MMU active with Device PL011 and W^X image pages"
    );
    // SAFETY: VBAR_EL1 points to the identity-mapped table. Slot 4 consumes
    // this immediate specifically and resumes at the following instruction.
    unsafe { asm!("brk #0x525a", options(nostack)) };
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: synchronous exception returned to EL1"
    );
    super::boot_irq::verify_timer(&platform);
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: GICv3 delivered and rearmed the virtual timer twice"
    );
    super::boot_context::verify_two_stacks();
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: two EL1 stacks resumed both continuations"
    );
    super::boot_user::verify_el0(&image);
    super::boot_user::verify_preemption(&image);
    super::boot_user::verify_wait_lifecycle(&image);
    frame_reuse::verify(&mut image);
    if super::boot_smp::verify_secondary(&platform) {
        let _ = writeln!(
            Serial,
            "ruzt-aarch64: PSCI secondary online, exchanged GICv3 IPIs and powered off"
        );
    } else {
        let _ = writeln!(Serial, "ruzt-aarch64: one CPU, secondary bring-up skipped");
    }
    let _ = writeln!(Serial, "ruzt-aarch64: bootstrap complete");
    // SAFETY: QEMU virt (nonsecure, virtualization=off) offers the PSCI
    // HVC conduit to its EL1 guest. SYSTEM_OFF takes no pointer arguments.
    unsafe { asm!("hvc #0", inout("x0") 0x8400_0008u64 => _, options(nostack)) };
    halt()
}

#[unsafe(no_mangle)]
extern "C" fn unexpected_exception(syndrome: u64, pc: u64, address: u64) -> ! {
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: unexpected exception ESR={syndrome:#x} ELR={pc:#x} FAR={address:#x}"
    );
    halt()
}

pub(super) fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = writeln!(Serial, "ruzt-aarch64: {info}");
    halt()
}

fn halt() -> ! {
    loop {
        // SAFETY: WFE waits without re-enabling interrupts.
        unsafe { asm!("wfe", options(nomem, nostack)) };
    }
}
