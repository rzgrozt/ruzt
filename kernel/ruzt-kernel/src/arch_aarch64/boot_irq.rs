//! Single-CPU GICv3 bring-up and architectural virtual timer. These helpers
//! do not route SPIs, enable user interrupts, or implement scheduler policy.
use super::fdt::Platform;
use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering};

const WAKER: usize = 0x14;
pub const SGI_FRAME: usize = 0x1_0000;
const GICR_CTLR: usize = 0;
const GICR_TYPER: usize = 8;
const IGROUPR0: usize = 0x80;
const ISENABLER0: usize = 0x100;
const ICENABLER0: usize = 0x180;
const ICPENDR0: usize = 0x280;
const ICACTIVER0: usize = 0x380;
const IPRIORITYR0: usize = 0x400;
const ICFGR1: usize = 0xc04;

static EXPECTED: AtomicU32 = AtomicU32::new(u32::MAX);
static DELIVERY_COUNT: AtomicU32 = AtomicU32::new(0);

const GICR_STRIDE: usize = 0x2_0000;
const GICR_VLPIS: u64 = 1 << 1;
const GICR_LAST: u64 = 1 << 4;

pub(super) fn frames(platform: &Platform) -> [Option<usize>; 5] {
    let gicd = usize::try_from(platform.gicd.start).expect("GICD address");
    let gicr = usize::try_from(platform.gicr.start).expect("GICR address");
    assert!(gicd.checked_add(4096).expect("GICD frame end") as u64 <= platform.gicd.end);
    let mut frames = [None; 5];
    frames[0] = Some(gicd);
    for index in 0..platform.cpus.iter().flatten().count() {
        let rd = gicr
            .checked_add(index * GICR_STRIDE)
            .expect("redistributor address");
        let sgi = rd.checked_add(SGI_FRAME).expect("SGI frame");
        assert!(sgi.checked_add(4096).expect("SGI frame end") as u64 <= platform.gicr.end);
        frames[2 * index + 1] = Some(rd);
        frames[2 * index + 2] = Some(sgi);
    }
    frames
}

pub(super) fn cpu_affinity() -> u64 {
    let mpidr: u64;
    // SAFETY: Read this CPU's affinity, not another CPU's register state.
    unsafe { asm!("mrs {id}, mpidr_el1", id = out(reg) mpidr, options(nomem, nostack)) };
    mpidr & 0x0000_00ff_00ff_ffff
}

fn local_frames(platform: &Platform) -> (DevicePage, DevicePage) {
    let affinity = cpu_affinity();
    let format = ((affinity >> 8) & 0xff00_0000) | (affinity & 0x00ff_ffff);
    let frames = frames(platform);
    for pair in frames[1..].chunks_exact(2) {
        let [Some(rd), Some(sgi)] = pair else {
            break;
        };
        let rd = DevicePage(*rd);
        let typer = rd.read64(GICR_TYPER);
        assert_eq!(
            typer & GICR_VLPIS,
            0,
            "unsupported virtual LPI redistributor stride"
        );
        if typer >> 32 == format {
            return (rd, DevicePage(*sgi));
        }
        if typer & GICR_LAST != 0 {
            break;
        }
    }
    panic!("missing GICv3 redistributor for affinity {affinity:#x}");
}

struct DevicePage(usize);
impl DevicePage {
    fn read(&self, offset: usize) -> u32 {
        assert!(offset <= 4092 && offset.is_multiple_of(4));
        // SAFETY: The private handle is created only after its 4 KiB Device
        // mapping is installed, and every register offset is bounded.
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u32) }
    }
    fn read64(&self, offset: usize) -> u64 {
        assert!(offset <= 4088 && offset.is_multiple_of(8));
        // SAFETY: Same mapped Device page as read(), with aligned width.
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u64) }
    }
    fn write(&self, offset: usize, value: u32) {
        assert!(offset <= 4092 && offset.is_multiple_of(4));
        // SAFETY: The bootstrap controls this Device page and the offset is
        // an aligned in-page register specified by the GICv3 interface.
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u32, value) }
    }

    fn wait_clear(&self, offset: usize, bits: u32) {
        let limit = counter().saturating_add(frequency() / 5);
        while self.read(offset) & bits != 0 {
            assert!(counter() < limit, "GIC pending state did not clear");
            core::hint::spin_loop();
        }
    }
}

pub(super) fn frequency() -> u64 {
    let hz: u64;
    // SAFETY: read-only access to the architectural timer's frequency.
    unsafe { asm!("mrs {hz}, cntfrq_el0", hz = out(reg) hz, options(nomem, nostack)) };
    assert!(hz >= 1000);
    hz
}

pub(super) fn counter() -> u64 {
    let ticks: u64;
    // SAFETY: Read the architectural virtual counter at EL1.
    unsafe {
        asm!("isb", "mrs {ticks}, cntvct_el0", ticks = out(reg) ticks, options(nomem, nostack))
    };
    ticks
}

pub(super) fn set_timer(deadline: u64) {
    // SAFETY: The virtual timer is owned exclusively by this bootstrap.
    unsafe {
        asm!(
            "msr cntv_cval_el0, {deadline}", "msr cntv_ctl_el0, {enabled}", "isb",
            deadline = in(reg) deadline, enabled = in(reg) 1u64, options(nostack)
        );
    }
}

pub(super) fn disable_timer() {
    // SAFETY: Disarm the owned virtual timer before deactivating its level IRQ.
    unsafe { asm!("msr cntv_ctl_el0, xzr", "isb", options(nostack)) };
}

fn setup(platform: &Platform) {
    let intid = platform.virtual_timer_intid;
    assert!((16..32).contains(&intid));
    let d = DevicePage(frames(platform)[0].expect("GICv3 distributor"));
    disable_timer();
    let ctl = d.read(0) & !(0b11 | (1 << 31));
    d.write(0, ctl);
    d.wait_clear(0, 1 << 31);
    let are = ctl | (1 << 4);
    d.write(0, are);
    d.wait_clear(0, 1 << 31);
    assert_ne!(d.read(0) & (1 << 4), 0);
    // DS=1 uses the single-security-state view. Otherwise EL1 sees the
    // nonsecure view: its Group 1 enable is bit zero.
    let enable_group1 = if ctl & (1 << 6) != 0 { 1 << 1 } else { 1 };
    d.write(0, are | enable_group1);
    d.wait_clear(0, 1 << 31);

    EXPECTED.store(intid, Ordering::Relaxed);
    enable_local(platform, intid);
}

pub(super) fn enable_local(platform: &Platform, intid: u32) {
    assert!(intid < 32);
    let mask = 1u32 << intid;
    let (r, s) = local_frames(platform);
    let wake = r.read(WAKER) & !(1 << 1);
    r.write(WAKER, wake);
    r.wait_clear(WAKER, 1 << 2);
    s.write(ICENABLER0, mask);
    r.wait_clear(GICR_CTLR, 1 << 3);
    s.write(ICPENDR0, mask);
    s.write(ICACTIVER0, mask);
    s.write(IGROUPR0, s.read(IGROUPR0) | mask);
    if intid >= 16 {
        s.write(ICFGR1, s.read(ICFGR1) & !(2 << (2 * (intid - 16))));
    }
    let priority = IPRIORITYR0 + intid as usize / 4 * 4;
    let shift = (intid % 4) * 8;
    s.write(
        priority,
        (s.read(priority) & !(0xff << shift)) | (0xa0 << shift),
    );
    s.write(ISENABLER0, mask);

    let sre: u64;
    // SAFETY: Nonsecure EL1 owns the GIC CPU interface in the QEMU fixture.
    unsafe {
        asm!(
            "dsb sy",
            "mrs {sre}, icc_sre_el1",
            "orr {sre}, {sre}, #1",
            "msr icc_sre_el1, {sre}",
            "isb",
            "mrs {sre}, icc_sre_el1",
            sre = out(reg) sre,
            options(nostack),
        );
    }
    assert_ne!(sre & 1, 0);
    // SAFETY: Use combined priority-drop/deactivation and enable Group 1.
    unsafe {
        asm!(
            "mrs {ctl}, icc_ctlr_el1",
            "bic {ctl}, {ctl}, #2",
            "msr icc_ctlr_el1, {ctl}",
            "msr icc_pmr_el1, {pmr}",
            "msr icc_bpr1_el1, xzr",
            "msr icc_igrpen1_el1, {enable}",
            "isb",
            ctl = out(reg) _, pmr = in(reg) 0xffu64, enable = in(reg) 1u64,
            options(nostack),
        );
    }
}

fn acknowledge() -> Option<(u64, u32)> {
    let ack: u64;
    // SAFETY: This executes only from a masked EL1 IRQ vector; use IAR1
    // for the same interrupt group that this interface enabled.
    unsafe { asm!("mrs {ack}, icc_iar1_el1", ack = out(reg) ack, options(nostack)) };
    let intid = (ack & 0xff_ffff) as u32;
    (!(1020..=1023).contains(&intid)).then_some((ack, intid))
}

fn eoi(ack: u64) {
    // SAFETY: Complete the acknowledged IRQ on this CPU after servicing it.
    unsafe {
        asm!("dsb sy", "msr icc_eoir1_el1, {ack}", "isb", ack = in(reg) ack, options(nostack))
    };
}

fn finish_timer(ack: u64, intid: u32) {
    assert_eq!(
        intid,
        EXPECTED.load(Ordering::Relaxed),
        "unexpected GIC INTID"
    );
    disable_timer();
    DELIVERY_COUNT.fetch_add(1, Ordering::Release);
    eoi(ack);
}

pub(super) fn finish_timer_irq() -> bool {
    let Some((ack, intid)) = acknowledge() else {
        return false;
    };
    finish_timer(ack, intid);
    true
}

#[unsafe(no_mangle)]
extern "C" fn service_irq() {
    if let Some((ack, intid)) = acknowledge() {
        if matches!(
            intid,
            super::boot_smp::REQUEST_SGI | super::boot_smp::RESPONSE_SGI
        ) {
            eoi(ack);
            super::boot_smp::on_sgi(intid);
        } else {
            finish_timer(ack, intid);
        }
    }
}

pub(super) fn send_sgi(affinity: u64, intid: u32) {
    let aff0 = affinity & 0xff;
    assert!(intid < 16 && aff0 < 16 && affinity & !0x0000_00ff_00ff_ffff == 0);
    let command = ((affinity & 0x0000_00ff_0000_0000) << 16)
        | ((affinity & 0x00ff_0000) << 16)
        | ((affinity & 0x0000_ff00) << 8)
        | (u64::from(intid) << 24)
        | (1u64 << aff0);
    // SAFETY: The calling CPU owns the enabled GICv3 system interface. The
    // registered affinity and architectural software interrupt ID are bounded.
    unsafe {
        asm!("dsb ishst", "msr icc_sgi1r_el1, {cmd}", "isb", cmd = in(reg) command,
                 options(nostack))
    };
}

pub(super) fn monotonic_ns() -> u64 {
    let now = u128::from(counter()) * 1_000_000_000 / u128::from(frequency());
    u64::try_from(now).unwrap_or(u64::MAX)
}

pub(super) fn native_deadline_ticks(nanoseconds: u64) -> Option<u64> {
    // Round *up* so the first IRQ cannot precede the requested deadline.
    let ticks = (u128::from(nanoseconds) * u128::from(frequency())).div_ceil(1_000_000_000);
    u64::try_from(ticks).ok()
}

pub(super) fn arm_user_slice() {
    let deadline = counter()
        .checked_add(frequency() / 250)
        .expect("counter overflow");
    set_timer(deadline);
}

pub(super) fn verify_timer(platform: &Platform) {
    setup(platform);
    let hz = frequency();
    for count in 1..=2 {
        let deadline = counter().checked_add(hz / 250).expect("counter overflow");
        set_timer(deadline);
        // SAFETY: The IRQ vector, per-CPU GIC interface, and timer are ready.
        // FIQ, SError and debug interrupts remain masked.
        unsafe { asm!("msr daifclr, #2", "isb", options(nostack)) };
        while DELIVERY_COUNT.load(Ordering::Acquire) < count {
            assert!(
                counter() <= deadline.saturating_add(hz / 2),
                "virtual timer did not reach EL1"
            );
            core::hint::spin_loop();
        }
        // SAFETY: Mask IRQs before rearming the private bootstrap timer.
        unsafe { asm!("msr daifset, #2", options(nostack)) };
        assert!(counter() >= deadline);
        assert_eq!(DELIVERY_COUNT.load(Ordering::Acquire), count);
    }
}
