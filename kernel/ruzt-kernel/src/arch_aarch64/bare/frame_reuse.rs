//! Bounded retire/scrub/recycle lifecycle on the sole boot CPU. The secondary
//! has not been started, and no remote CPU can retain these ASID-0 translations.
use super::{
    entry, install_user, mapped, roots, select_root, Serial, Table, AF, INNER_SHAREABLE,
    NORMAL_MEMORY, PAGE, PXN, RAM, READ_ONLY, TABLE, UXN,
};
use crate::aarch64::{
    boot_image::{
        FrameLease, InitialImage, APP_MIN, LEASE_BYTES, LEASE_PAGES, STACK, STAGED_AT, STAGED_BYTES,
    },
    boot_user,
};
use core::{arch::asm, fmt::Write};
use ruzt_abi::ErrorCode;

const SCRATCH: usize = STAGED_AT + STAGED_BYTES;
const STAGED_PAGES: usize = STAGED_BYTES / PAGE;
const RETIRED: usize = 0;
const FRESH: usize = 2;
const NORMAL_NX: u64 = TABLE | AF | INNER_SHAREABLE | NORMAL_MEMORY | PXN | UXN;
const _: () = assert!(RAM >> 30 == STAGED_AT >> 30);
const _: () = assert!(STAGED_AT.is_multiple_of(0x20_0000) && STAGED_PAGES + LEASE_PAGES <= 512);

static mut L3_REUSE: Table = Table([0; 512]);

/// # Safety
/// The caller owns this supervisor-only root with translation disabled and
/// must not reuse its reserved L2 index for another mapping.
pub(super) unsafe fn reserve_windows(l2_ram: *mut Table) {
    // SAFETY: The BSS initialized the additional L3 table with invalid entries.
    unsafe {
        entry(
            l2_ram,
            (STAGED_AT - RAM) >> 21,
            (&raw mut L3_REUSE).addr() as u64 | TABLE,
        )
    };
}

/// Run operations through temporary kernel-only normal-memory aliases. No
/// user or secondary can run here; clear both aliases before returning any
/// result, including a validation error.
fn with_windows<T>(
    lease: &FrameLease,
    include_staged: bool,
    use_windows: impl FnOnce(&mut [u8], &[u8]) -> T,
) -> T {
    select_root(None);
    assert!(!mapped::<false, false>(SCRATCH));
    assert!(!mapped::<false, false>(STAGED_AT));
    let table = &raw mut L3_REUSE;
    // SAFETY: Only the supervisor root references this window table. It is
    // blank on entry; the lease came from FDT RAM disjoint from the staged
    // ELF handoff, and nothing else owns an alias of the retired lease.
    unsafe {
        for index in 0..LEASE_PAGES {
            entry(
                table,
                STAGED_PAGES + index,
                (lease.base() + index * PAGE) as u64 | NORMAL_NX,
            );
        }
        if include_staged {
            for index in 0..STAGED_PAGES {
                entry(
                    table,
                    index,
                    (STAGED_AT + index * PAGE) as u64 | NORMAL_NX | READ_ONLY,
                );
            }
        }
    }
    select_root(None);
    assert!(mapped::<true, false>(SCRATCH) && !mapped::<false, true>(SCRATCH));
    assert!(!mapped::<false, false>(SCRATCH + LEASE_BYTES));
    let value = {
        // SAFETY: Every scratch page is mapped exclusively RW/NX under the
        // current EL1 root. The optional staged alias is read-only and
        // disjoint. The borrowed slices end before removing the leaves.
        let bytes = unsafe { core::slice::from_raw_parts_mut(SCRATCH as *mut u8, LEASE_BYTES) };
        let staged = if include_staged {
            assert!(mapped::<false, false>(STAGED_AT));
            assert!(!mapped::<true, false>(STAGED_AT) && !mapped::<false, true>(STAGED_AT));
            // SAFETY: The preceding loop fully mapped this validated window.
            unsafe { core::slice::from_raw_parts(STAGED_AT as *const u8, STAGED_BYTES) }
        } else {
            &[]
        };
        use_windows(bytes, staged)
    };
    // SAFETY: Sole ownership as above; no slice into this window remains.
    unsafe {
        for index in 0..STAGED_PAGES + LEASE_PAGES {
            entry(table, index, 0);
        }
    }
    select_root(None);
    assert!(!mapped::<false, false>(SCRATCH) && !mapped::<false, false>(STAGED_AT));
    value
}

// Only the completed supervisor scrub can produce this affine state.
struct ScrubbedLease(FrameLease);

#[derive(Default)]
struct RecycleSlot(Option<ScrubbedLease>);
impl RecycleSlot {
    fn release(&mut self, scrubbed: ScrubbedLease) {
        assert!(self.0.is_none());
        self.0 = Some(scrubbed);
    }

    fn allocate(&mut self) -> FrameLease {
        self.0.take().expect("scrubbed lease available").0
    }
}

struct DetachedLease(FrameLease);

fn retire(image: &mut InitialImage) -> DetachedLease {
    assert!(image.physical(RETIRED).is_some());
    select_root(None);
    let root = roots()[RETIRED + 1];
    // SAFETY: RETIRED cannot run (its context and grants were destroyed), is
    // not the active TTBR0, and has never been installed by another CPU.
    unsafe {
        let table = &raw mut (*root).l3_image;
        for address in (APP_MIN..STACK.end).step_by(PAGE) {
            entry(table, (address - RAM) / PAGE, 0);
        }
    }
    // Read only architectural translation status in the old root at EL1,
    // never run the old EL0 context. Both handoffs flush old local walks.
    select_root(Some(RETIRED));
    for address in (APP_MIN..STACK.end).step_by(PAGE) {
        assert!(!mapped::<false, true>(address));
        assert!(!mapped::<false, false>(address));
    }
    select_root(None);
    DetachedLease(image.retire(RETIRED))
}

fn scrub(image: &InitialImage, DetachedLease(lease): DetachedLease) -> ScrubbedLease {
    with_windows(&lease, false, |bytes, _| {
        // This is test-owned state, intentionally dirtied by the retiring
        // probe. It must actually have been written before the scrub.
        // The marker must be in the retired task's writable image, not a
        // matching constant among the staged executable bytes or stack.
        for (page, permission) in image.pages.iter().enumerate() {
            if *permission == super::Page::ReadWrite
                && bytes[page * PAGE..][..PAGE]
                    .chunks_exact(8)
                    .any(|word| word == boot_user::REUSE_MARKER.to_le_bytes())
            {
                bytes.fill(0);
                assert!(bytes.iter().all(|&value| value == 0));
                return;
            }
        }
        panic!("retired fixture did not leave its expected data marker");
    });
    ScrubbedLease(lease)
}

fn load_replacement(image: &mut InitialImage, lease: FrameLease) -> Result<(), ErrorCode> {
    with_windows(&lease, true, |bytes, staged| {
        // No zero fill happens in the ELF copy. Every byte is clean on
        // allocation, including unused page tails and the previous stack.
        assert!(bytes.iter().all(|&byte| byte == 0));
        image.reload(staged, bytes)?;
        publish_instruction_bytes();
        Ok(())
    })?;
    assert!(image.physical(FRESH).is_none());
    let fresh = roots()[FRESH + 1];
    // SAFETY: FRESH has never been published or used for EL0. Its user
    // leaves are still blank. The lease was staged via temporary EL1 aliases
    // which are gone before any user translations are installed.
    unsafe { install_user(&raw mut (*fresh).l3_image, image, lease.base()) };
    image.publish(FRESH, lease);
    Ok(())
}

fn publish_instruction_bytes() {
    let ctr: u64;
    // SAFETY: EL1 maintenance of the freshly written, mapped scratch region.
    // It is disjoint from executable kernel bytes and no peer CPU is online.
    unsafe {
        asm!("mrs {ctr}, ctr_el0", ctr = out(reg) ctr, options(nomem, nostack));
        let line_size = 4usize << ((ctr >> 16) & 0xf);
        assert!(line_size <= PAGE);
        for address in (SCRATCH..SCRATCH + LEASE_BYTES).step_by(line_size) {
            asm!("dc cvau, {addr}", addr = in(reg) address, options(nostack));
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));
    }
}

pub(super) fn verify(image: &mut InitialImage) {
    boot_user::retire_reuse_probe(image, RETIRED);
    let old_base = image.physical(RETIRED).expect("original physical lease");
    let mut pool = RecycleSlot::default();
    let detached = retire(image);
    pool.release(scrub(image, detached));
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: retired ELF root detached and scrubbed before frame release"
    );

    let lease = pool.allocate();
    assert_eq!(lease.base(), old_base);
    assert!(pool.0.is_none(), "lease must not be available twice");
    load_replacement(image, lease).expect("reloading verified native ELF");
    assert_eq!(image.physical(FRESH), Some(old_base));
    assert_eq!(image.physical(RETIRED), None);
    boot_user::verify_reused_probe(image, FRESH);
    let _ = writeln!(
        Serial,
        "ruzt-aarch64: fresh ELF reused retired frames with clean data and fresh grants"
    );
}
