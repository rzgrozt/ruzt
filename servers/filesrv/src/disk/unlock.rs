//! Private normal unlock scratch. No global user heap enlargement and no
//! shared device/IPC mapping ever contains Argon2 block state.
use core::{
    mem::{align_of, size_of},
    slice,
};
use ruzt_abi::{ErrorCode, PROCESS_ADDRESS_SPACE};
use ruzt_seal::{Header, MasterKey, NormalKey, ScratchBlock, VolumeId, KDF_BLOCKS};

const BASE: u64 = 0x0000_1000_0000_0000;
const PAGE: usize = 4096;
const BATCH: usize = 64;
const PAGES: usize = KDF_BLOCKS * size_of::<ScratchBlock>() / PAGE;
const _: () = assert!(
    size_of::<ScratchBlock>() == 1024
        && BASE.is_multiple_of(align_of::<ScratchBlock>() as u64)
        && PAGES.is_multiple_of(BATCH)
);

struct Scratch {
    pages: usize,
}
impl Scratch {
    fn allocate() -> Result<Self, ErrorCode> {
        let mut region = Self { pages: 0 };
        while region.pages < PAGES {
            ruzt_ipc::map_anonymous(
                PROCESS_ADDRESS_SPACE,
                BASE + (region.pages * PAGE) as u64,
                BATCH,
                true,
            )?;
            region.pages += BATCH;
        }
        Ok(region)
    }
    #[allow(
        unsafe_code,
        reason = "map exclusively owned, zero-initialized anonymous scratch"
    )]
    fn blocks(&mut self) -> &mut [ScratchBlock] {
        assert_eq!(self.pages, PAGES);
        // SAFETY: Every page in this contiguous, aligned range is a new
        // private read/write mapping. ScratchBlock contains only integer
        // words, and all zero bits are a valid initialized value. The unique
        // borrow ties the slice to this exclusive mapping until unmap.
        unsafe { slice::from_raw_parts_mut(BASE as *mut ScratchBlock, KDF_BLOCKS) }
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // Includes short allocations: all successful batches unwind before
        // KeyDerive even borrows any memory.
        while self.pages != 0 {
            self.pages -= BATCH;
            if ruzt_ipc::unmap_anonymous(
                PROCESS_ADDRESS_SPACE,
                BASE + (self.pages * PAGE) as u64,
                BATCH,
            )
            .is_err()
            {
                // Do not keep a service alive after uncertain memory teardown.
                ruzt_runtime::syscall::exit(36);
            }
        }
    }
}

pub(super) fn normal(
    header: &Header,
    expected: VolumeId,
    passphrase: &[u8],
    platform_secret: &[u8; 32],
) -> Result<MasterKey, ErrorCode> {
    if passphrase.is_empty() || passphrase.len() > 1024 {
        return Err(ErrorCode::BadMessage);
    }
    let mut scratch = Scratch::allocate()?;
    let normal = NormalKey::derive(expected, passphrase, platform_secret, scratch.blocks())
        .map_err(|_| ErrorCode::BadMessage)?;
    // Derive has already zeroized all scratch blocks. Unmap before mounting,
    // before granting native authority, and before device I/O may block.
    drop(scratch);
    header
        .unlock_normal(&normal)
        .map_err(|_| ErrorCode::CapRightsViolation)
}
