//! A bounded fail-closed platform random source. No timer, clock or PRNG fallback.

use core::arch::x86_64::{__cpuid, _rdrand64_step};
use ruzt_abi::ErrorCode;
use zeroize::Zeroizing;

/// Intel DRNG Software Implementation Guide: check CPUID/RDRAND then retry
/// transient CF=0 for up to ten attempts per word. TCG exposes only the source
/// its host has provisioned; a malicious hypervisor is outside this interface's trust.
pub(super) fn fill(out: &mut [u8]) -> Result<(), ErrorCode> {
    const RDRAND: u32 = 1 << 30;
    if __cpuid(0).eax < 1 || __cpuid(1).ecx & RDRAND == 0 {
        return Err(ErrorCode::NotImplemented);
    }
    fill_from(out, |word| {
        // SAFETY: The running CPU reports RDRAND support; word is fully writable.
        unsafe { _rdrand64_step(word) == 1 }
    })
}

fn fill_from(out: &mut [u8], mut sample: impl FnMut(&mut u64) -> bool) -> Result<(), ErrorCode> {
    // Callers copy only after the entire request succeeds.
    let mut word = Zeroizing::new(0u64);
    for chunk in out.chunks_mut(8) {
        let mut available = false;
        for _ in 0..10 {
            if sample(&mut word) {
                available = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !available {
            return Err(ErrorCode::WouldBlock);
        }
        let bytes = Zeroizing::new(word.to_le_bytes());
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_failure_then_exhaustion_is_bounded() {
        let mut buf = [0u8; 9];
        let mut calls = 0;
        assert_eq!(
            fill_from(&mut buf, |word| {
                calls += 1;
                *word = 7;
                calls == 10
            }),
            Err(ErrorCode::WouldBlock)
        );
        assert_eq!(calls, 20);
        assert_eq!(buf[8], 0);
    }

    #[test]
    fn remainder_uses_only_needed_bytes() {
        let mut buf = [0u8; 9];
        let mut calls = 0;
        assert_eq!(
            fill_from(&mut buf, |word| {
                calls += 1;
                *word = u64::MAX;
                true
            }),
            Ok(())
        );
        assert_eq!(calls, 2);
        assert_eq!(buf, [255; 9]);
    }
}
