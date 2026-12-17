//! Same measured Secure Boot guest, strict detached enrollment and genuine
//! swtpm. No test-only trustd/unlockd provisioning or cached master.
use super::*;

#[test]
#[ignore = "requires private swtpm, tpm2-tools, OpenSSL and the signed OVMF tools"]
fn test_strict_signed_mount_reenters_after_durable_tpm_ack_loss() {
    run(true, SignedMode::StrictReentry);
}

pub(super) fn verify(
    fixture: &Fixture,
    policy: &Policy,
    image: &Path,
    unlock: &[u8; 112],
    public_block: &[u8; detached_enrollment::BLOCK_BYTES],
    launch: impl Fn(&Path) -> Guest,
) {
    {
        let _tpm = fixture.start(false);
        let log = fixture.directory.join("strict-same-boot-reentry.log");
        let mut guest = launch(&log);
        let marker =
            "rootsrv: fresh authorization saved independent sealed version 4 in the same boot";
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        let observed = measurements(&serial, true);
        assert_eq!(observed.initrd, policy.observed.initrd);
        assert_eq!(observed.values, policy.observed.values);
        assert_markers(&serial,&[
            "Ruzt: admitted authenticated EFI capsule",
            "unlockd process created, entering user mode...",
            "user process unlockd terminated: exit status 0",
            "trustd process created, entering user mode...",
            "rootsrv: verified enrollment and active TPM commitment authorized sealed filesrv",
            "filesrv: TPM-backed replacement durable before client ACK; exiting the old session",
            "rootsrv: client saw no success after the TPM durably committed the edit",
            "rootsrv: reaped old block driver and established a fresh session without replay",
            "rootsrv: strict sealed session retired; requiring renewed enrollment and credential",
            "unlockd process created, entering user mode...",
            "user process unlockd terminated: exit status 0",
            "trustd process created, entering user mode...",
            "rootsrv: strict reentry pinned current TPM generation 8",
            "rootsrv: old filesystem root capability rejected after strict reentry",
            "rootsrv: old grant refused; canonical TPM version 3 verified without replay or reboot",
            marker,
        ]);
        assert_eq!(serial.matches("Ruzt booting...").count(), 1);
        for service in ["unlockd", "trustd", "filesrv"] {
            assert_eq!(
                serial
                    .matches(&format!("{service} process created, entering user mode..."))
                    .count(),
                2
            );
        }
        assert!(!serial.contains("mounted unencrypted"));
        assert!(!serial.contains("volatile native filesystem ready"));
        monitor(&mut guest.child, "sendkey spc");
        wait_for_serial(
            &mut guest.child,
            &log,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
    }
    let root = fixture.commitment(policy);
    sealed::verify_tpm_remount(image, unlock, &root);
    assert_eq!(
        &detached_enrollment::get(image, sealed::PHYSICAL_BLOCKS),
        public_block
    );
}
