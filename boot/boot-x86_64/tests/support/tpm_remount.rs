use super::*;

#[test]
#[ignore = "requires swtpm and tpm2-tools (private simulator only)"]
fn test_tpm_remount_reauthenticates_and_reads_back_ambiguous_success() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = Fixture::new(temp.path());
    let image = temp.path().join("disposable-tpm-live-reopen.img");
    let unlock = sealed::provision(&image);
    let initial = sealed::take_fixture_anchor(&image);
    fs::write(
        temp.path().join("fixture-header.hex"),
        sealed::hex(&sealed::fixture_header(&image)),
    )
    .unwrap();
    let boot = build_image(
        temp.path(),
        "qemu-rootsrv-test,qemu-tpm-test,unlock-memory",
        Services::TpmRemountVolumeConsole,
    );
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        image.display()
    );
    let ctrl = format!("socket,id=tpmsock,path={}", fixture.control.display());
    let devices = [
        "-machine",
        "q35",
        "-m",
        "512",
        "-cpu",
        "max",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-drive",
        &drive,
        "-device",
        "virtio-blk-pci,drive=native,addr=5,disable-legacy=on,iommu_platform=on",
        "-chardev",
        &ctrl,
        "-tpmdev",
        "emulator,id=tpm0,chardev=tpmsock",
        "-device",
        "tpm-tis,tpmdev=tpm0",
    ];
    let observed = {
        let _tpm = fixture.start(false);
        let log = temp.path().join("enrollment.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            "TPM fixture: GetRandom and measured initrd PCR9 verified",
            Instant::now() + BOOT_TIMEOUT,
        );
        measurements(&serial, false)
    };
    let policy = Policy {
        observed,
        preflight_events: None,
    };
    fixture.enroll(&policy, &initial, Some(&unlock[80..112]));
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("remount.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let marker =
            "rootsrv: fresh authorization saved independent sealed version 4 in the same boot";
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        let current = measurements(&serial, false);
        assert_eq!(current.initrd, policy.observed.initrd);
        assert_eq!(current.values, policy.observed.values);
        assert_markers(&serial,&[
            "unlockd process created, entering user mode...",
            "user process unlockd terminated: exit status 0",
            "rootsrv: TPM-backed anchor authorized a fresh filesrv root",
            "filesrv: TPM-backed replacement durable before client ACK; exiting the old session",
            "rootsrv: client saw no success after the TPM durably committed the edit",
            "rootsrv: reaped old block driver and established a fresh session without replay",
            "rootsrv: retired sealed broker reaped; requiring fresh authorization",
            "unlockd process created, entering user mode...",
            "user process unlockd terminated: exit status 0",
            "rootsrv: old grant refused; canonical TPM version 3 verified without replay or reboot",
            marker,
        ]);
        assert_eq!(serial.matches("Ruzt booting...").count(), 1);
        assert_eq!(serial.matches("unlockd process created").count(), 2);
        assert_eq!(serial.matches("trustd process created").count(), 2);
        assert!(!serial.contains("mounted unencrypted"));
        monitor(&mut guest.child, "sendkey spc");
        wait_for_serial(
            &mut guest.child,
            &log,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
    }
    let anchor = fixture.commitment(&policy);
    sealed::verify_tpm_remount(&image, &unlock, &anchor);
}
