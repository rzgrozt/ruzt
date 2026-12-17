use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[path = "support/sealed.rs"]
mod sealed;
#[path = "support/secure_ovmf.rs"]
mod secure_ovmf;
#[path = "support/tpm_volume.rs"]
mod tpm_volume;

#[path = "support/ivshmem.rs"]
#[cfg(target_os = "linux")]
mod ivshmem;

#[path = "support/ppm.rs"]
mod ppm;

// Firmware boot under TCG is sensitive to several guests competing on a
// small CI runner. Keep independent image builds parallel.
static QEMU_SLOT: Mutex<()> = Mutex::new(());
// When the local runner provides one fresh cache for the suite, serialize
// build plus archive creation. The next feature build can replace the ELF
// only after this guest's separate boot image already contains its bytes.
static IMAGE_BUILD_SLOT: Mutex<()> = Mutex::new(());

const BOOT_TIMEOUT: Duration = Duration::from_secs(90);
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);
const GUEST_TIMEOUT: Duration =
    Duration::from_secs(BOOT_TIMEOUT.as_secs() + ACTION_TIMEOUT.as_secs() + 5);

fn qemu_slot() -> MutexGuard<'static, ()> {
    QEMU_SLOT.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn test_kernel_boots_and_schedules_blocking_ipc() {
    let temp = tempfile::tempdir().expect("Failed to create boot test directory");
    let disk_image = build_image(temp.path(), "qemu-smoke-test", Services::None);
    let serial = run_smoke_test(&disk_image, &["-machine", "pc,acpi=off"]);
    assert_markers(
        &serial,
        &[
            "Ruzt booting...",
            "EXCEPTION: BREAKPOINT",
            "Breakpoint returned cleanly.",
            "8259 PIC interrupt routing enabled",
            "thread A ticking",
            "thread B ticking",
            "ipc_test_receiver: got message: Hello, IPC!",
            "ipc_test_sender: message sent successfully",
        ],
    );
}

#[test]
fn test_bios_starts_secondary_cpus_and_delivers_ipis() {
    let temp = tempfile::tempdir().expect("create SMP test directory");
    let disk_image = build_image(temp.path(), "qemu-smoke-test,qemu-smp-test", Services::None);
    let serial = run_smoke_test(&disk_image, &["-smp", "4"]);
    assert_markers(
        &serial,
        &[
            "Local APIC and I/O APIC interrupt routing enabled",
            "SMP APIC 1 online and acknowledged a wake IPI",
            "SMP APIC 2 online and acknowledged a wake IPI",
            "SMP APIC 3 online and acknowledged a wake IPI",
            "SMP initialized 3 secondary CPUs",
            "SMP TLB shootdown replaced a translation cached on every secondary",
            "SMP TLB shootdown reclaimed page tables active on the secondaries",
            "SMP scheduler migrated a saved worker and reaped all worker stacks",
            "SMP worker preserved its x87, XMM0, XMM15 and MXCSR state across migration",
            "SMP heap released a CPU-local allocation after migration",
            "SMP IPC registered a waiter and completed a cross-CPU rendezvous",
            "SMP LAPIC probe distinguished pending and idle boot CPU vectors",
            "ipc_test_sender: message sent successfully",
        ],
    );
}

#[test]
fn test_double_fault_uses_an_emergency_stack_even_with_serial_locked() {
    let temp = tempfile::tempdir().expect("create double-fault test directory");
    let disk = build_image(temp.path(), "qemu-double-fault-test", Services::None);
    let serial = run_smoke_test(&disk, &[]);
    assert_markers(
        &serial,
        &[
            "testing double fault with an unmapped stack",
            "EXCEPTION: DOUBLE FAULT (0x0)",
            "double fault entered the emergency stack while the serial lock was held",
        ],
    );
}

fn ovmf_firmware() -> (&'static Path, &'static Path) {
    [
        (
            "/usr/share/OVMF/OVMF_CODE_4M.fd",
            "/usr/share/OVMF/OVMF_VARS_4M.fd",
        ),
        (
            "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
            "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
        ),
    ]
    .into_iter()
    .map(|(code, vars)| (Path::new(code), Path::new(vars)))
    .find(|(code, vars)| code.is_file() && vars.is_file())
    .expect("install the OVMF code and variables template")
}

#[test]
fn test_uefi_boots_user_services_with_a_randomized_kernel() {
    let temp = tempfile::tempdir().expect("create UEFI test directory");
    let disk = build_firmware_image(
        temp.path(),
        "qemu-rootsrv-test,qemu-kaslr-test,qemu-smp-test",
        Services::PciInterruptConsole,
        true,
    );
    let (code, vars) = ovmf_firmware();
    let mut addresses = [0; 2];
    for (index, address) in addresses.iter_mut().enumerate() {
        let serial_path = temp.path().join(format!("serial-{index}.log"));
        let [first, code_arg, second, vars_arg] =
            boot_x86_64::ovmf_drives(code, vars, &temp.path().join(format!("vars-{index}.fd")))
                .expect("copy OVMF variables");
        let isolated = index == 0;
        let mut devices = vec![
            "-machine",
            "q35",
            "-smp",
            "4",
            "-cpu",
            "max",
            &first,
            &code_arg,
            &second,
            &vars_arg,
            "-device",
            "edu,addr=3",
        ];
        if isolated {
            devices.extend(["-device", "intel-iommu,caching-mode=on,intremap=on"]);
        }
        #[cfg(target_os = "linux")]
        let msix =
            isolated.then(|| ivshmem::Fixture::new(temp.path()).expect("create MSI-X fixture"));
        #[cfg(target_os = "linux")]
        if let Some(fixture) = &msix {
            devices.extend(fixture.options());
        }
        let mut guest = start_guest_with_devices(&disk, &serial_path, &devices);
        #[cfg(target_os = "linux")]
        let _peer = msix
            .as_ref()
            .map(|fixture| drive_msix(fixture, &mut guest.child, &serial_path));
        let serial = wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv thread waiting for keyboard IRQ",
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(
            &serial,
            &[
                "x86 supervisor protection (SMEP=true, SMAP=true)",
                "Breakpoint returned cleanly.",
                "Local APIC and I/O APIC interrupt routing enabled",
                "SMP initialized 3 secondary CPUs",
                "SMP TLB shootdown replaced a translation cached on every secondary",
                "SMP TLB shootdown reclaimed page tables active on the secondaries",
                "SMP scheduler migrated a saved worker and reaped all worker stacks",
                "SMP worker preserved its x87, XMM0, XMM15 and MXCSR state across migration",
                "SMP heap released a CPU-local allocation after migration",
                "SMP IPC registered a waiter and completed a cross-CPU rendezvous",
                "SMP LAPIC probe distinguished pending and idle boot CPU vectors",
                "KPTI user root excludes the kernel heap and physmap",
                "SMP user IPC crossed CPUs",
                "rootsrv: console write acknowledged over IPC",
                "rootsrv: framebuffer tile drawn",
            ],
        );
        assert!(!serial.contains("virtual_address_offset"), "{serial}");
        assert!(
            !serial.contains("VT-d DMA translation unavailable"),
            "{serial}"
        );
        if isolated {
            assert!(
                serial.lines().any(|line| {
                    line.starts_with("SMP device IRQ ")
                        && line.contains(" delivered to a user task on CPU ")
                }),
                "No device IRQ crossed to a user task on another CPU:\n{serial}"
            );
            assert_markers(
                &serial,
                &[
                    "VT-d queued invalidation enabled",
                    "VT-d DMA translation enabled with an empty root table",
                    "VT-d I/O APIC interrupt remapping enabled",
                    "rootsrv: delegated UART IRQ delivered, re-armed and reclaimed",
                    "rootsrv: cleared firmware-enabled PCI bus mastering before delegation",
                    "rootsrv: PCI INTx delivered, re-armed, revoked and reclaimed",
                    "rootsrv: delegated DMA round trip, revocation and reclamation verified",
                    "rootsrv: PCI MSI delivered, coalesced, revoked and reclaimed",
                    "rootsrv: PCI BAR mapped, delegated read-only, revoked and reclaimed",
                    #[cfg(target_os = "linux")]
                    "rootsrv: MSI-X table protected and both vectors reclaimed",
                ],
            );
        } else {
            assert!(
                serial.contains("rootsrv: refused to delegate a firmware-enabled PCI bus master"),
                "{serial}"
            );
        }
        *address = breakpoint_address(&serial);
        monitor(&mut guest.child, "sendkey spc");
        wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
        monitor(&mut guest.child, "quit");
        assert!(guest.child.wait().expect("wait for UEFI guest").success());
    }
    assert_ne!(
        addresses[0], addresses[1],
        "a second boot reused the kernel load address"
    );
}

fn breakpoint_address(serial: &str) -> u64 {
    let address = serial
        .lines()
        .find_map(|line| {
            line.strip_prefix("EXCEPTION: BREAKPOINT @ VirtAddr(0x")
                .and_then(|suffix| suffix.strip_suffix(')'))
        })
        .expect("the UEFI fixture reports its relocated breakpoint");
    let address = u64::from_str_radix(address, 16).expect("read the relocated breakpoint address");
    assert!((0xffff_8000_0000_0000..0xffff_ff80_0000_0000).contains(&address));
    address
}

#[test]
fn test_rootsrv_updates_the_framebuffer_from_keyboard_input() {
    let temp = tempfile::tempdir().expect("Failed to create boot test directory");
    let disk_image = build_image(temp.path(), "qemu-rootsrv-test", Services::Console);
    let serial_path = temp.path().join("serial.log");
    let mut vm = start_guest_with_devices(&disk_image, &serial_path, &["-device", "edu"]);

    wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        Instant::now() + BOOT_TIMEOUT,
    );
    let deadline = Instant::now() + ACTION_TIMEOUT;
    let initial_image = temp.path().join("before.ppm");
    assert_tile_color(&mut vm.child, &initial_image, [0x8a, 0xb4, 0xff], deadline);
    monitor(&mut vm.child, "sendkey spc");
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv: Space key received",
        deadline,
    );
    let updated_image = temp.path().join("after.ppm");
    assert_tile_color(&mut vm.child, &updated_image, [0x7f, 0xe3, 0xc4], deadline);
    monitor(&mut vm.child, "quit");
    assert!(vm.child.wait().expect("Failed to wait for QEMU").success());
    assert_markers(
        &serial,
        &[
            "rootsrv process created, entering user mode...",
            "rootsrv: boot program catalog issued and revoked executable authority",
            "rootsrv: PCI discovery restarted with fresh endpoints and reclaimed memory",
            "consoled process created, entering user mode...",
            "Hello from ring 3, rootsrv alive.",
        ],
    );
    assert_markers(
        &serial,
        &[
            "Breakpoint returned cleanly.",
            "Local APIC and I/O APIC interrupt routing enabled",
            "rootsrv process created, entering user mode...",
            "rootsrv: delegated UART IRQ delivered, re-armed and reclaimed",
            "rootsrv: PCI BAR mapped, delegated read-only, revoked and reclaimed",
            "rootsrv: moved capability revoked transitively",
            "rootsrv: IPC authenticated sender badges and rejected forged identity",
            "Hello from ring 3, rootsrv alive.",
            "rootsrv: console write acknowledged over IPC",
            "rootsrv: wait selected both console notification and reply",
            "rootsrv: console endpoint rights verified",
            "rootsrv: notification transferred and revoked across capability spaces",
            "rootsrv: shared frame mapped read-only by console and unmapped on revocation",
            "rootsrv: console allocation and mapping revoked through its Untyped budget",
            "rootsrv: Untyped budget enforced and reclaimed after revocation",
            "rootsrv: both delegated budgets reclaimed",
            "rootsrv: timed wait and sleep woke at monotonic deadlines",
            "rootsrv: nested capability lookup, revocation and budgets verified",
            "rootsrv: anonymous memory rolled back and reused zeroed",
            "rootsrv: aligned allocation grew the runtime heap",
            "rootsrv: framebuffer tile drawn",
            "rootsrv: press Space to test keyboard input",
            "rootsrv thread waiting for keyboard IRQ",
            "rootsrv: Space key received",
        ],
    );
}

#[test]
fn test_x86_native_notification_blocks_and_resumes_exactly_once() {
    let temp = tempfile::tempdir().expect("create notification test directory");
    let disk = build_image(
        temp.path(),
        "qemu-rootsrv-test,qemu-notification-test",
        Services::BlockingNotificationConsole,
    );
    let serial_path = temp.path().join("serial.log");
    let mut vm = start_guest_with_devices(&disk, &serial_path, &["-cpu", "max", "-smp", "1"]);
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        Instant::now() + BOOT_TIMEOUT,
    );
    let blocked = serial
        .find("kernel: native notification waiter entered blocking path")
        .expect("kernel must take the blocking branch");
    let wake = serial
        .find("rootsrv: blocked notification waiter resumed once with no pending duplicate")
        .expect("waiter must resume exactly once");
    assert!(blocked < wake);
    monitor(&mut vm.child, "quit");
    assert!(vm.child.wait().expect("wait for QEMU").success());
}

#[test]
fn test_x86_preserves_x87_and_xmm_across_a_user_wait() {
    let temp = tempfile::tempdir().expect("create floating-point test directory");
    let disk = build_image(
        temp.path(),
        "qemu-rootsrv-test",
        Services::FloatingPointConsole,
    );
    let serial_path = temp.path().join("serial.log");
    let mut vm = start_guest_with_devices(&disk, &serial_path, &["-cpu", "max", "-smp", "1"]);
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        Instant::now() + BOOT_TIMEOUT,
    );
    assert_markers(
        &serial,
        &[
            "consoled: preserved x87 and XMM15 across a timed wait",
            "rootsrv: notification transferred and revoked across capability spaces",
        ],
    );
    monitor(&mut vm.child, "quit");
    assert!(vm.child.wait().expect("wait for QEMU").success());
}

#[test]
fn test_x86_preserves_x87_and_xmm_across_a_migrated_user_wait() {
    verify_user_fp_migration(false);
}

#[test]
#[ignore = "requires OVMF and KVM with host CET support"]
fn test_cet_under_kvm_uefi_release_user_fp_migration() {
    verify_user_fp_migration(true);
}

fn verify_user_fp_migration(require_kvm_cet: bool) {
    let temp = tempfile::tempdir().expect("create migrating FP fixture directory");
    let kernel = if require_kvm_cet {
        "qemu-rootsrv-test,qemu-user-fp-migration-test,qemu-hardening-test"
    } else {
        "qemu-rootsrv-test,qemu-user-fp-migration-test"
    };
    let disk = build_firmware_image_profile(
        temp.path(),
        kernel,
        Services::MigratingFloatingPointConsole,
        require_kvm_cet,
        require_kvm_cet,
    );
    let serial_path = temp.path().join("serial.log");
    let mut vm = if require_kvm_cet {
        let (code, vars) = ovmf_firmware();
        let [first, code_arg, second, vars_arg] =
            boot_x86_64::ovmf_drives(code, vars, &temp.path().join("vars.fd"))
                .expect("copy OVMF variables");
        start_guest_with_devices(
            &disk,
            &serial_path,
            &[
                "-machine", "q35", "-accel", "kvm", "-cpu", "host", "-smp", "4", &first, &code_arg,
                &second, &vars_arg,
            ],
        )
    } else {
        start_guest_with_devices(&disk, &serial_path, &["-cpu", "max", "-smp", "4"])
    };
    wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        Instant::now() + BOOT_TIMEOUT,
    );
    monitor(&mut vm.child, "sendkey spc");
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv: Space key received",
        Instant::now() + ACTION_TIMEOUT,
    );
    assert_markers(
        &serial,
        &[
            "SMP initialized 3 secondary CPUs",
            "SMP ring-3 timed wait migrated from CPU",
            "consoled: preserved x87 and XMM15 across different APIC IDs",
            "rootsrv: preserved its own x87 and XMM15 across the console IPC",
            "rootsrv: notification transferred and revoked across capability spaces",
            "rootsrv: Space key received",
        ],
    );
    for line in serial.lines().filter(|line| {
        line.starts_with("SMP ring-3 timed wait migrated")
            || line.starts_with("consoled: preserved x87 and XMM15 across different APIC IDs")
            || line.starts_with("rootsrv: preserved its own x87 and XMM15 across the console IPC")
    }) {
        eprintln!("{line}");
    }
    monitor(&mut vm.child, "quit");
    assert!(vm.child.wait().expect("wait for QEMU").success());
    if require_kvm_cet {
        assert_cet(&serial);
        eprintln!("KVM/CET and optimized OVMF boot: verified ring-3 FP migration");
    }
}

#[test]
fn test_timer_preempts_cpu_bound_user_code() {
    verify_user_preemption(&["-cpu", "max"], false);
}

#[test]
#[ignore = "requires KVM with host CET support"]
fn test_cet_under_kvm() {
    verify_user_preemption(&["-accel", "kvm", "-cpu", "host"], true);
}

#[test]
#[ignore = "requires KVM with host CET support"]
fn test_cet_under_kvm_smp() {
    let temp = tempfile::tempdir().expect("create CET SMP test directory");
    let disk = build_image(
        temp.path(),
        "qemu-rootsrv-test,qemu-hardening-test,qemu-smp-test",
        Services::Console,
    );
    let serial_path = temp.path().join("serial.log");
    let mut vm = start_guest_with_devices(
        &disk,
        &serial_path,
        &["-accel", "kvm", "-cpu", "host", "-smp", "4"],
    );
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        Instant::now() + BOOT_TIMEOUT,
    );
    assert_cet(&serial);
    assert_markers(
        &serial,
        &[
            "SMP initialized 3 secondary CPUs",
            "SMP scheduler migrated a saved worker and reaped all worker stacks",
            "SMP worker preserved its x87, XMM0, XMM15 and MXCSR state across migration",
            "SMP user IPC crossed CPUs",
            "rootsrv: console write acknowledged over IPC",
        ],
    );
}

fn assert_cet(serial: &str) {
    assert_markers(
        serial,
        &[
            "x86 CET supervisor IBT enabled: true",
            "x86 CET user shadow stacks enabled: true",
            "kernel: syscall saved an active user shadow stack",
        ],
    );
}

fn verify_user_preemption(devices: &[&str], require_cet: bool) {
    let temp = tempfile::tempdir().expect("Failed to create boot test directory");
    let disk_image = build_image(
        temp.path(),
        "qemu-rootsrv-test,qemu-hardening-test",
        Services::CpuBoundConsole,
    );
    let serial_path = temp.path().join("serial.log");
    let mut vm = start_guest_with_devices(&disk_image, &serial_path, devices);
    let boot_deadline = Instant::now() + BOOT_TIMEOUT;
    wait_for_serial(
        &mut vm.child,
        &serial_path,
        "consoled: reply followed by CPU-bound loop",
        boot_deadline,
    );
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        boot_deadline,
    );
    if require_cet {
        assert_cet(&serial);
    }
    assert_markers(
        &serial,
        &[
            "x86 supervisor protection (SMEP=true, SMAP=true)",
            "Local APIC and I/O APIC interrupt routing enabled",
            "KPTI user root excludes the kernel heap and physmap",
            "consoled: syscall preserved user AC and DF",
            "consoled: reply followed by CPU-bound loop",
        ],
    );
    // A timer can interrupt either user program's serial output, including
    // while the console is setting up the syscall probe.
    assert!(
        serial.contains("kernel: timer entry cleared user AC"),
        "Timer entry did not report clearing user AC:\n{serial}"
    );
    assert_markers(
        &serial,
        &[
            "rootsrv: timed wait and sleep woke at monotonic deadlines",
            "rootsrv: syscall copy checked both pages before writing",
        ],
    );
    monitor(&mut vm.child, "nmi");
    wait_for_serial(
        &mut vm.child,
        &serial_path,
        "KPTI resumed an NMI that interrupted user mode",
        Instant::now() + ACTION_TIMEOUT,
    );
    monitor(&mut vm.child, "sendkey spc");
    wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv: Space key received",
        Instant::now() + ACTION_TIMEOUT,
    );
    monitor(&mut vm.child, "quit");
    assert!(vm.child.wait().expect("Failed to wait for QEMU").success());
}

#[derive(Clone, Copy)]
enum Services {
    None,
    NormalHardware,
    Console,
    PciInterruptConsole,
    CpuBoundConsole,
    FloatingPointConsole,
    BlockingNotificationConsole,
    MigratingFloatingPointConsole,
    FaultingConsole,
    ExtendedStateConsole,
    ExitingConsole,
    GpuConsole,
    BlockConsole,
    InputConsole,
    FilesystemConsole,
    VolumeConsole,
    RecoverVolumeConsole,
    SealedVolumeConsole,
    SealedNormalVolumeConsole,
    TpmSealedVolumeConsole,
    TpmUnsealVolumeConsole,
    TpmRemountVolumeConsole,
    TpmSignedVolumeConsole,
    TpmStrictSignedVolumeConsole,
    TpmStrictReentryVolumeConsole,
    MountedVolume,
}

#[test]
fn test_normal_virtio_gpu_boot_and_ps2_fallback_on_bios_and_uefi() {
    let temp = tempfile::tempdir().unwrap();
    for uefi in [false, true] {
        let dir = temp.path().join(if uefi { "uefi" } else { "bios" });
        std::fs::create_dir(&dir).unwrap();
        let disk = build_firmware_image(&dir, "", Services::NormalHardware, uefi);
        let serial_path = dir.join("serial.log");
        let mut devices = vec![
            "-machine",
            "q35",
            "-cpu",
            "max",
            "-vga",
            "std",
            "-device",
            boot_x86_64::IOMMU_DEVICE,
            "-device",
            boot_x86_64::GPU_DEVICE,
        ];
        let firmware = uefi.then(|| {
            let (code, vars) = ovmf_firmware();
            boot_x86_64::ovmf_drives(code, vars, &dir.join("vars.fd")).unwrap()
        });
        if let Some(firmware) = &firmware {
            devices.extend(firmware.iter().map(String::as_str));
        }
        let mut guest = start_guest_with_devices(&disk, &serial_path, &devices);
        let serial = wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv: isolated VirtIO GPU ready at 640x480",
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(&serial, &["virtiogpud: isolated 2D scanout 0 at 640x480"]);
        assert!(!serial.contains("PANIC:"), "{serial}");
        let picture = dir.join("normal-gpu.ppm");
        monitor(
            &mut guest.child,
            &format!("screendump \"{}\" ruztgpu 0", picture.display()),
        );
        let deadline = Instant::now() + ACTION_TIMEOUT;
        loop {
            if let Ok(ppm) = std::fs::read(&picture) {
                if let Some(screenshot) = ppm::Screenshot::parse(&ppm) {
                    assert_eq!(screenshot.dimensions(), (640, 480));
                    assert!(screenshot.region_is(0, 0, 640, 480, [0, 0, 0]));
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "ordinary boot did not produce a GPU frame"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv: framebuffer tile drawn",
            Instant::now() + ACTION_TIMEOUT,
        );
        monitor(&mut guest.child, "sendkey spc");
        wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
    }
}

#[test]
fn test_normal_virtio_gpu_failure_retires_optional_driver_without_hanging_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let disk = build_firmware_image(temp.path(), "", Services::NormalHardware, false);
    let serial_path = temp.path().join("serial.log");
    // The remapper remains present, but the GPU does not advertise the
    // mandatory VIRTIO_F_ACCESS_PLATFORM bit. Its service must never accept
    // that configuration merely to light up a display.
    let no_translation = boot_x86_64::GPU_DEVICE.replace("iommu_platform=on", "iommu_platform=off");
    let mut guest = start_guest_with_devices(
        &disk,
        &serial_path,
        &[
            "-machine",
            "q35",
            "-cpu",
            "max",
            "-vga",
            "std",
            "-device",
            boot_x86_64::IOMMU_DEVICE,
            "-device",
            &no_translation,
        ],
    );
    let serial = wait_for_serial(
        &mut guest.child,
        &serial_path,
        "rootsrv: optional VirtIO GPU retired; continuing without it",
        Instant::now() + BOOT_TIMEOUT,
    );
    assert_eq!(
        serial.matches("reaped user process virtiogpud").count(),
        2,
        "{serial}"
    );
    assert_eq!(
        serial
            .matches("rootsrv: replacing optional VirtIO GPU")
            .count(),
        1,
        "{serial}"
    );
    assert!(
        !serial.contains("rootsrv: isolated VirtIO GPU ready"),
        "{serial}"
    );
    monitor(&mut guest.child, "sendkey spc");
    wait_for_serial(
        &mut guest.child,
        &serial_path,
        "rootsrv: Space key received",
        Instant::now() + ACTION_TIMEOUT,
    );
}

#[test]
fn test_virtio_gpu_presents_after_service_replacement() {
    verify_gpu_replacement(false);
}

#[test]
fn test_uefi_virtio_gpu_presents_after_service_replacement() {
    verify_gpu_replacement(true);
}

fn verify_gpu_replacement(uefi: bool) {
    let temp = tempfile::tempdir().unwrap();
    let disk = build_firmware_image(temp.path(), "qemu-rootsrv-test", Services::GpuConsole, uefi);
    let serial_path = temp.path().join("serial.log");
    let mut devices = vec![
        "-machine",
        "q35",
        "-cpu",
        "max",
        "-vga",
        "std",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-device",
        "virtio-gpu-pci,id=ruztgpu,addr=5,disable-legacy=on,iommu_platform=on,xres=640,yres=480",
    ];
    let firmware = uefi.then(|| {
        let (code, vars) = ovmf_firmware();
        boot_x86_64::ovmf_drives(code, vars, &temp.path().join("vars.fd"))
            .expect("copy GPU fixture OVMF variables")
    });
    if let Some(firmware) = &firmware {
        devices.extend(firmware.iter().map(String::as_str));
    }
    let mut guest = start_guest_with_devices(&disk, &serial_path, &devices);
    let mut check = |marker: &str, file: &str, color: [u8; 3], old_pixel: [u8; 3]| {
        wait_for_serial(
            &mut guest.child,
            &serial_path,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        let picture = temp.path().join(file);
        monitor(
            &mut guest.child,
            &format!("screendump \"{}\" ruztgpu 0", picture.display()),
        );
        let deadline = Instant::now() + ACTION_TIMEOUT;
        loop {
            if let Ok(ppm) = std::fs::read(&picture) {
                if let Some(screenshot) = ppm::Screenshot::parse(&ppm) {
                    assert_eq!(screenshot.dimensions(), (640, 480));
                    assert!(screenshot.region_is(28, 38, 3, 3, color));
                    assert!(screenshot.region_is(10, 10, 3, 3, old_pixel));
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "no screenshot of the named VirtIO scanout"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // The fixture blocks after the first scanout so the monitor cannot
        // race the driver's replacement.
        if file == "before.ppm" {
            monitor(&mut guest.child, "sendkey spc");
        }
    };
    check(
        "rootsrv: first fenced GPU scanout is ready for capture",
        "before.ppm",
        [0xa4, 0x67, 0x45],
        [0xa4, 0x67, 0x45],
    );
    check(
        "rootsrv: replaced GPU driver rejected stale endpoint and presented a fresh scanout",
        "after.ppm",
        [0xba, 0x78, 0x2f],
        [0, 0, 0],
    );
}

#[test]
fn test_normal_input_routes_native_devices_and_preserves_ps2_fallback() {
    let temp = tempfile::tempdir().expect("create ordinary input test");
    for uefi in [false, true] {
        let disk = build_firmware_image(temp.path(), "", Services::NormalHardware, uefi);
        let drives = uefi.then(|| {
            let (code, vars) = ovmf_firmware();
            boot_x86_64::ovmf_drives(code, vars, &temp.path().join("normal-input-ovmf-vars.fd"))
                .expect("copy input fixture firmware")
        });
        let mut base = vec!["-machine", "q35", "-cpu", "max"];
        if let Some(drives) = &drives {
            base.extend(drives.iter().map(String::as_str));
        }
        let mut native = base.clone();
        native.extend([
            "-device",
            boot_x86_64::IOMMU_DEVICE,
            "-device",
            boot_x86_64::GPU_DEVICE,
        ]);
        for device in boot_x86_64::INPUT_DEVICES {
            native.extend(["-device", device]);
        }
        let serial = temp.path().join(format!("input-native-{uefi}.log"));
        {
            let mut guest = start_guest_with_devices(&disk, &serial, &native);
            wait_for_serial(
                &mut guest.child,
                &serial,
                "rootsrv: isolated native keyboard and pointer ready",
                Instant::now() + BOOT_TIMEOUT,
            );
            let deadline = Instant::now() + ACTION_TIMEOUT;
            for (command, ready) in [
                ("sendkey spc", "rootsrv: native Space diagnostic activated"),
                ("mouse_move -4 9", "rootsrv: native pointer motion received"),
                (
                    "mouse_button 1",
                    "rootsrv: native primary-button diagnostic activated",
                ),
            ] {
                monitor(&mut guest.child, command);
                wait_for_serial(&mut guest.child, &serial, ready, deadline);
            }
            let trace = std::fs::read_to_string(&serial).unwrap();
            assert_markers(
                &trace,
                &[
                    "rootsrv: supervised volatile native filesystem ready",
                    "rootsrv: isolated VirtIO GPU ready at 640x480",
                    "rootsrv: isolated native keyboard and pointer ready",
                    "rootsrv: native Space diagnostic activated",
                    "rootsrv: native pointer motion received",
                    "rootsrv: native primary-button diagnostic activated",
                ],
            );
            assert!(
                !trace.contains("rootsrv: Space key received"),
                "PS/2 must not duplicate native keyboard actions"
            );
            assert!(
                !trace.contains("native input: Key"),
                "production input must not trace typed events"
            );
            assert!(
                !trace.contains("input control attenuation"),
                "this image must not run fixture-only code"
            );
            monitor(&mut guest.child, "quit");
            assert!(guest.child.wait().unwrap().success());
        }

        // The same binaries fall back without a native keyboard. BIOS also
        // tests a detected keyboard that cannot acquire translated DMA.
        let serial = temp.path().join(format!("input-fallback-{uefi}.log"));
        if !uefi {
            base.extend(["-device", boot_x86_64::INPUT_DEVICES[0]]);
        }
        let mut guest = start_guest_with_devices(&disk, &serial, &base);
        wait_for_serial(
            &mut guest.child,
            &serial,
            "rootsrv: press Space to test keyboard input",
            Instant::now() + BOOT_TIMEOUT,
        );
        monitor(&mut guest.child, "sendkey spc");
        let trace = wait_for_serial(
            &mut guest.child,
            &serial,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
        if !uefi {
            assert!(trace.contains("virtioinputd process created"));
            assert!(trace.contains("user process virtioinputd terminated"));
        }
        assert!(!trace.contains("native Space diagnostic activated"));
        monitor(&mut guest.child, "quit");
        assert!(guest.child.wait().unwrap().success());
    }
}

#[test]
fn test_isolated_keyboard_and_pointer_deliver_after_a_driver_restart() {
    let temp = tempfile::tempdir().expect("create input fixture");
    let boot = build_image(temp.path(), "qemu-rootsrv-test", Services::InputConsole);
    let serial = temp.path().join("serial.log");
    let mut guest = start_guest_with_devices(
        &boot,
        &serial,
        &[
            "-machine",
            "q35",
            "-cpu",
            "max",
            "-device",
            "intel-iommu,caching-mode=on,intremap=on",
            // Pointer first: role discovery must not depend on PCI enumeration order.
            "-device",
            "virtio-mouse-pci,addr=5,disable-legacy=on,iommu_platform=on",
            "-device",
            "virtio-keyboard-pci,addr=6,disable-legacy=on,iommu_platform=on",
        ],
    );
    wait_for_serial(
        &mut guest.child,
        &serial,
        "rootsrv: input control attenuation, stale endpoint and restarted keyboard verified",
        Instant::now() + BOOT_TIMEOUT,
    );
    wait_for_serial(
        &mut guest.child,
        &serial,
        "rootsrv: stall keyboard delivery now",
        Instant::now() + ACTION_TIMEOUT,
    );
    monitor(&mut guest.child, "sendkey a");
    wait_for_serial(
        &mut guest.child,
        &serial,
        "rootsrv: stalled consumer withdrew event and reset only the keyboard",
        Instant::now() + ACTION_TIMEOUT,
    );
    let deadline = Instant::now() + ACTION_TIMEOUT;
    for (command, marker) in [
        (
            "sendkey spc",
            "native input: Key { code: 57, state: Released }",
        ),
        (
            "mouse_move 11 -7",
            "native input: Motion { dx: 11, dy: -7 }",
        ),
        (
            "mouse_button 1",
            "native input: Button { code: 272, pressed: true }",
        ),
        (
            "mouse_button 0",
            "native input: Button { code: 272, pressed: false }",
        ),
    ] {
        monitor(&mut guest.child, command);
        wait_for_serial(&mut guest.child, &serial, marker, deadline);
    }
    let log = std::fs::read_to_string(&serial).expect("read guest input results");
    assert_markers(
        &log,
        &[
            "rootsrv: stalled consumer withdrew event and reset only the keyboard",
            "native input: Key { code: 57, state: Pressed }",
            "native input: Key { code: 57, state: Released }",
            "native input: Motion { dx: 11, dy: -7 }",
            "native input: Button { code: 272, pressed: true }",
            "native input: Button { code: 272, pressed: false }",
        ],
    );
    assert!(
        !log.contains("native input: Key { code: 30,"),
        "stalled key was replayed"
    );
    monitor(&mut guest.child, "quit");
    assert!(guest.child.wait().unwrap().success());
}

#[test]
fn test_virtio_block_persists_flushed_writes_across_guests() {
    use std::io::{Read, Seek, SeekFrom};
    let temp = tempfile::tempdir().expect("create block test directory");
    let boot = build_image(temp.path(), "qemu-rootsrv-test", Services::BlockConsole);
    let data_path = temp.path().join("disposable-data.img");
    let mut data = std::fs::File::create(&data_path).expect("create disposable data disk");
    data.set_len(16 * 1024 * 1024).unwrap();
    let pattern: Vec<u8> = (0..4096)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(17))
        .collect();
    data.seek(SeekFrom::Start(16 * 512)).unwrap();
    data.write_all(&pattern).unwrap();
    data.sync_all().unwrap();
    drop(data);
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        data_path.display()
    );
    let devices = [
        "-machine",
        "q35",
        "-cpu",
        "max",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-drive",
        &drive,
        "-device",
        "virtio-blk-pci,drive=native,addr=5,disable-legacy=on,iommu_platform=on",
    ];
    for generation in 0..3 {
        let read_only_drive = format!("{drive},readonly=on");
        let mut devices = devices;
        if generation == 2 {
            devices[7] = &read_only_drive;
        }
        let serial_path = temp.path().join(format!("block-{generation}.log"));
        {
            let mut guest = start_guest_with_devices(&boot, &serial_path, &devices);
            let completion = if generation == 2 {
                "rootsrv: block driver restart reclaimed DMA and memory and read persisted data"
            } else {
                "rootsrv: in-flight block write exit recovered without replaying the write"
            };
            let serial = wait_for_serial(
                &mut guest.child,
                &serial_path,
                completion,
                Instant::now() + BOOT_TIMEOUT,
            );
            assert_markers(&serial, &[
                "rootsrv: isolated VirtIO block service ready",
                "rootsrv: block service restarted with fresh endpoints",
                "rootsrv: block driver restart reclaimed DMA and memory and read persisted data",
            ]);
            if generation == 2 {
                assert_markers(&serial, &["virtioblkd: modern block queue ready, sectors=32768 read_only=true flush=true",
                    "rootsrv: read-only block device rejected writes"]);
            } else {
                assert_markers(&serial, &["virtioblkd: modern block queue ready, sectors=32768 read_only=false flush=true",
                    "rootsrv: block read verified seeded persistent data",
                    "rootsrv: block writes, reads, queue wrap and durable flush verified"]);
            }
        }
        let mut disk = std::fs::File::open(&data_path).unwrap();
        let mut actual = [0u8; 4096];
        disk.seek(SeekFrom::Start(16 * 512)).unwrap();
        disk.read_exact(&mut actual).unwrap();
        let tag = if generation == 0 { 0xa5 } else { 0 };
        for (index, byte) in actual.iter().enumerate() {
            assert_eq!(*byte, pattern[index] ^ tag);
        }
    }
}

#[test]
fn test_native_filesystem_scopes_clients_and_recovers_services() {
    let temp = tempfile::tempdir().expect("create native filesystem guest");
    let disk = build_image(
        temp.path(),
        "qemu-rootsrv-test",
        Services::FilesystemConsole,
    );
    let serial_path = temp.path().join("native-fs.log");
    let mut guest = start_guest_with_devices(
        &disk,
        &serial_path,
        &["-machine", "q35", "-cpu", "max", "-smp", "2"],
    );
    let serial = wait_for_serial(
        &mut guest.child,
        &serial_path,
        "rootsrv: press Space to test keyboard input",
        Instant::now() + BOOT_TIMEOUT,
    );
    assert_markers(&serial, &[
        "filesrv: volatile native filesystem ready",
        "fsprobe: scoped documents, atomic saves, conflicts, rename and read-only grants verified",
        "rootsrv: native document remained in filesrv after its unprivileged client exited",
        "rootsrv: frame copy rejected an unmapped source without a partial write",
        "rootsrv: stalled filesystem reply expired and another client made progress",
        "rootsrv: abandoned and expired edits released their grants without publishing changes",
        "rootsrv: revoked client frame returned a bounded error without crashing filesrv",
        "rootsrv: volatile filesystem restarted with reclaimed memory and obsolete grants rejected",
        "rootsrv: supervised volatile native filesystem ready",
    ]);
    monitor(&mut guest.child, "sendkey spc");
    wait_for_serial(
        &mut guest.child,
        &serial_path,
        "rootsrv: Space key received",
        Instant::now() + ACTION_TIMEOUT,
    );
}

#[test]
fn test_vtd_isolates_and_reclaims_delegated_dma() {
    let temp = tempfile::tempdir().expect("create VT-d test directory");
    let disk_image = build_image(
        temp.path(),
        "qemu-vtd-test,qemu-rootsrv-test",
        Services::PciInterruptConsole,
    );
    let serial_path = temp.path().join("serial.log");
    let devices = [
        "-machine",
        "q35",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-device",
        "edu,addr=3",
    ];
    #[cfg(target_os = "linux")]
    let msix = ivshmem::Fixture::new(temp.path()).expect("create MSI-X fixture");
    #[cfg(target_os = "linux")]
    let devices = {
        let mut options = devices.to_vec();
        options.extend(msix.options());
        options
    };
    let mut guest = start_guest_with_devices(&disk_image, &serial_path, &devices);
    #[cfg(target_os = "linux")]
    let _peer = drive_msix(&msix, &mut guest.child, &serial_path);
    let serial = wait_for_serial(
        &mut guest.child,
        &serial_path,
        "rootsrv: press Space to test keyboard input",
        Instant::now() + BOOT_TIMEOUT,
    );
    assert_markers(
        &serial,
        &[
            "VT-d queued invalidation enabled",
            "VT-d DMA translation enabled with an empty root table",
            "VT-d I/O APIC interrupt remapping enabled",
            "VT-d rejected an unassigned EDU DMA request",
            "rootsrv: delegated UART IRQ delivered, re-armed and reclaimed",
            "rootsrv: PCI INTx delivered, re-armed, revoked and reclaimed",
            "rootsrv: delegated DMA round trip, revocation and reclamation verified",
            "rootsrv: PCI MSI delivered, coalesced, revoked and reclaimed",
            "rootsrv: PCI BAR mapped, delegated read-only, revoked and reclaimed",
            #[cfg(target_os = "linux")]
            "rootsrv: MSI-X table protected and both vectors reclaimed",
        ],
    );
    monitor(&mut guest.child, "sendkey spc");
    wait_for_serial(
        &mut guest.child,
        &serial_path,
        "rootsrv: Space key received",
        Instant::now() + ACTION_TIMEOUT,
    );
    monitor(&mut guest.child, "quit");
    assert!(guest.child.wait().expect("wait for VT-d guest").success());
}

#[cfg(target_os = "linux")]
fn drive_msix(
    fixture: &ivshmem::Fixture,
    child: &mut Child,
    serial: &Path,
) -> std::os::unix::net::UnixStream {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    let peer = fixture
        .connect(child, deadline)
        .expect("connect MSI-X fixture");
    wait_for_serial(child, serial, "consoled: MSI-X vectors armed", deadline);
    fixture.trigger(1).expect("interrupt vector 1");
    wait_for_serial(child, serial, "consoled: MSI-X vector 1 received", deadline);
    fixture.trigger(0).expect("interrupt vector 0");
    peer
}

#[test]
fn test_user_fault_closes_ipc_and_keeps_the_other_process_running() {
    assert_console_shutdown_isolated(
        Services::FaultingConsole,
        "instruction exception",
        "fault vector 6",
    );
}

#[test]
fn test_user_exit_closes_ipc_and_keeps_the_other_process_running() {
    assert_console_shutdown_isolated(Services::ExitingConsole, "exit status 23", "exit status 23");
}

#[test]
fn test_x86_rejects_unsupported_avx_and_keeps_the_peer_running() {
    assert_console_shutdown_isolated(
        Services::ExtendedStateConsole,
        "instruction exception",
        "fault vector 6",
    );
}

fn assert_console_shutdown_isolated(services: Services, reason: &str, observed_status: &str) {
    let temp = tempfile::tempdir().expect("Failed to create boot test directory");
    let extended = matches!(services, Services::ExtendedStateConsole);
    let kernel = if extended {
        "qemu-rootsrv-test,qemu-smp-test"
    } else {
        "qemu-rootsrv-test"
    };
    let disk_image = build_image(temp.path(), kernel, services);
    let serial_path = temp.path().join("serial.log");
    let mut vm = if extended {
        start_guest_with_devices(&disk_image, &serial_path, &["-cpu", "max", "-smp", "4"])
    } else {
        start_guest(&disk_image, &serial_path)
    };
    wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv thread waiting for keyboard IRQ",
        Instant::now() + BOOT_TIMEOUT,
    );
    monitor(&mut vm.child, "sendkey spc");
    let serial = wait_for_serial(
        &mut vm.child,
        &serial_path,
        "rootsrv: Space key received",
        Instant::now() + ACTION_TIMEOUT,
    );
    monitor(&mut vm.child, "quit");
    assert!(vm.child.wait().expect("Failed to wait for QEMU").success());
    if extended {
        let feature_check = "consoled: AVX-capable CPU has OSXSAVE disabled";
        assert_markers(
            &serial,
            &[
                "SMP initialized 3 secondary CPUs",
                feature_check,
                "user process consoled terminated: instruction exception",
                "rootsrv: restarted console acknowledged IPC",
                feature_check,
                "user process consoled terminated: instruction exception",
                "rootsrv: Space key received",
            ],
        );
        assert!(!serial.contains("AVX unexpectedly returned"));
    }
    assert_markers(
        &serial,
        &[
            "consoled: delegated scratch and anonymous page mapped",
            "consoled: runtime heap recovered after budget exhaustion",
            &format!("user process consoled terminated: {reason}"),
            "reaped user process consoled",
            "rootsrv: both delegated budgets reclaimed",
            "rootsrv: console disconnected",
            &format!("rootsrv: reaped console reported {observed_status}"),
            "rootsrv: console address-space budget reclaimed",
            "rootsrv: restarting console with fresh endpoints",
            "consoled process created, entering user mode...",
            "rootsrv: restarted console acknowledged IPC",
            "consoled: delegated scratch and anonymous page mapped",
            "consoled: runtime heap recovered after budget exhaustion",
            &format!("user process consoled terminated: {reason}"),
            "reaped user process consoled",
            &format!("rootsrv: reaped console reported {observed_status}"),
            "rootsrv: console address-space budget reclaimed",
            "rootsrv thread waiting for keyboard IRQ",
            "rootsrv: Space key received",
        ],
    );
}

fn build_image(temp: &Path, kernel_feature: &str, services: Services) -> PathBuf {
    build_firmware_image(temp, kernel_feature, services, false)
}

fn build_firmware_image(
    temp: &Path,
    kernel_feature: &str,
    services: Services,
    uefi: bool,
) -> PathBuf {
    build_firmware_image_profile(temp, kernel_feature, services, uefi, false)
}

fn build_firmware_image_profile(
    temp: &Path,
    kernel_feature: &str,
    services: Services,
    uefi: bool,
    release: bool,
) -> PathBuf {
    with_guest_artifacts_profile(
        temp,
        kernel_feature,
        services,
        release,
        |_, kernel, programs| {
            let disk_image = temp.join("ruzt-test.img");
            if uefi {
                boot_x86_64::create_uefi_image(&disk_image, kernel, programs)
            } else {
                boot_x86_64::create_image(&disk_image, kernel, programs)
            }
            .expect("Failed to create disk image");
            disk_image
        },
    )
}

// Keep a shared target locked through final archive/image creation.
fn with_guest_artifacts<T>(
    temp: &Path,
    kernel_feature: &str,
    services: Services,
    finish: impl FnOnce(&Path, &Path, &[&str]) -> T,
) -> T {
    with_guest_artifacts_profile(temp, kernel_feature, services, false, finish)
}

fn with_guest_artifacts_profile<T>(
    temp: &Path,
    kernel_feature: &str,
    services: Services,
    release: bool,
    finish: impl FnOnce(&Path, &Path, &[&str]) -> T,
) -> T {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let kernel_dir = workspace.join("kernel/ruzt-kernel");
    let shared = std::env::var_os("RUZT_QEMU_BUILD_CACHE").map(PathBuf::from);
    let _build_slot = shared.as_ref().map(|_| {
        IMAGE_BUILD_SLOT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    });
    let build_dir = shared.unwrap_or_else(|| temp.join("target"));
    assert!(build_dir.is_absolute(), "QEMU build cache must be absolute");
    let executable_dir =
        build_dir
            .join("x86_64-unknown-none")
            .join(if release { "release" } else { "debug" });

    let mut programs = Vec::new();
    if !matches!(services, Services::None) {
        programs.extend_from_slice(boot_x86_64::PROGRAMS);
        if matches!(services, Services::FilesystemConsole) {
            programs.push("fsprobe");
        }
        if matches!(
            services,
            Services::TpmSealedVolumeConsole
                | Services::TpmUnsealVolumeConsole
                | Services::TpmRemountVolumeConsole
                | Services::TpmSignedVolumeConsole
                | Services::TpmStrictSignedVolumeConsole
                | Services::TpmStrictReentryVolumeConsole
        ) {
            programs.push("trustd");
        }
        if matches!(
            services,
            Services::TpmUnsealVolumeConsole
                | Services::TpmRemountVolumeConsole
                | Services::TpmSignedVolumeConsole
                | Services::TpmStrictSignedVolumeConsole
                | Services::TpmStrictReentryVolumeConsole
        ) {
            programs.push("unlockd");
        }
        let mut build = Command::new(env!("CARGO"));
        build
            .args([
                "build",
                "--locked",
                "--target",
                "x86_64-unknown-none",
                "--target-dir",
            ])
            .arg(&build_dir)
            .current_dir(workspace.join("servers"));
        if release {
            build.arg("--release");
        }
        for program in &programs {
            build.args(["-p", program]);
        }
        if !matches!(services, Services::NormalHardware) {
            build.args(["--features", "rootsrv/qemu-boot-programs-test,rootsrv/qemu-pcid-test,rootsrv/qemu-ipc-badge-test,pcid/qemu-restart-test"]);
        }
        match services {
            Services::PciInterruptConsole => build.args([
                "--features",
                "rootsrv/qemu-pci-intx-test,consoled/qemu-pci-intx-test",
            ]),
            Services::CpuBoundConsole => {
                build.args(["--features", "consoled/qemu-preemption-test"])
            }
            Services::BlockingNotificationConsole => build.args([
                "--features", "rootsrv/qemu-notification-test,consoled/qemu-notification-test",
            ]),
            Services::FloatingPointConsole => build.args(["--features", "consoled/qemu-fp-test"]),
            Services::MigratingFloatingPointConsole => {
                build.args(["--features", "consoled/qemu-fp-migration-test,rootsrv/qemu-fp-peer-test"])
            }
            Services::FaultingConsole => build.args(["--features", "consoled/qemu-fault-test"]),
            Services::ExtendedStateConsole => {
                build.args(["--features", "consoled/qemu-xstate-policy-test"])
            }
            Services::ExitingConsole => build.args(["--features", "consoled/qemu-exit-test"]),
            Services::GpuConsole => build.args(["--features","rootsrv/qemu-gpu-test,virtiogpud/qemu-restart-test"]),
            Services::BlockConsole => build.args([
                "--features",
                "rootsrv/qemu-block-test,virtioblkd/qemu-restart-test",
            ]),
            Services::MountedVolume => build.args([
                "--features",
                "rootsrv/dev-volume,filesrv/dev-volume",
            ]),
            Services::RecoverVolumeConsole => build.args([
                "--features",
                "rootsrv/qemu-remount-test,filesrv/qemu-remount-test",
            ]),
            Services::TpmRemountVolumeConsole => build
                .env("RUZT_QEMU_TPM_UNLOCK_HEADER", std::fs::read_to_string(temp.join("fixture-header.hex")).expect("public envelope, no key bytes"))
                .args(["-p","trustd","-p","unlockd","--features", "rootsrv/qemu-sealed-broker-remount-test,filesrv/qemu-sealed-broker-remount-test,trustd/fixture-pcr9,unlockd/fixture-pcr9"]),
            Services::TpmStrictSignedVolumeConsole => build
                .env("RUZT_QEMU_TPM_UNLOCK_HEADER", std::fs::read_to_string(temp.join("fixture-header.hex")).expect("public wrapped keyring"))
                .env("RUZT_QEMU_ENROLLMENT_PUBLIC", std::fs::read_to_string(temp.join("strict-public-key.hex")).expect("independent public enrollment key"))
                .env("RUZT_QEMU_ENROLLMENT_REALM", std::fs::read_to_string(temp.join("strict-realm.hex")).expect("independent realm pin"))
                .args(["--features", "rootsrv/qemu-strict-storage-test,filesrv/qemu-sealed-brokered-test"]),
            Services::TpmStrictReentryVolumeConsole => build
                .env("RUZT_QEMU_TPM_UNLOCK_HEADER", std::fs::read_to_string(temp.join("fixture-header.hex")).expect("public wrapped keyring"))
                .env("RUZT_QEMU_ENROLLMENT_PUBLIC", std::fs::read_to_string(temp.join("strict-public-key.hex")).expect("independent public enrollment key"))
                .env("RUZT_QEMU_ENROLLMENT_REALM", std::fs::read_to_string(temp.join("strict-realm.hex")).expect("independent realm pin"))
                .args(["--features", "rootsrv/qemu-strict-storage-reentry-test,filesrv/qemu-sealed-broker-remount-test"]),
            Services::TpmSignedVolumeConsole => build
                .env("RUZT_QEMU_TPM_UNLOCK_HEADER", std::fs::read_to_string(temp.join("fixture-header.hex")).expect("public envelope, no key bytes"))
                .args(["--features", "rootsrv/qemu-sealed-uefi-policy-test,filesrv/qemu-sealed-brokered-test,trustd/fixture-provision,unlockd/fixture-provision"]),
            Services::TpmUnsealVolumeConsole => build
                .env("RUZT_QEMU_TPM_UNLOCK_HEADER", std::fs::read_to_string(temp.join("fixture-header.hex")).expect("public envelope, no key bytes"))
                .args(["-p","trustd","-p","unlockd","--features", "rootsrv/qemu-sealed-tpm-unlock-test,filesrv/qemu-sealed-brokered-test,trustd/fixture-pcr9,unlockd/fixture-pcr9"]),
            Services::TpmSealedVolumeConsole => build
                .env("RUZT_QEMU_TPM_CUSTODY", std::fs::read_to_string(temp.join("fixture-custody.hex")).expect("ephemeral custody only"))
                .args(["-p","trustd","--features", "rootsrv/qemu-sealed-brokered-test,filesrv/qemu-sealed-brokered-test,trustd/fixture-pcr9"]),
            Services::SealedNormalVolumeConsole => build
                .env("RUZT_SEALED_QEMU_RECOVERY", std::fs::read_to_string(temp.join("sealed-fixture-key.hex")).expect("fixture-only material"))
                .args(["--features", "rootsrv/qemu-sealed-normal-test,filesrv/qemu-sealed-normal-test"]),
            Services::SealedVolumeConsole => build
                .env("RUZT_SEALED_QEMU_RECOVERY", std::fs::read_to_string(temp.join("sealed-fixture-key.hex")).expect("fixture-only recovery material"))
                .args(["--features", "rootsrv/qemu-sealed-volume-test,filesrv/qemu-sealed-volume-test"]),
            Services::VolumeConsole => build.args([
                "--features",
                "rootsrv/qemu-volume-test,filesrv/qemu-volume-test",
            ]),
            Services::InputConsole => build.args([
                "--features",
                "rootsrv/qemu-input-test,virtioinputd/qemu-restart-test",
            ]),
            Services::FilesystemConsole => build.args([
                "--features",
                "rootsrv/qemu-fs-test,filesrv/qemu-test",
            ]),
            _ => &mut build,
        };
        let status = build.status().expect("Failed to build boot services");
        assert!(status.success(), "Boot services build failed: {status}");
    }

    let mut build = Command::new(env!("CARGO"));
    build
        .args([
            "build",
            "--locked",
            "--bin",
            "ruzt-kernel",
            "--features",
            kernel_feature,
            "--target-dir",
        ])
        .arg(&build_dir)
        .current_dir(&kernel_dir);
    if release {
        build.arg("--release");
    }
    let status = build.status().expect("Failed to build kernel");
    assert!(status.success(), "Kernel build failed: {status}");

    let kernel = if matches!(
        services,
        Services::SealedVolumeConsole
            | Services::SealedNormalVolumeConsole
            | Services::TpmSealedVolumeConsole
            | Services::TpmUnsealVolumeConsole
            | Services::TpmRemountVolumeConsole
    ) {
        // The combined debug ELF archive is large enough to stop SeaBIOS
        // before serial. Strip only private fixture copies; the measured
        // boot still covers every loaded instruction and all runtime bytes.
        let payload = temp.join("measured-stripped-payload");
        std::fs::create_dir_all(&payload).expect("create private fixture payload");
        for executable in std::iter::once("ruzt-kernel").chain(programs.iter().copied()) {
            let copy = payload.join(executable);
            std::fs::copy(executable_dir.join(executable), &copy)
                .expect("copy only fixture executable");
            assert!(Command::new("strip")
                .arg("--strip-debug")
                .arg(copy)
                .status()
                .expect("GNU strip for sealed storage fixture")
                .success());
        }
        payload.join("ruzt-kernel")
    } else {
        executable_dir.join("ruzt-kernel")
    };
    finish(&build_dir, &kernel, &programs)
}

fn run_smoke_test(disk_image: &Path, options: &[&str]) -> String {
    let _slot = qemu_slot();
    let output = Command::new("timeout")
        .arg(BOOT_TIMEOUT.as_secs().to_string())
        .args(["qemu-system-x86_64", "-drive"])
        .arg(format!("format=raw,file={}", disk_image.display()))
        .args([
            "-serial",
            "stdio",
            "-display",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ])
        .args(options)
        .output()
        .expect("Failed to run QEMU");

    let serial = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!("QEMU serial output:\n{serial}");

    // isa-debug-exit maps the kernel's 0x10 write to process exit code 33.
    assert_eq!(
        output.status.code(),
        Some(33),
        "QEMU failed: {}\nSerial:\n{serial}\nStderr:\n{stderr}",
        output.status
    );

    serial.into_owned()
}

struct Guest {
    child: Child,
    _slot: MutexGuard<'static, ()>,
}

fn start_guest(disk_image: &Path, serial_path: &Path) -> Guest {
    start_guest_with_devices(disk_image, serial_path, &[])
}

fn start_guest_with_devices(disk_image: &Path, serial_path: &Path, devices: &[&str]) -> Guest {
    let mut command = Command::new("timeout");
    command
        .arg(GUEST_TIMEOUT.as_secs().to_string())
        .arg("qemu-system-x86_64");
    launch_guest(command, disk_image, serial_path, devices)
}

fn launch_guest(
    mut command: Command,
    disk_image: &Path,
    serial_path: &Path,
    devices: &[&str],
) -> Guest {
    let slot = qemu_slot();
    Guest {
        child: command
            .arg("-drive")
            .arg(format!("format=raw,file={}", disk_image.display()))
            .arg("-serial")
            .arg(format!("file:{}", serial_path.display()))
            .args(["-display", "none", "-monitor", "stdio", "-no-reboot"])
            .args(devices)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("Failed to run QEMU with a monitor"),
        _slot: slot,
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        if let Some(mut monitor) = self.child.stdin.take() {
            let _ = writeln!(monitor, "quit");
        }
        let _ = self.child.wait();
    }
}

fn monitor(vm: &mut Child, command: &str) {
    writeln!(vm.stdin.as_mut().expect("QEMU monitor stdin"), "{command}")
        .expect("Failed to send QEMU monitor command");
}

fn wait_for_serial(vm: &mut Child, path: &Path, marker: &str, deadline: Instant) -> String {
    loop {
        let serial = std::fs::read_to_string(path).unwrap_or_default();
        if serial.lines().any(|line| line == marker) {
            return serial;
        }
        assert!(
            vm.try_wait().expect("Failed to poll QEMU").is_none() && Instant::now() < deadline,
            "QEMU did not reach {marker:?}:\n{serial}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_tile_color(vm: &mut Child, path: &Path, color: [u8; 3], deadline: Instant) {
    let path = path.to_str().expect("UTF-8 screenshot path");
    monitor(vm, &format!("screendump \"{path}\""));
    loop {
        if let Ok(image) = std::fs::read(path) {
            if let Some(screenshot) = ppm::Screenshot::parse(&image) {
                let (width, height) = screenshot.dimensions();
                assert!(
                    width >= 40 && height >= 40,
                    "Unexpected screenshot size: {width}x{height}"
                );
                assert!(
                    screenshot.region_is(width - 29, 27, 3, 3, color),
                    "Incorrect 3x3 tile region in {path}, expected {color:?}",
                );
                return;
            }
        }
        assert!(
            vm.try_wait().expect("Failed to poll QEMU").is_none() && Instant::now() < deadline,
            "QEMU did not produce a complete screenshot at {path}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_markers(serial: &str, markers: &[&str]) {
    let mut lines = serial.lines();
    for marker in markers {
        assert!(
            lines.any(|line| line.starts_with(marker)),
            "Missing or out-of-order serial marker {marker:?}:\n{serial}"
        );
    }
}

#[test]
fn test_ruztfs_reopens_committed_document_across_guests() {
    let temp = tempfile::tempdir().unwrap();
    let boot = build_image(temp.path(), "qemu-rootsrv-test", Services::VolumeConsole);
    let path = temp.path().join("disposable-volume.img");
    ruzt_image::create(&path, 16).unwrap();
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        path.display()
    );
    let devices = [
        "-machine",
        "q35",
        "-cpu",
        "max",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-drive",
        &drive,
        "-device",
        "virtio-blk-pci,drive=native,addr=5,disable-legacy=on,iommu_platform=on",
    ];
    for (i, marker) in [
        "rootsrv: interrupted save returned no success acknowledgement",
        "rootsrv: RuztFS recovered the same document identity, version and bytes after reboot",
    ]
    .into_iter()
    .enumerate()
    {
        let serial_path = temp.path().join(format!("volume-{i}.log"));
        {
            // Keep a direct handle to this fixture's QEMU process so termination
            // cannot target a timeout wrapper, another guest or the host.
            let mut guest = launch_guest(
                Command::new("qemu-system-x86_64"),
                &boot,
                &serial_path,
                &devices,
            );
            let serial = wait_for_serial(
                &mut guest.child,
                &serial_path,
                marker,
                Instant::now() + BOOT_TIMEOUT,
            );
            assert_markers(
                &serial,
                &[
                    "rootsrv: isolated VirtIO block service ready",
                    "filesrv: mounted unencrypted RuztFS v0 development volume",
                    marker,
                ],
            );
            if i == 0 {
                assert_markers(
                    &serial,
                    &[
                        "rootsrv: RuztFS acknowledged a flushed multi-block document",
                        "filesrv: interrupted replacement after data flush before checkpoint publication",
                        marker,
                    ],
                );
                // Do not ask the monitor to quit gracefully on this boot.
                guest
                    .child
                    .kill()
                    .expect("terminate only the disposable QEMU guest");
                let stopped = guest.child.wait().expect("reap the terminated guest");
                assert!(!stopped.success());
            }
        }
        let mut v = ruzt_image::open_read_only(&path).unwrap();
        let retained: Vec<_> = v.snapshots().collect();
        if i == 0 {
            assert_eq!(retained.len(), 1);
            let old = v.read_snapshot(retained[0]).unwrap();
            let before = old.info(old.lookup(old.root(), "memo").unwrap()).unwrap();
            assert_eq!((before.id.0, before.version, before.bytes), (2, 1, 0));
        } else {
            assert!(retained.is_empty());
        }
        let store = v.store().unwrap();
        let file = store.lookup(store.root(), "memo").unwrap();
        let info = store.info(file).unwrap();
        assert_eq!((info.id.0, info.version, info.bytes), (2, 2, 4100));
        let mut data = [0; 4100];
        assert_eq!(store.read(file, 0, &mut data).unwrap(), (4100, 2));
        assert_eq!(data[..4096], [0x51; 4096]);
        assert_eq!(&data[4096..], b"tail");
    }
}

#[test]
fn test_native_volume_mount_without_test_rpc_leaves_image_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let boot = build_image(temp.path(), "qemu-rootsrv-test", Services::MountedVolume);
    let path = temp.path().join("normal-volume.img");
    ruzt_image::create(&path, 2).unwrap();
    let before = std::fs::read(&path).unwrap();
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        path.display()
    );
    let devices = [
        "-machine",
        "q35",
        "-cpu",
        "max",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-drive",
        &drive,
        "-device",
        "virtio-blk-pci,drive=native,addr=5,disable-legacy=on,iommu_platform=on",
    ];
    let serial_path = temp.path().join("normal-volume.log");
    {
        let mut guest = start_guest_with_devices(&boot, &serial_path, &devices);
        let serial = wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv: supervised native development volume ready",
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(
            &serial,
            &[
                "rootsrv: isolated VirtIO block service ready",
                "filesrv: mounted unencrypted RuztFS v0 development volume",
                "rootsrv: supervised native development volume ready",
            ],
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // Damage both checkpoint signatures in this disposable image. The
    // ordinary boot must not format over data or silently replace it with RAM.
    let mut damaged = before;
    damaged[0] ^= 1;
    damaged[4096] ^= 1;
    std::fs::write(&path, &damaged).unwrap();
    let bad_serial = temp.path().join("invalid-volume.log");
    {
        let mut guest = start_guest_with_devices(&boot, &bad_serial, &devices);
        let serial = wait_for_serial(
            &mut guest.child,
            &bad_serial,
            "user process filesrv terminated: exit status 26",
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(
            &serial,
            &[
                "filesrv: invalid native volume refused without modifying media",
                "user process filesrv terminated: exit status 26",
            ],
        );
        assert!(!serial.contains("filesrv: volatile native filesystem ready"));
    }
    assert_eq!(std::fs::read(path).unwrap(), damaged);
}

#[test]
fn test_native_volume_reaps_failed_peers_and_remounts_without_replay() {
    let temp = tempfile::tempdir().unwrap();
    let boot = build_image(
        temp.path(),
        "qemu-rootsrv-test",
        Services::RecoverVolumeConsole,
    );
    let path = temp.path().join("live-remount.img");
    ruzt_image::create(&path, 16).unwrap();
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        path.display()
    );
    let devices = [
        "-machine",
        "q35",
        "-cpu",
        "max",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-drive",
        &drive,
        "-device",
        "virtio-blk-pci,drive=native,addr=5,disable-legacy=on,iommu_platform=on",
    ];
    let serial_path = temp.path().join("remount.log");
    {
        let mut guest = start_guest_with_devices(&boot, &serial_path, &devices);
        let stopped = "rootsrv: native filesystem offline; no further retries this boot";
        let serial = wait_for_serial(
            &mut guest.child,
            &serial_path,
            stopped,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(&serial, &[
            "filesrv: left an accepted block read without a reply receiver",
            "rootsrv: interrupted save returned no success acknowledgement",
            "rootsrv: reaped old block driver and established a fresh session without replay",
            "rootsrv: stale file grant refused and last acknowledged bytes verified without guest reboot",
            "rootsrv: native filesystem remounted with fresh authority; no edit replayed",
            stopped,
        ]);
        assert_eq!(serial.matches("rootsrv: reaped old block driver and established a fresh session without replay").count(), 1);
        monitor(&mut guest.child, "sendkey spc");
        wait_for_serial(
            &mut guest.child,
            &serial_path,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
    }
    let volume = ruzt_image::open_read_only(&path).unwrap();
    let store = volume.store().unwrap();
    let doc = store.lookup(store.root(), "memo").unwrap();
    let info = store.info(doc).unwrap();
    assert_eq!((info.id.0, info.version, info.bytes), (2, 3, 4100));
    let mut out = [0; 4100];
    assert_eq!(store.read(doc, 0, &mut out).unwrap(), (4100, 3));
    assert_eq!(out[..4096], [0x51; 4096]);
    assert_eq!(&out[4096..], b"back");
}

#[test]
fn test_sealed_native_hierarchy_reopens_across_guests_without_accepting_unpublished_tree() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("disposable-sealed.img");
    let materials = sealed::provision(&image);
    std::fs::write(
        temp.path().join("sealed-fixture-key.hex"),
        sealed::hex(&materials),
    )
    .unwrap();
    let boot = build_image(
        temp.path(),
        "qemu-rootsrv-test",
        Services::SealedVolumeConsole,
    );
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        image.display()
    );
    let devices = [
        "-machine",
        "q35",
        "-cpu",
        "max",
        "-device",
        "intel-iommu,caching-mode=on,intremap=on",
        "-drive",
        &drive,
        "-device",
        "virtio-blk-pci,drive=native,addr=5,disable-legacy=on,iommu_platform=on",
    ];
    {
        let log = temp.path().join("sealed-cut.log");
        let mut guest = launch_guest(Command::new("qemu-system-x86_64"), &boot, &log, &devices);
        let marker = "rootsrv: no success for sealed commit whose external root was not published";
        let text = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(&text,&[
            "filesrv: encrypted native volume mounted with disposable QEMU trust fixture",
            "rootsrv: two encrypted documents durably acknowledged through native filesystem RPC",
            "filesrv: sealed checkpoint flushed; fixture interrupted before external publication",
            marker,
        ]);
        assert!(!text.contains("filesrv: volatile native filesystem ready"));
        guest
            .child
            .kill()
            .expect("terminate disposable QEMU without graceful shutdown");
        assert!(!guest.child.wait().unwrap().success());
    }
    sealed::verify(&image, &materials);
    let committed = std::fs::read(&image).unwrap();
    {
        let log = temp.path().join("sealed-reboot.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let marker="rootsrv: fresh guest reopened encrypted document hierarchy, versions and retained generation";
        wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
    }
    assert_eq!(std::fs::read(&image).unwrap(), committed);
    // Authenticate an expected keyring, not merely ciphertext on the disk.
    let mut damaged = committed;
    let keyring = (sealed::PHYSICAL_BLOCKS - 2) as usize * 4096;
    damaged[keyring + 33] ^= 0x20;
    std::fs::write(&image, &damaged).unwrap();
    {
        let log = temp.path().join("sealed-rejected.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let marker = "rootsrv: sealed fixture refused startup; no root granted";
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(
            &serial,
            &[
                "filesrv: sealed volume authentication/provisioning failed; no fallback",
                marker,
            ],
        );
        assert!(!serial.contains("mounted unencrypted"));
        assert!(!serial.contains("volatile native filesystem ready"));
        assert!(!serial.contains("native development volume ready"));
        monitor(&mut guest.child, "sendkey spc");
        wait_for_serial(
            &mut guest.child,
            &log,
            "rootsrv: Space key received",
            Instant::now() + ACTION_TIMEOUT,
        );
    }
    assert_eq!(std::fs::read(image).unwrap(), damaged);
}

#[test]
fn test_sealed_native_normal_unlock_uses_private_budget_without_recovery_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("disposable-normal-unlock.img");
    let materials = sealed::provision(&image);
    std::fs::write(
        temp.path().join("sealed-fixture-key.hex"),
        sealed::hex(&materials),
    )
    .unwrap();
    let boot = build_image(
        temp.path(),
        "qemu-rootsrv-test,unlock-memory",
        Services::SealedNormalVolumeConsole,
    );
    let drive = format!(
        "if=none,id=native,format=raw,cache=writeback,file={}",
        image.display()
    );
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
    ];
    let marker = "rootsrv: no success for sealed commit whose external root was not published";
    {
        let log = temp.path().join("normal-unlock.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let text = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(&text,&[
            "filesrv: normal unlock authenticated with private 64 MiB Argon2id scratch released",
            "filesrv: encrypted native volume mounted with disposable QEMU trust fixture",
            "rootsrv: two encrypted documents durably acknowledged through native filesystem RPC",
            marker,
        ]);
    }
    sealed::verify(&image, &materials);
    let before = std::fs::read(&image).unwrap();
    let mut wrong = materials;
    wrong[80] ^= 0xa5; // change the normal factor; the embedded recovery key stays correct
    std::fs::write(
        temp.path().join("sealed-fixture-key.hex"),
        sealed::hex(&wrong),
    )
    .unwrap();
    let boot = build_image(
        temp.path(),
        "qemu-rootsrv-test,unlock-memory",
        Services::SealedNormalVolumeConsole,
    );
    {
        let log = temp.path().join("normal-unlock-rejected.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let marker = "rootsrv: sealed fixture refused startup; no root granted";
        let text = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(
            &text,
            &[
                "filesrv: sealed volume authentication/provisioning failed; no fallback",
                marker,
            ],
        );
        assert!(!text.contains("encrypted native volume mounted"));
        assert!(!text.contains("volatile native filesystem ready"));
    }
    assert_eq!(std::fs::read(image).unwrap(), before);
}
