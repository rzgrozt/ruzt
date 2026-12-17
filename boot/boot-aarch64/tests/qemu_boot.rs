//! Explicit opt-in so the x86 test lane need not install the ARM emulator.
use std::{path::Path, process::Command};

#[test]
#[ignore = "requires qemu-system-aarch64 and the aarch64-unknown-none-softfloat target"]
fn boots_el1_with_mmu_uart_and_returning_exception() {
    const TARGET: &str = "aarch64-unknown-none-softfloat";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target_dir = root.join("target/aarch64-qemu");
    let build = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args([
            "build",
            "--locked",
            "-p",
            "boot-aarch64",
            "--target",
            TARGET,
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()
        .expect("start AArch64 cross-build");
    assert!(build.success(), "AArch64 cross-build: {build}");

    let qemu =
        std::env::var_os("QEMU_SYSTEM_AARCH64").unwrap_or_else(|| "qemu-system-aarch64".into());
    let output = Command::new("timeout")
        .args(["15s"])
        .arg(qemu)
        .args([
            "-machine",
            "virt,secure=off,virtualization=off,gic-version=3",
            "-nodefaults",
            "-cpu",
            "cortex-a57",
            "-m",
            "128M",
            "-smp",
            "1",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-kernel",
        ])
        .arg(target_dir.join(TARGET).join("debug/boot-aarch64"))
        .output()
        .expect("run qemu-system-aarch64 through timeout");
    let serial = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "QEMU {}\n{serial}\n{errors}",
        output.status
    );
    let mut next = serial.as_ref();
    for marker in [
        "ruzt-aarch64: entered EL1 on QEMU virt",
        "ruzt-aarch64: FDT RAM 0x40000000..0x48000000, GICv3 redistributor at 0x80a0000, virtual timer INTID 27",
        "ruzt-aarch64: EL1 MMU active with Device PL011 and W^X image pages",
        "ruzt-aarch64: synchronous exception returned to EL1",
        "ruzt-aarch64: GICv3 delivered and rearmed the virtual timer twice",
        "ruzt-aarch64: two EL1 stacks resumed both continuations",
        "ruzt-aarch64: EL0 SVC returned and Exit resumed EL1",
        "ruzt-aarch64: EL0 synchronous fault contained in EL1",
        "ruzt-aarch64: bootstrap complete",
    ] {
        let Some((_, rest)) = next.split_once(marker) else {
            panic!("missing or out-of-order marker {marker:?}:\n{serial}\n{errors}");
        };
        next = rest;
    }
    eprintln!("{serial}");
}
