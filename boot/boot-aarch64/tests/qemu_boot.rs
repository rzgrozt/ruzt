//! Explicit opt-in so the x86 test lane need not install the ARM emulator.
use std::{path::Path, process::Command};

#[test]
#[ignore = "requires qemu-system-aarch64 and the aarch64-unknown-none-softfloat target"]
fn boots_el1_and_loads_a_native_elf_in_el0() {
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
            "-p",
            "aarch64-probe",
            "--target",
            TARGET,
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()
        .expect("start AArch64 cross-build");
    assert!(build.success(), "AArch64 cross-build: {build}");

    let program = std::fs::read(target_dir.join(TARGET).join("debug/aarch64-probe"))
        .expect("read separately linked native user ELF");
    let mut handoff = Vec::from(b"RZARMELF");
    handoff.extend(
        u32::try_from(program.len())
            .expect("probe ELF size")
            .to_le_bytes(),
    );
    handoff.extend(0u32.to_le_bytes());
    handoff.extend(program);
    let package = target_dir.join(format!("initial-{}.image", std::process::id()));
    std::fs::write(&package, handoff).expect("stage ELF handoff bytes");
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
        .arg("-device")
        .arg(format!(
            "loader,file={},addr=0x40400000,force-raw=on",
            package.display()
        ))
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
        "ruzt-aarch64: staged separate native ELF at 0x401e0000",
        "ruzt-aarch64: EL1 MMU active with Device PL011 and W^X image pages",
        "ruzt-aarch64: synchronous exception returned to EL1",
        "ruzt-aarch64: GICv3 delivered and rearmed the virtual timer twice",
        "ruzt-aarch64: two EL1 stacks resumed both continuations",
        "ruzt-aarch64: native ELF verified data, denied rights and returned through SVC",
        "ruzt-aarch64: two TTBR0 roots kept same-VA pages and grants isolated",
        "ruzt-aarch64: native ELF synchronous fault contained in EL1",
        "\nAB\nruzt-aarch64: EL0 timer preempted one ELF, ran its peer, and restored the saved task",
        "\nA\nruzt-aarch64: preempted ELF resumed after its peer faulted",
        "ruzt-aarch64: bootstrap complete",
    ] {
        let Some((_, rest)) = next.split_once(marker) else {
            panic!("missing or out-of-order marker {marker:?}:\n{serial}\n{errors}");
        };
        next = rest;
    }
    eprintln!("{serial}");
}
