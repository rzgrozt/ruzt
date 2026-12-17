use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(90);
static SERIAL_RUN: Mutex<()> = Mutex::new(());

struct Guest(Child);
impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn build(scratch: &Path, features: &str) -> PathBuf {
    let build_root = std::env::var_os("RUZT_TRUST_BUILD_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| scratch.join("target"));
    assert!(build_root.is_absolute(), "test cache must be absolute");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (directory, packages, features) in [
        (
            "servers",
            ["-p", "entropyprobe", "-p", "consoled"].as_slice(),
            "",
        ),
        (
            "kernel/ruzt-kernel",
            ["--bin", "ruzt-kernel"].as_slice(),
            features,
        ),
    ] {
        let mut cargo = Command::new(env!("CARGO"));
        cargo
            .args([
                "build",
                "--locked",
                "--target",
                "x86_64-unknown-none",
                "--target-dir",
            ])
            .arg(&build_root)
            .args(packages)
            .current_dir(workspace.join(directory));
        if !features.is_empty() {
            cargo.args(["--features", features]);
        }
        let status = cargo.status().expect("build trust fixture");
        assert!(status.success(), "failed to build {packages:?}: {status}");
    }
    let input = build_root.join("x86_64-unknown-none/debug");
    let stage = scratch.join("stage");
    fs::create_dir(&stage).expect("allocate unique fixture build staging");
    for (built, name) in [
        ("entropyprobe", "rootsrv"),
        ("consoled", "consoled"),
        ("ruzt-kernel", "ruzt-kernel"),
    ] {
        fs::copy(input.join(built), stage.join(name)).expect("stage private fixture program");
    }
    stage
}

fn firmware() -> (&'static Path, &'static Path) {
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

fn image(scratch: &Path, stage: &Path, uefi: bool) -> PathBuf {
    let disk = scratch.join(if uefi {
        "trust-uefi.img"
    } else {
        "trust-bios.img"
    });
    let kernel = stage.join("ruzt-kernel");
    let archive = &["rootsrv", "consoled"];
    if uefi {
        boot_x86_64::create_uefi_image(&disk, &kernel, archive)
    } else {
        boot_x86_64::create_image(&disk, &kernel, archive)
    }
    .expect("make disposable guest image");
    disk
}

fn run(disk: &Path, cpu: &str, uefi: bool, tweaks: &[&str], marker: &str) -> String {
    let run = tempfile::tempdir().expect("create separate run directory");
    let log = run.path().join("serial.log");
    let mut qemu = Command::new("qemu-system-x86_64");
    qemu.args(["-machine", "q35", "-cpu", cpu]);
    if uefi {
        let (code, vars) = firmware();
        qemu.args(
            boot_x86_64::ovmf_drives(code, vars, &run.path().join("vars.fd"))
                .expect("copy fresh OVMF variables"),
        );
    }
    let mut guest = Guest(
        qemu.args(tweaks)
            .args([
                "-drive",
                &format!("format=raw,file={}", disk.display()),
                "-display",
                "none",
                "-no-reboot",
                "-serial",
            ])
            .arg(format!("file:{}", log.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start Q35 fixture"),
    );
    let deadline = Instant::now() + WAIT;
    loop {
        let serial = fs::read_to_string(&log).unwrap_or_default();
        if serial.contains(marker)
            || serial.contains("PANIC:")
            || Instant::now() >= deadline
            || guest.0.try_wait().expect("check Q35 fixture").is_some()
        {
            return serial;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn q35_entropy_source_and_disabled_cpuid_fail_closed() {
    let _serial = SERIAL_RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let scratch = tempfile::tempdir().expect("create entropy fixture directory");
    let stage = build(scratch.path(), "");
    for uefi in [false, true] {
        let disk = image(scratch.path(), &stage, uefi);
        for (cpu, mark) in [
            ("max", "entropyprobe: live RDRAND and bounded copy passed"),
            (
                "max,-rdrand",
                "entropyprobe: unavailable source left buffer unchanged",
            ),
        ] {
            let serial = run(&disk, cpu, uefi, &[], mark);
            assert!(
                serial.contains(mark),
                "UEFI={uefi} CPU={cpu} missing marker {mark:?}:\n{serial}"
            );
        }
    }
}

#[test]
#[ignore = "requires swtpm and an installed OVMF firmware image"]
fn q35_swtpm_firmware_and_guest_extend_actual_pcr() {
    let _serial = SERIAL_RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let scratch = tempfile::tempdir().expect("create swtpm fixture directory");
    let stage = build(scratch.path(), "qemu-tpm-test");
    let marker = "TPM fixture: GetRandom and measured initrd PCR9 verified";
    for uefi in [false, true] {
        let disk = image(scratch.path(), &stage, uefi);
        let isolated = tempfile::tempdir().expect("create separate TPM state");
        let state = isolated.path().join("state");
        fs::create_dir(&state).expect("create initial TPM state");
        let socket = isolated.path().join("ctrl");
        let mut tpm = Guest(
            Command::new("swtpm")
                .args([
                    "socket",
                    "--tpm2",
                    "--tpmstate",
                    &format!("dir={}", state.display()),
                    "--ctrl",
                    &format!("type=unixio,path={}", socket.display()),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("start private swtpm socket"),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while !socket.exists() {
            assert!(
                Instant::now() < deadline && tpm.0.try_wait().expect("check swtpm child").is_none(),
                "private swtpm endpoint did not become ready"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let serial = run(
            &disk,
            "max",
            uefi,
            &[
                "-chardev",
                &format!("socket,id=tpmsock,path={}", socket.display()),
                "-tpmdev",
                "emulator,id=tpm0,chardev=tpmsock",
                "-device",
                "tpm-tis,tpmdev=tpm0",
            ],
            marker,
        );
        assert!(
            serial.contains(marker),
            "UEFI={uefi} missing TPM marker:\n{serial}"
        );
    }
}
