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

fn build(scratch: &Path, features: &str, broker: bool) -> PathBuf {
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
        if broker && directory == "servers" {
            cargo.args([
                "-p",
                "trustd",
                "--features",
                "entropyprobe/qemu-trust-broker,trustd/fixture-pcr9",
            ]);
        }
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
    if broker {
        fs::copy(input.join("trustd"), stage.join("trustd")).expect("stage measured broker");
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
    let archive = if stage.join("trustd").is_file() {
        &["rootsrv", "consoled", "trustd"][..]
    } else {
        &["rootsrv", "consoled"][..]
    };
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
            || serial.lines().any(|l| l.contains("PANIC:")) && serial.ends_with("\n")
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
    let stage = build(scratch.path(), "", false);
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
    let stage = build(scratch.path(), "qemu-tpm-test", false);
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

#[test]
#[ignore = "requires real swtpm and tpm2-tools to provision a private emulated TPM"]
fn q35_measured_broker_publishes_real_nv_and_rejects_a_changed_initrd() {
    use std::io::Write;
    let _serial = SERIAL_RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let scratch = tempfile::tempdir().unwrap();
    let stage = build(scratch.path(), "qemu-tpm-test", true);
    let original = image(scratch.path(), &stage, false);
    let state = scratch.path().join("state");
    fs::create_dir(&state).unwrap();
    let socket = scratch.path().join("tpm");
    let control = scratch.path().join("tpm.ctrl");
    let start_emulator = |provision: bool| {
        let mut command = Command::new("swtpm");
        command.args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={},mode=0600", state.display()),
            "--ctrl",
            &format!("type=unixio,path={},mode=0600", control.display()),
        ]);
        if provision {
            command.args([
                "--server",
                &format!("type=unixio,path={},mode=0600", socket.display()),
                "--flags",
                "not-need-init,startup-clear",
            ]);
        }
        let mut emulator = Guest(
            command
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("start isolated swtpm"),
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while !control.exists() || (provision && !socket.exists()) {
            assert!(Instant::now() < deadline && emulator.0.try_wait().unwrap().is_none());
            thread::sleep(Duration::from_millis(10));
        }
        emulator
    };
    let stop_emulator = |mut emulator: Guest| {
        let id = emulator.0.id();
        let termination = Command::new("kill")
            .args(["-TERM", &id.to_string()])
            .status()
            .unwrap();
        assert!(termination.success());
        let _ = emulator.0.wait().unwrap();
        assert!(!socket.exists() && !control.exists());
    };
    let emulator = start_emulator(false);
    let chardev = format!("socket,id=tpm,path={}", control.display());
    let tweaks = [
        "-chardev",
        &chardev,
        "-tpmdev",
        "emulator,id=tpm0,chardev=tpm",
        "-device",
        "tpm-tis,tpmdev=tpm0",
    ];
    // Enrollment is against the first *observed* running guest PCR, not an expected fake value.
    let enrollment = "TPM fixture: GetRandom and measured initrd PCR9 verified";
    let serial = run(&original, "max", false, &tweaks, enrollment);
    assert!(
        serial.contains(enrollment),
        "failed measurement enrollment:\n{serial}"
    );
    let guest_pcr = serial
        .lines()
        .find_map(|line| line.strip_prefix("TPM fixture PCR9 SHA-256: "))
        .expect("public PCR value");
    assert_eq!(guest_pcr.len(), 64);
    let initrd = serial
        .lines()
        .find_map(|line| line.strip_prefix("TPM fixture initrd SHA-256: "))
        .expect("public initrd measurement");
    assert_eq!(initrd.len(), 64);
    stop_emulator(emulator);
    let provisioning = start_emulator(true);
    let tpm = |tool: &str, args: &[&str]| {
        let result = Command::new(tool)
            .env("TPM2TOOLS_TCTI", format!("swtpm:path={}", socket.display()))
            .current_dir(scratch.path())
            .args(args)
            .output()
            .expect("run provisioning tool against private swtpm");
        assert!(
            result.status.success(),
            "{tool} {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    tpm("tpm2_pcrextend", &[&format!("9:sha256={initrd}")]);
    tpm("tpm2_pcrread", &["sha256:9", "-o", "observed.pcr"]);
    let observed = fs::read(scratch.path().join("observed.pcr")).unwrap();
    let observed = observed
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(
        guest_pcr, observed,
        "enrollment must refer to the exact QEMU measurement"
    );
    tpm(
        "tpm2_createpolicy",
        &[
            "--policy-pcr",
            "-l",
            "sha256:9",
            "-f",
            "observed.pcr",
            "-L",
            "approved.policy",
        ],
    );
    tpm(
        "tpm2_nvdefine",
        &[
            "0x01500020",
            "-C",
            "o",
            "-s",
            "48",
            "-a",
            "policyread|policywrite|writeall",
            "-L",
            "approved.policy",
        ],
    );
    tpm(
        "tpm2_startauthsession",
        &["--policy-session", "-S", "provision.session"],
    );
    tpm(
        "tpm2_policypcr",
        &["-S", "provision.session", "-l", "sha256:9"],
    );
    fs::write(scratch.path().join("initial"), [0u8; 48]).unwrap();
    tpm(
        "tpm2_nvwrite",
        &[
            "0x01500020",
            "-C",
            "0x01500020",
            "-P",
            "session:provision.session",
            "-i",
            "initial",
        ],
    );
    tpm("tpm2_flushcontext", &["provision.session"]);
    stop_emulator(provisioning);

    for marker in [
        "trustprobe: TPM NV commit and stale CAS rejection verified",
        "trustprobe: TPM NV committed root recovered after reboot",
    ] {
        let emulator = start_emulator(false);
        let serial = run(&original, "max", false, &tweaks, marker);
        stop_emulator(emulator);
        assert!(
            serial.contains(marker),
            "broker failed {marker:?}:\n{serial}"
        );
    }
    // Alter only the measured bytes in the disposable second image, without making
    // the trusted service's ELF layout or behavior invalid.
    fs::OpenOptions::new()
        .append(true)
        .open(stage.join("consoled"))
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let changed = scratch.path().join("tampered.img");
    boot_x86_64::create_image(
        &changed,
        &stage.join("ruzt-kernel"),
        &["rootsrv", "consoled", "trustd"],
    )
    .unwrap();
    let emulator = start_emulator(false);
    let serial = run(
        &changed,
        "max",
        false,
        &tweaks,
        "trustprobe: changed boot rejected",
    );
    stop_emulator(emulator);
    // 0x99d: TPM_RC_POLICY_FAIL in the first session, NOT arbitrary I/O failure.
    assert!(
        serial.contains("trusted NV initial read: Tpm(2461)"),
        "wrong initial refusal:\n{serial}"
    );
    assert!(
        !serial.contains("trustprobe: TPM NV committed root recovered"),
        "{serial}"
    );
}
