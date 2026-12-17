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

fn build(scratch: &Path, features: &str, broker: bool, unlock: Option<&Path>) -> PathBuf {
    // The key-custody fixture compiles disposable passphrase/recovery samples into
    // its root probe; never leave that probe in a shared build cache.
    let build_root = unlock
        .is_none()
        .then(|| std::env::var_os("RUZT_TRUST_BUILD_CACHE"))
        .flatten()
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
        if unlock.is_some() {
            // Isolated TCG fixtures: keep full KDF parameters, but optimize
            // the cryptographic dependencies instead of reducing their cost.
            cargo.args([
                "--config",
                "profile.dev.package.argon2.opt-level=3",
                "--config",
                "profile.dev.package.blake2.opt-level=3",
                "--config",
                "profile.dev.package.sha2.opt-level=3",
            ]);
        }
        if let Some(path) = unlock.filter(|_| directory == "servers") {
            cargo
                .args([
                    "-p",
                    "unlockd",
                    "-p",
                    "trustd",
                    "--features",
                    if broker {
                        "entropyprobe/qemu-unlock-broker,unlockd/fixture-pcr9"
                    } else {
                        "entropyprobe/qemu-enrolled-unlock"
                    },
                ])
                .env("RUZT_UNLOCK_FIXTURE", path);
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
    if broker || unlock.is_some() {
        fs::copy(input.join("trustd"), stage.join("trustd")).expect("stage measured broker");
    }
    if unlock.is_some() {
        fs::copy(input.join("unlockd"), stage.join("unlockd")).expect("stage isolated key worker");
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
    let archive = if stage.join("unlockd").is_file() && stage.join("trustd").is_file() {
        &["rootsrv", "consoled", "trustd", "unlockd"][..]
    } else if stage.join("unlockd").is_file() {
        &["rootsrv", "consoled", "unlockd"][..]
    } else if stage.join("trustd").is_file() {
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
    let deadline = Instant::now()
        + if tweaks.contains(&"768M") {
            Duration::from_secs(240)
        } else {
            WAIT
        };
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
    let stage = build(scratch.path(), "", false, None);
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
    let stage = build(scratch.path(), "qemu-tpm-test", false, None);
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
    let unlock = scratch.path().join("unlock.tmp");
    let seed = prepare_unlock_fixture(&unlock);
    fs::write(scratch.path().join("platform.seed"), seed.as_ref()).unwrap();
    drop(seed);
    let stage = build(
        scratch.path(),
        "qemu-tpm-test,unlock-memory",
        true,
        Some(&unlock),
    );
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
        "-m",
        "768M",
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
        "tpm2_createprimary",
        &["-C", "o", "-G", "rsa", "-c", "primary.ctx"],
    );
    tpm(
        "tpm2_create",
        &[
            "-C",
            "primary.ctx",
            "-L",
            "approved.policy",
            "-a",
            "fixedtpm|fixedparent",
            "-i",
            "platform.seed",
            "-u",
            "secret.pub",
            "-r",
            "secret.priv",
        ],
    );
    fs::remove_file(scratch.path().join("platform.seed")).unwrap();
    tpm("tpm2_flushcontext", &["-t"]);
    tpm(
        "tpm2_load",
        &[
            "-C",
            "primary.ctx",
            "-u",
            "secret.pub",
            "-r",
            "secret.priv",
            "-c",
            "sealed.ctx",
        ],
    );
    tpm("tpm2_flushcontext", &["-t"]);
    tpm(
        "tpm2_evictcontrol",
        &["-C", "o", "-c", "sealed.ctx", "0x81000020"],
    );
    tpm("tpm2_flushcontext", &["-t"]);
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
            serial
                .contains("unlockprobe: actual TPM seed, private Argon2id, and recovery verified"),
            "{serial}"
        );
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
        &["rootsrv", "consoled", "trustd", "unlockd"],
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
    assert!(
        serial.contains("unlockprobe: measured normal unlock rejected"),
        "{serial}"
    );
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

fn prepare_unlock_fixture(path: &Path) -> zeroize::Zeroizing<[u8; 32]> {
    use core::num::NonZeroU64;
    use rand_core::{OsRng, TryRngCore};
    use ruzt_seal::{
        Header, MasterKey, Metadata, NormalKey, Position, RecoveryKey, ScratchBlock, KDF_BLOCKS,
    };
    use zeroize::Zeroizing;
    let mut platform = Zeroizing::new([0; 32]);
    let mut pass = Zeroizing::new([0; 32]);
    OsRng.try_fill_bytes(platform.as_mut()).unwrap();
    OsRng.try_fill_bytes(pass.as_mut()).unwrap();
    let master = MasterKey::generate(&mut OsRng).unwrap();
    let id = master.volume_id();
    let recovery = RecoveryKey::generate(&mut OsRng).unwrap();
    let mut scratch = vec![ScratchBlock::new(); KDF_BLOCKS];
    let normal = NormalKey::derive(id, pass.as_ref(), &platform, &mut scratch).unwrap();
    let header = Header::build(&master, &normal, &recovery).unwrap();
    let mut image = Zeroizing::new([0u8; 4096 + 64 + 16 + 20]);
    image[..8].copy_from_slice(b"RZUNLK01");
    image[8..24].copy_from_slice(&id);
    image[24] = 1;
    image[25..29].copy_from_slice(&0x81000020u32.to_le_bytes());
    image[29..32].copy_from_slice(&[0, 2, 0]);
    image[32..34].copy_from_slice(&32u16.to_le_bytes());
    image[34..234].copy_from_slice(header.as_bytes());
    image[234..266].copy_from_slice(pass.as_ref());
    image[4096..4160].copy_from_slice(recovery.backup_bytes());
    let mut check = *b"proof-only plaintext";
    let tag = master
        .seal_metadata(
            Metadata::Catalog,
            Position {
                generation: NonZeroU64::MIN,
                index: 0,
            },
            &mut check,
        )
        .unwrap();
    image[4160..4176].copy_from_slice(&tag);
    image[4176..].copy_from_slice(&check);
    // Only the disposable authorized probe packs synthetic credentials. The
    // random platform seed is provisioned directly into swtpm, never in initrd.
    fs::write(path, image.as_ref()).unwrap();
    platform
}

#[test]
fn q35_default_custody_requires_enrollment_and_rejects_weaker_operator_input() {
    use ruzt_abi::trust::Enrollment;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use zeroize::Zeroizing;

    let _serial = SERIAL_RUN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let scratch = tempfile::tempdir().unwrap();
    let enrollment = scratch.path().join("enrollment.tmp");
    drop(prepare_unlock_fixture(&enrollment));
    let mut original = Zeroizing::new([0u8; 4096 + 64 + 16 + 20]);
    fs::File::open(&enrollment)
        .unwrap()
        .read_exact(original.as_mut())
        .unwrap();
    let descriptor = Enrollment {
        volume_id: original[8..24].try_into().unwrap(),
        anchor_index: 0x01500020,
        seed_handle: 0x81000020,
        header_hash: Sha256::digest(&original[34..234]).into(),
        anchor_policy: [7; 32], // Public format fixture; this case attaches no TPM.
        recovery_permitted: true,
    };
    fs::OpenOptions::new()
        .append(true)
        .open(&enrollment)
        .unwrap()
        .write_all(&descriptor.encode())
        .unwrap();
    let stage = build(scratch.path(), "unlock-memory", false, Some(&enrollment));
    let boot = image(scratch.path(), &stage, false);
    let marker =
        "unlockprobe: default enrollment authorized recovery and refused missing/altered authority";
    let serial = run(&boot, "max", false, &["-m", "768M"], marker);
    assert!(serial.contains(marker), "{serial}");
}
