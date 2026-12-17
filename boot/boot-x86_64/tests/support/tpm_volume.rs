//! End-to-end real swtpm fixture, never touches host /dev/tpm0. The only
//! disposable secret passed via this fixture belongs to a new test image.
#[path = "tpm_remount.rs"]
mod remount;
#[path = "tpm_strict_reentry.rs"]
mod strict_reentry;

use super::*;
use std::{fs, thread};

#[path = "detached_enrollment.rs"]
mod detached_enrollment;
#[path = "pcr_replay.rs"]
mod pcr_replay;

const INDEX: &str = "0x01500020";
const SHA_PCR: &str = "sha256:9";
const PCR_LOG: &str = "TPM fixture PCR9 SHA-256: ";

struct Measurements {
    initrd: String,
    values: Vec<String>,
}

struct Policy {
    observed: Measurements,
    preflight_events: Option<Vec<pcr_replay::Extend>>,
}
impl Policy {
    fn selection(&self) -> &'static str {
        if self.preflight_events.is_some() {
            pcr_replay::BANK
        } else {
            SHA_PCR
        }
    }
}
const INITRD_LOG: &str = "TPM fixture initrd SHA-256: ";

struct Tpm(Child);
impl Drop for Tpm {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Fixture {
    directory: PathBuf,
    state: PathBuf,
    control: PathBuf,
    server: PathBuf,
}
impl Fixture {
    fn new(path: &Path) -> Self {
        let state = path.join("swtpm-state");
        fs::create_dir(&state).unwrap();
        Self {
            directory: path.to_owned(),
            state,
            control: path.join("fixture-tpm.ctrl"),
            server: path.join("fixture-tpm"),
        }
    }
    fn start(&self, tools_mode: bool) -> Tpm {
        self.start_with_log(tools_mode, None)
    }

    fn start_with_log(&self, tools_mode: bool, trace: Option<&Path>) -> Tpm {
        for p in [&self.control, &self.server] {
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        let mut command = Command::new("swtpm");
        command.args([
            "socket",
            "--tpm2",
            "--tpmstate",
            &format!("dir={},mode=0600", self.state.display()),
            "--ctrl",
            &format!("type=unixio,path={},mode=0600", self.control.display()),
        ]);
        if let Some(trace) = trace {
            assert!(!tools_mode, "trace only the fresh, unprovisioned guest");
            command.args(["--log", &format!("file={},level=20", trace.display())]);
        }
        if tools_mode {
            command.args([
                "--server",
                &format!("type=unixio,path={},mode=0600", self.server.display()),
                "--flags",
                "not-need-init,startup-clear",
            ]);
        }
        let mut process = Tpm(command
            .stdout(Stdio::null())
            .spawn()
            .expect("start isolated swtpm"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.control.exists() || (tools_mode && !self.server.exists()) {
            assert!(Instant::now() < deadline && process.0.try_wait().unwrap().is_none());
            thread::sleep(Duration::from_millis(15));
        }
        process
    }
    fn tool(&self, command: &str, args: &[&str]) {
        let result = Command::new(command)
            .args(args)
            .env(
                "TPM2TOOLS_TCTI",
                format!("swtpm:path={}", self.server.display()),
            )
            .current_dir(&self.directory)
            .output()
            .expect("swtpm tpm2-tools fixture command");
        assert!(
            result.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    fn select_pcr(&self, policy: &Policy) {
        if let Some(events) = &policy.preflight_events {
            for event in events {
                self.tool(
                    "tpm2_pcrextend",
                    &[&format!(
                        "{}:sha256={}",
                        event.index,
                        sealed::hex(&event.digest)
                    )],
                );
            }
        } else {
            self.tool(
                "tpm2_pcrextend",
                &[&format!("9:sha256={}", policy.observed.initrd)],
            );
        }
        self.tool("tpm2_pcrread", &[policy.selection(), "-o", "current.pcr"]);
        assert_eq!(
            sealed::hex(&fs::read(self.directory.join("current.pcr")).unwrap()),
            policy.observed.values.concat(),
            "every replayed PCR must equal the real firmware/guest measurement"
        );
    }
    fn enroll(&self, policy: &Policy, root: &[u8; 48], unseal: Option<&[u8]>) {
        let _tpm = self.start(true);
        self.select_pcr(policy);
        fs::write(self.directory.join("first-root"), root).unwrap();
        self.tool("tpm2_getrandom", &["32", "-o", "owner.auth"]);
        self.tool("tpm2_changeauth", &["-c", "o", "file:owner.auth"]);
        self.tool(
            "tpm2_createpolicy",
            &[
                "--policy-pcr",
                "-l",
                policy.selection(),
                "-f",
                "current.pcr",
                "-L",
                "tree.policy",
            ],
        );
        self.tool(
            "tpm2_nvdefine",
            &[
                INDEX,
                "-C",
                "o",
                "-P",
                "file:owner.auth",
                "-s",
                "48",
                "-a",
                "policyread|policywrite|writeall",
                "-L",
                "tree.policy",
            ],
        );
        self.tool(
            "tpm2_startauthsession",
            &["--policy-session", "-S", "tree.session"],
        );
        self.tool(
            "tpm2_policypcr",
            &["-S", "tree.session", "-l", policy.selection()],
        );
        self.tool(
            "tpm2_nvwrite",
            &[
                INDEX,
                "-C",
                INDEX,
                "-P",
                "session:tree.session",
                "-i",
                "first-root",
            ],
        );
        self.tool("tpm2_flushcontext", &["tree.session"]);
        if let Some(secret) = unseal {
            assert_eq!(secret.len(), 32);
            let source = self.directory.join("ephemeral-unseal.bin");
            fs::write(&source, secret).unwrap();
            self.tool(
                "tpm2_createprimary",
                &[
                    "-C",
                    "o",
                    "-P",
                    "file:owner.auth",
                    "-G",
                    "rsa",
                    "-c",
                    "primary.ctx",
                ],
            );
            self.tool(
                "tpm2_create",
                &[
                    "-C",
                    "primary.ctx",
                    "-L",
                    "tree.policy",
                    "-a",
                    "fixedtpm|fixedparent",
                    "-i",
                    "ephemeral-unseal.bin",
                    "-u",
                    "unseal.pub",
                    "-r",
                    "unseal.priv",
                ],
            );
            fs::remove_file(source).unwrap();
            self.tool("tpm2_flushcontext", &["-t"]);
            self.tool(
                "tpm2_createprimary",
                &[
                    "-C",
                    "o",
                    "-P",
                    "file:owner.auth",
                    "-G",
                    "rsa",
                    "-c",
                    "primary.ctx",
                ],
            );
            self.tool(
                "tpm2_load",
                &[
                    "-C",
                    "primary.ctx",
                    "-u",
                    "unseal.pub",
                    "-r",
                    "unseal.priv",
                    "-c",
                    "unseal.ctx",
                ],
            );
            // Loading saved contexts may occupy the few hardware transient
            // slots. Drop live copies before restoring the saved sealed object
            // for EvictControl, rather than relying on a resource manager.
            self.tool("tpm2_flushcontext", &["-t"]);
            self.tool(
                "tpm2_evictcontrol",
                &[
                    "-C",
                    "o",
                    "-P",
                    "file:owner.auth",
                    "-c",
                    "unseal.ctx",
                    "0x81000020",
                ],
            );
            self.tool("tpm2_flushcontext", &["-t"]);
        }
    }
    fn commitment(&self, policy: &Policy) -> Vec<u8> {
        let _tpm = self.start(true);
        self.select_pcr(policy);
        self.tool(
            "tpm2_startauthsession",
            &["--policy-session", "-S", "tree.session"],
        );
        self.tool(
            "tpm2_policypcr",
            &["-S", "tree.session", "-l", policy.selection()],
        );
        self.tool(
            "tpm2_nvread",
            &[
                INDEX,
                "-C",
                INDEX,
                "-P",
                "session:tree.session",
                "-s",
                "48",
                "-o",
                "selected-root",
            ],
        );
        self.tool("tpm2_flushcontext", &["tree.session"]);
        fs::read(self.directory.join("selected-root")).unwrap()
    }
}
fn measurements(serial: &str, signed: bool) -> Measurements {
    let digest = |name| {
        let value = serial
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .expect("measurement marker");
        assert!(value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()));
        value.to_owned()
    };
    let values = if signed {
        assert!(serial.contains("Ruzt: admitted authenticated EFI capsule"));
        [
            "TPM fixture PCR4 SHA-256: ",
            "TPM fixture PCR7 SHA-256: ",
            PCR_LOG,
        ]
        .into_iter()
        .map(digest)
        .collect()
    } else {
        vec![digest(PCR_LOG)]
    };
    Measurements {
        initrd: digest(INITRD_LOG),
        values,
    }
}

#[test]
#[ignore = "requires swtpm and tpm2-tools (private simulator only)"]
fn test_real_tpm_anchor_rejects_a_complete_stale_encrypted_disk() {
    run(false, SignedMode::None);
}

#[test]
#[ignore = "requires swtpm and tpm2-tools (private simulator only)"]
fn test_real_tpm_unseal_opens_native_files_and_refuses_disk_rollback() {
    run(true, SignedMode::None);
}

#[test]
#[ignore = "requires private swtpm, tpm2-tools, and the disposable Secure Boot OVMF fixture tools"]
fn test_authenticated_uefi_pcr_policy_unseal_mount_and_rollback() {
    run(true, SignedMode::Fixture);
}

#[test]
#[ignore = "requires private swtpm, tpm2-tools, OpenSSL and the signed OVMF tools"]
fn test_strict_signed_enrollment_controls_native_storage_mount() {
    run(true, SignedMode::Strict);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedMode {
    None,
    Fixture,
    Strict,
    StrictReentry,
}

fn run(unseal: bool, mode: SignedMode) {
    let signed = mode != SignedMode::None;
    let strict = matches!(mode, SignedMode::Strict | SignedMode::StrictReentry);
    let reentry = mode == SignedMode::StrictReentry;
    let admitted_root = if strict {
        "rootsrv: verified enrollment and active TPM commitment authorized sealed filesrv"
    } else {
        "rootsrv: TPM-backed anchor authorized a fresh filesrv root"
    };
    let temp = tempfile::tempdir().unwrap();
    let fixture = Fixture::new(temp.path());
    let image = temp.path().join("disposable-tpm-sealed.img");
    let unlock = sealed::provision(&image);
    let initial = sealed::take_fixture_anchor(&image);
    let issuer = strict.then(|| {
        // The descriptor cannot exist yet: its TPM policy digest depends on
        // the upcoming verified boot. Pin only independently selected public
        // values in the build before the archive/EFI capsule is signed.
        let issuer =
            detached_enrollment::Issuer::new(temp.path(), unlock[..16].try_into().unwrap());
        fs::write(
            temp.path().join("strict-public-key.hex"),
            sealed::hex(&issuer.key_bytes),
        )
        .unwrap();
        fs::write(
            temp.path().join("strict-realm.hex"),
            sealed::hex(&issuer.scope.realm_id),
        )
        .unwrap();
        issuer
    });
    let mut secure = None;
    let boot = if signed {
        fs::write(
            temp.path().join("fixture-header.hex"),
            sealed::hex(&sealed::fixture_header(&image)),
        )
        .unwrap();
        secure = Some(with_guest_artifacts(
            temp.path(),
            "qemu-rootsrv-test,qemu-tpm-read-boot-pcrs,unlock-memory",
            match mode {
                SignedMode::StrictReentry => Services::TpmStrictReentryVolumeConsole,
                SignedMode::Strict => Services::TpmStrictSignedVolumeConsole,
                _ => Services::TpmSignedVolumeConsole,
            },
            |target, kernel, programs| {
                secure_ovmf::SecureOvmf::build(temp.path(), target, kernel, programs)
            },
        ));
        None
    } else if unseal {
        fs::write(
            temp.path().join("fixture-header.hex"),
            sealed::hex(&sealed::fixture_header(&image)),
        )
        .unwrap();
        Some(build_image(
            temp.path(),
            "qemu-rootsrv-test,qemu-tpm-test,unlock-memory",
            Services::TpmUnsealVolumeConsole,
        ))
    } else {
        let custody = sealed::fixture_custody(&image, &unlock);
        fs::write(
            temp.path().join("fixture-custody.hex"),
            sealed::hex(custody.as_ref()),
        )
        .unwrap();
        Some(build_image(
            temp.path(),
            "qemu-rootsrv-test,qemu-tpm-test",
            Services::TpmSealedVolumeConsole,
        ))
    };
    let mut before = fs::read(&image).unwrap();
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
    let launch = |log: &Path| {
        if let Some(secure) = &secure {
            // The signed fixture owns its SMM-enabled machine definition.
            secure.launch(log, &devices[2..])
        } else {
            launch_guest(
                Command::new("qemu-system-x86_64"),
                boot.as_ref().unwrap(),
                log,
                &devices,
            )
        }
    };
    let trace = temp.path().join("preflight-tpm.trace");
    let observed = {
        let _tpm = fixture.start_with_log(false, signed.then_some(trace.as_path()));
        let log = temp.path().join("pcr-enrollment.log");
        let mut guest = launch(&log);
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            "TPM fixture: GetRandom and measured initrd PCR9 verified",
            Instant::now() + BOOT_TIMEOUT,
        );
        measurements(&serial, signed)
    };
    let preflight_events = if let Some(secure) = &secure {
        assert_eq!(observed.initrd, secure.initrd_digest());
        let events = pcr_replay::decode(&fs::read_to_string(&trace).unwrap())
            .expect("capture the authenticated firmware and guest PCR inputs");
        let last = events.iter().rev().find(|ext| ext.index == 9).unwrap();
        assert_eq!(
            sealed::hex(&last.digest),
            observed.initrd,
            "PCR9 measured the admitted archive"
        );
        Some(events)
    } else {
        None
    };
    let policy = Policy {
        observed,
        preflight_events,
    };
    fixture.enroll(&policy, &initial, unseal.then_some(&unlock[80..112]));
    let public_block = if let Some(issuer) = issuer {
        let header = sealed::fixture_header(&image);
        let enrollment = ruzt_abi::trust::Enrollment {
            volume_id: issuer.scope.volume_id,
            anchor_index: 0x0150_0020,
            seed_handle: 0x8100_0020,
            header_hash: detached_enrollment::header_digest(&header),
            anchor_policy: fs::read(temp.path().join("tree.policy"))
                .unwrap()
                .try_into()
                .expect("exact TPM public authPolicy digest"),
            recovery_permitted: false,
        };
        let record = issuer.issue(enrollment);
        let verify_refused =
            |name: &str| {
                let before = fs::read(&image).unwrap();
                {
                    let _tpm = fixture.start(false);
                    let log = temp.path().join(name);
                    let mut guest = launch(&log);
                    let serial = wait_for_serial(
                        &mut guest.child,
                        &log,
                        "rootsrv: press Space to test keyboard input",
                        Instant::now() + BOOT_TIMEOUT,
                    );
                    assert_markers(&serial, &[
                    "rootsrv: detached enrollment refused before credential or native root",
                    "rootsrv: encrypted filesrv refused TPM-backed startup; no root granted",
                ]);
                    let observed = measurements(&serial, true);
                    assert_eq!(observed.initrd, policy.observed.initrd);
                    assert_eq!(observed.values, policy.observed.values);
                    for forbidden in [
                        "unlockd process created",
                        "trustd process created",
                        "filesrv: sealed native volume verified",
                        "filesrv: volatile native filesystem ready",
                    ] {
                        assert!(!serial.contains(forbidden), "{name}: {forbidden}\n{serial}");
                    }
                }
                assert_eq!(
                    fs::read(&image).unwrap(),
                    before,
                    "refusal must not modify media"
                );
                assert_eq!(
                    fixture.commitment(&policy),
                    initial,
                    "refusal must not mutate TPM root"
                );
            };
        assert_eq!(
            detached_enrollment::get(&image, sealed::PHYSICAL_BLOCKS),
            [0; detached_enrollment::BLOCK_BYTES]
        );
        if !reentry {
            verify_refused("strict-missing-enrollment.log");
            let mut bad = record;
            bad[ruzt_enrollment::RECORD_BYTES - 1] ^= 1;
            detached_enrollment::put(
                &image,
                sealed::PHYSICAL_BLOCKS,
                &detached_enrollment::wrap(bad),
            );
            verify_refused("strict-corrupt-enrollment.log");
        }
        let valid = detached_enrollment::wrap(record);
        detached_enrollment::put(&image, sealed::PHYSICAL_BLOCKS, &valid);
        // Retain the valid authority record for the stale-volume trial so
        // refusal must come from the TPM commitment, not a missing descriptor.
        before = fs::read(&image).unwrap();
        valid
    } else {
        [0; detached_enrollment::BLOCK_BYTES]
    };

    if reentry {
        strict_reentry::verify(&fixture, &policy, &image, &unlock, &public_block, launch);
        return;
    }
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("tpm-cut.log");
        let mut guest = launch(&log);
        let marker = "rootsrv: no success for sealed commit whose external root was not published";
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        let observed = measurements(&serial, signed);
        assert_eq!(observed.initrd, policy.observed.initrd);
        assert_eq!(observed.values, policy.observed.values);
        if unseal {
            assert_markers(
                &serial,
                &[
                    "unlockd process created, entering user mode...",
                    "user process unlockd terminated: exit status 0",
                    "trustd process created, entering user mode...",
                    "filesrv: sealed native volume verified through an authorized broker",
                ],
            );
        }
        assert_markers(&serial,&[
            "filesrv: sealed native volume verified through an authorized broker",
            admitted_root,
            "rootsrv: two encrypted documents durably acknowledged through native filesystem RPC",
            "filesrv: sealed checkpoint flushed; fixture interrupted before external publication",
            marker,
        ]);
        guest.child.kill().unwrap();
        assert!(!guest.child.wait().unwrap().success());
    }
    let latest = fixture.commitment(&policy);
    assert_ne!(latest.as_slice(), &initial[..]);
    let live = ruzt_volume::sealed::Commitment::from_trusted_bytes(&latest).unwrap();
    assert_eq!(
        live.sequence().get(),
        7,
        "unacknowledged checkpoint must not advance TPM root"
    );
    if strict {
        sealed::verify_tpm_selected_with_public_block(&image, &unlock, &latest, &public_block);
    } else {
        sealed::verify_tpm_selected(&image, &unlock, &latest);
    }
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("tpm-reboot.log");
        let mut guest = launch(&log);
        let serial = wait_for_serial(&mut guest.child,&log,
            "rootsrv: fresh guest reopened encrypted document hierarchy, versions and retained generation",Instant::now()+BOOT_TIMEOUT);
        assert_eq!(measurements(&serial, signed).values, policy.observed.values);
    }
    // Roll back all sectors, including the keyring. The distinct TPM state
    // still selects the current authoritative root, not the stale disk.
    fs::write(&image, &before).unwrap();
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("tpm-rollback.log");
        let mut guest = launch(&log);
        let marker = "rootsrv: encrypted filesrv refused TPM-backed startup; no root granted";
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_markers(
            &serial,
            &[
                "filesrv: no authorized sealed volume; refusing disk and plaintext fallback",
                marker,
            ],
        );
        assert_eq!(measurements(&serial, signed).values, policy.observed.values);
        assert!(!serial.contains(admitted_root));
    }
    assert_eq!(fs::read(image).unwrap(), before);
    assert_eq!(fixture.commitment(&policy), latest);
}
