//! End-to-end real swtpm fixture, never touches host /dev/tpm0. The only
//! disposable secret passed via this fixture belongs to a new test image.
#[path = "tpm_remount.rs"]
mod remount;

use super::*;
use std::{fs, thread};

const INDEX: &str = "0x01500020";
const SHA_PCR: &str = "sha256:9";
const PCR_LOG: &str = "TPM fixture PCR9 SHA-256: ";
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
    fn select_pcr(&self, initrd: &str, pcr: &str) {
        self.tool("tpm2_pcrextend", &[&format!("9:sha256={initrd}")]);
        self.tool("tpm2_pcrread", &[SHA_PCR, "-o", "current.pcr"]);
        assert_eq!(
            sealed::hex(&fs::read(self.directory.join("current.pcr")).unwrap()),
            pcr,
            "host PCR replay must match the actual enrollment measurement"
        );
    }
    fn enroll(&self, initrd: &str, pcr: &str, root: &[u8; 48], unseal: Option<&[u8]>) {
        let _tpm = self.start(true);
        self.select_pcr(initrd, pcr);
        fs::write(self.directory.join("first-root"), root).unwrap();
        self.tool("tpm2_getrandom", &["32", "-o", "owner.auth"]);
        self.tool("tpm2_changeauth", &["-c", "o", "file:owner.auth"]);
        self.tool(
            "tpm2_createpolicy",
            &[
                "--policy-pcr",
                "-l",
                SHA_PCR,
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
        self.tool("tpm2_policypcr", &["-S", "tree.session", "-l", SHA_PCR]);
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
    fn commitment(&self, initrd: &str, pcr: &str) -> Vec<u8> {
        let _tpm = self.start(true);
        self.select_pcr(initrd, pcr);
        self.tool(
            "tpm2_startauthsession",
            &["--policy-session", "-S", "tree.session"],
        );
        self.tool("tpm2_policypcr", &["-S", "tree.session", "-l", SHA_PCR]);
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
fn measurements(serial: &str) -> (String, String) {
    let digest = |name| {
        let value = serial
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .expect("measurement marker");
        assert!(value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()));
        value.to_owned()
    };
    (digest(INITRD_LOG), digest(PCR_LOG))
}

#[test]
#[ignore = "requires swtpm and tpm2-tools (private simulator only)"]
fn test_real_tpm_anchor_rejects_a_complete_stale_encrypted_disk() {
    run(false);
}

#[test]
#[ignore = "requires swtpm and tpm2-tools (private simulator only)"]
fn test_real_tpm_unseal_opens_native_files_and_refuses_disk_rollback() {
    run(true);
}

fn run(unseal: bool) {
    let temp = tempfile::tempdir().unwrap();
    let fixture = Fixture::new(temp.path());
    let image = temp.path().join("disposable-tpm-sealed.img");
    let unlock = sealed::provision(&image);
    let initial = sealed::take_fixture_anchor(&image);
    let boot = if unseal {
        fs::write(
            temp.path().join("fixture-header.hex"),
            sealed::hex(&sealed::fixture_header(&image)),
        )
        .unwrap();
        build_image(
            temp.path(),
            "qemu-rootsrv-test,qemu-tpm-test,unlock-memory",
            Services::TpmUnsealVolumeConsole,
        )
    } else {
        let custody = sealed::fixture_custody(&image, &unlock);
        fs::write(
            temp.path().join("fixture-custody.hex"),
            sealed::hex(custody.as_ref()),
        )
        .unwrap();
        build_image(
            temp.path(),
            "qemu-rootsrv-test,qemu-tpm-test",
            Services::TpmSealedVolumeConsole,
        )
    };
    let before = fs::read(&image).unwrap();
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
    let (initrd, pcr) = {
        let _tpm = fixture.start(false);
        let log = temp.path().join("pcr-enrollment.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            "TPM fixture: GetRandom and measured initrd PCR9 verified",
            Instant::now() + BOOT_TIMEOUT,
        );
        measurements(&serial)
    };
    fixture.enroll(&initrd, &pcr, &initial, unseal.then_some(&unlock[80..112]));
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("tpm-cut.log");
        let mut guest = launch_guest(Command::new("qemu-system-x86_64"), &boot, &log, &devices);
        let marker = "rootsrv: no success for sealed commit whose external root was not published";
        let serial = wait_for_serial(
            &mut guest.child,
            &log,
            marker,
            Instant::now() + BOOT_TIMEOUT,
        );
        assert_eq!(measurements(&serial), (initrd.clone(), pcr.clone()));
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
            "rootsrv: TPM-backed anchor authorized a fresh filesrv root",
            "rootsrv: two encrypted documents durably acknowledged through native filesystem RPC",
            "filesrv: sealed checkpoint flushed; fixture interrupted before external publication",
            marker,
        ]);
        guest.child.kill().unwrap();
        assert!(!guest.child.wait().unwrap().success());
    }
    let latest = fixture.commitment(&initrd, &pcr);
    assert_ne!(latest.as_slice(), &initial[..]);
    let live = ruzt_volume::sealed::Commitment::from_trusted_bytes(&latest).unwrap();
    assert_eq!(
        live.sequence().get(),
        7,
        "unacknowledged checkpoint must not advance TPM root"
    );
    sealed::verify_tpm_selected(&image, &unlock, &latest);
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("tpm-reboot.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
        wait_for_serial(&mut guest.child,&log,
            "rootsrv: fresh guest reopened encrypted document hierarchy, versions and retained generation",Instant::now()+BOOT_TIMEOUT);
    }
    // Roll back all sectors, including the keyring. The distinct TPM state
    // still selects the current authoritative root, not the stale disk.
    fs::write(&image, &before).unwrap();
    {
        let _tpm = fixture.start(false);
        let log = temp.path().join("tpm-rollback.log");
        let mut guest = start_guest_with_devices(&boot, &log, &devices);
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
        assert!(!serial.contains("TPM-backed anchor authorized a fresh filesrv root"));
    }
    assert_eq!(fs::read(image).unwrap(), before);
    assert_eq!(fixture.commitment(&initrd, &pcr), latest);
}
