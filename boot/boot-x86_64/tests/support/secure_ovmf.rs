//! Build an independently signed test image, then copy the same enrolled
//! firmware variable template into a new file for each guest. Never enroll
//! a physical machine and never execute test keys or an unverified handoff.
use super::*;

pub(super) struct SecureOvmf {
    disk: PathBuf,
    firmware: PathBuf,
    nvram: PathBuf,
    initrd_digest: String,
}

impl SecureOvmf {
    pub(super) fn build(temp: &Path, target: &Path, kernel: &Path, programs: &[&str]) -> Self {
        let firmware = std::env::var_os("OVMF_CODE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                [
                    "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
                    "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd",
                ]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
                .expect("install a Secure Boot OVMF code image or set OVMF_CODE")
            });
        let vars = std::env::var_os("OVMF_VARS")
            .map(PathBuf::from)
            .unwrap_or_else(|| ovmf_firmware().1.to_owned());
        assert!(firmware.is_file() && vars.is_file());
        let private = temp.join("signed-payload");
        std::fs::create_dir(&private).unwrap();
        let stripped_kernel = private.join("kernel.elf");
        let unsigned = kernel.parent().unwrap();
        let strip = |from: &Path, to: &Path| {
            let status = Command::new("llvm-strip")
                .arg("--strip-debug")
                .arg(from)
                .arg("-o")
                .arg(to)
                .status()
                .expect("install llvm-strip");
            assert!(status.success(), "strip disposable signed payload");
        };
        // BIOS and ordinary UEFI use their own inputs. Never strip the cache
        // in place or accidentally change the already measured archive.
        strip(kernel, &stripped_kernel);
        for program in programs {
            strip(&unsigned.join(program), &private.join(program));
        }
        let archive = private.join("initrd.tar");
        let status = Command::new("tar")
            .args([
                "--format=ustar",
                "--mtime=@0",
                "--owner=0",
                "--group=0",
                "-cf",
            ])
            .arg(&archive)
            .arg("-C")
            .arg(&private)
            .arg("--")
            .args(programs)
            .status()
            .expect("pack signed initrd");
        assert!(status.success());
        let output = Command::new("sha256sum")
            .arg(&archive)
            .output()
            .expect("hash immutable archive");
        assert!(output.status.success());
        let hash = std::str::from_utf8(&output.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        let fixture = temp.join("signed-firmware");
        let helper = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/prepare-signed-ovmf-fixture.sh");
        let status = Command::new(helper)
            .arg(stripped_kernel)
            .arg(archive)
            .arg(target)
            .arg(vars)
            .arg(&fixture)
            .status()
            .expect("prepare authenticated fixture image");
        assert!(status.success());
        Self {
            disk: fixture.join("boot.img"),
            firmware,
            nvram: fixture.join("secure.fd"),
            initrd_digest: hash,
        }
    }

    pub(super) fn initrd_digest(&self) -> &str {
        &self.initrd_digest
    }

    pub(super) fn launch(&self, log: &Path, devices: &[&str]) -> Guest {
        let nvram = log.with_extension("nvram");
        std::fs::copy(&self.nvram, &nvram).expect("copy the same enrolled OVMF variable template");
        let mut command = Command::new("qemu-system-x86_64");
        command
            .args([
                "-machine",
                "q35,smm=on",
                "-net",
                "none",
                "-global",
                "driver=cfi.pflash01,property=secure,value=on",
                "-drive",
            ])
            .arg(format!(
                "if=pflash,format=raw,readonly=on,file={}",
                self.firmware.display()
            ))
            .arg("-drive")
            .arg(format!("if=pflash,format=raw,file={}", nvram.display()));
        launch_guest(command, &self.disk, log, devices)
    }
}
