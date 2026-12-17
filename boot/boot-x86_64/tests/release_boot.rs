//! Exercise ordinary optimized binaries, not the feature-gated kernel fixtures.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use boot_x86_64::{GPU_DEVICE, INPUT_DEVICES, IOMMU_DEVICE, PROGRAMS};

#[path = "support/ppm.rs"]
mod ppm;
const READY: &str = "rootsrv: press Space to test keyboard input";
const KEY_RECEIVED: &str = "rootsrv: Space key received";

#[test]
fn ordinary_release_bios_and_uefi_accept_native_and_legacy_input() {
    let work = tempfile::tempdir().expect("create private release test directory");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cache = std::env::var_os("RUZT_QEMU_BUILD_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| work.path().join("target"));
    assert!(cache.is_absolute(), "release cache must be absolute");

    let mut services = Command::new(env!("CARGO"));
    services
        .current_dir(root.join("servers"))
        .args([
            "build",
            "--locked",
            "--release",
            "--target",
            "x86_64-unknown-none",
            "--target-dir",
        ])
        .arg(&cache);
    for service in PROGRAMS {
        services.args(["-p", service]);
    }
    build(&mut services);
    build(
        Command::new(env!("CARGO"))
            .current_dir(root.join("kernel/ruzt-kernel"))
            .args([
                "build",
                "--locked",
                "--release",
                "--bin",
                "ruzt-kernel",
                "--target-dir",
            ])
            .arg(&cache),
    );

    let kernel = cache.join("x86_64-unknown-none/release/ruzt-kernel");
    let (code, vars) = ovmf();
    for (firmware, native) in [
        ("bios", false),
        ("uefi", false),
        ("bios", true),
        ("uefi", true),
    ] {
        let variant = if native { "virtio" } else { "legacy" };
        let name = format!("{firmware}-{variant}");
        let disk = work.path().join(format!("{name}.img"));
        let serial = work.path().join(format!("{name}.serial"));
        let monitor = work.path().join(format!("{name}.monitor"));
        let mut qemu = Command::new("timeout");
        qemu.args(["115", "qemu-system-x86_64"]);
        if firmware == "uefi" || native {
            qemu.args(["-machine", "q35", "-cpu", "max"]);
        }
        if native {
            qemu.args(["-device", IOMMU_DEVICE, "-device", GPU_DEVICE]);
            for device in INPUT_DEVICES {
                qemu.args(["-device", device]);
            }
        }
        if firmware == "uefi" {
            boot_x86_64::create_uefi_image(&disk, &kernel, PROGRAMS)
                .expect("pack UEFI release image");
            qemu.args(
                boot_x86_64::ovmf_drives(code, vars, &work.path().join(format!("{name}-vars.fd")))
                    .expect("copy UEFI variables template"),
            );
        } else {
            boot_x86_64::create_image(&disk, &kernel, PROGRAMS).expect("pack BIOS release image");
        }
        let console = std::fs::File::create(&monitor).expect("open monitor log");
        let mut guest = Guest(
            qemu.args(["-drive", &format!("format=raw,file={}", disk.display())])
                .args(["-serial", &format!("file:{}", serial.display())])
                .args([
                    "-display",
                    "none",
                    "-monitor",
                    "stdio",
                    "-no-reboot",
                    "-nic",
                    "none",
                ])
                .stdin(Stdio::piped())
                .stdout(console.try_clone().expect("duplicate monitor log"))
                .stderr(console)
                .spawn()
                .expect("start isolated QEMU guest"),
        );
        let marker = if native {
            "rootsrv: isolated native keyboard and pointer ready"
        } else {
            READY
        };
        let boot_log = guest.wait_for(&serial, &monitor, marker, Duration::from_secs(90));
        assert!(
            boot_log
                .lines()
                .any(|line| line == "Hello from ring 3, rootsrv alive."),
            "missing ordinary ring-3 console greeting in {firmware}:\n{boot_log}",
        );
        if native {
            let screenshot = work.path().join(format!("{name}.ppm"));
            guest.capture_scanout(&screenshot);
            for (command, expected) in [
                ("sendkey spc", "rootsrv: native Space diagnostic activated"),
                ("mouse_move -4 9", "rootsrv: native pointer motion received"),
            ] {
                guest.monitor(command);
                let log = guest.wait_for(&serial, &monitor, expected, Duration::from_secs(20));
                assert!(
                    !log.lines().any(|line| line == KEY_RECEIVED),
                    "unexpected legacy duplication"
                );
            }
        } else {
            guest.monitor("sendkey spc");
            guest.wait_for(&serial, &monitor, KEY_RECEIVED, Duration::from_secs(20));
        }
        guest.monitor("quit");
        assert!(guest.0.wait().expect("read QEMU exit status").success());
        eprintln!("{name}: ordinary optimized kernel, user services and input verified");
    }
}

fn ovmf() -> (&'static Path, &'static Path) {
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
    .expect("install 4 MiB OVMF code and variables")
}

fn build(command: &mut Command) {
    assert!(
        command.status().expect("invoke Cargo").success(),
        "{command:?}"
    );
}

struct Guest(Child);

impl Guest {
    fn monitor(&mut self, command: &str) {
        writeln!(self.0.stdin.as_mut().expect("monitor input"), "{command}")
            .expect("send QEMU monitor command");
    }

    fn capture_scanout(&mut self, path: &Path) {
        self.monitor(&format!("screendump \"{}\" ruztgpu 0", path.display()));
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(bytes) = std::fs::read(path) {
                if let Some(screen) = ppm::Screenshot::parse(&bytes) {
                    assert_eq!(screen.dimensions(), (640, 480));
                    return;
                }
            }
            assert!(
                Instant::now() < deadline && self.0.try_wait().unwrap().is_none(),
                "ordinary optimized VirtIO GPU produced no scanout"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_for(
        &mut self,
        serial: &Path,
        monitor: &Path,
        marker: &str,
        budget: Duration,
    ) -> String {
        let deadline = Instant::now() + budget;
        loop {
            let log = std::fs::read_to_string(serial).unwrap_or_default();
            if log.lines().any(|line| line == marker) {
                return log;
            }
            assert!(
                self.0.try_wait().expect("poll QEMU").is_none() && Instant::now() < deadline,
                "guest did not reach {marker:?}\nSerial:\n{log}\nMonitor:\n{}",
                std::fs::read_to_string(monitor).unwrap_or_default(),
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        if let Some(mut monitor) = self.0.stdin.take() {
            let _ = writeln!(monitor, "quit");
        }
        let _ = self.0.wait();
    }
}
