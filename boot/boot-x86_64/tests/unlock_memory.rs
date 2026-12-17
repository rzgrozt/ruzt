//! Verify ordinary RAM limits and the optional private key-worker launch budget.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn optional_private_unlock_budget_maps_and_reclaims_64_mib() {
    let tmp = tempfile::tempdir().expect("disposable build and image");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = std::env::var_os("RUZT_QEMU_BUILD_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|| tmp.path().join("target"));
    let mut services = Command::new(env!("CARGO"));
    services
        .current_dir(project.join("servers"))
        .args([
            "build",
            "--locked",
            "--target",
            "x86_64-unknown-none",
            "-p",
            "rootsrv",
            "-p",
            "consoled",
            "--features",
            "rootsrv/qemu-unlock-memory-test",
            "--target-dir",
        ])
        .arg(&target);
    assert!(services.status().expect("compile test services").success());
    let kernel_built = Command::new(env!("CARGO"))
        .current_dir(project.join("kernel/ruzt-kernel"))
        .args([
            "build",
            "--locked",
            "--features",
            "unlock-memory",
            "--target-dir",
        ])
        .arg(&target)
        .status()
        .expect("compile opt-in kernel");
    assert!(kernel_built.success());

    let bin = target.join("x86_64-unknown-none/debug");
    // Rename the test entry point only in this fixture's staging directory.
    // Keep the ordinary rootsrv artifact untouched.
    let stage = tmp.path().join("staged-programs");
    std::fs::create_dir(&stage).unwrap();
    for (from, to) in [
        ("rootsrv-budget-probe", "rootsrv"),
        ("budget-worker", "budget-worker"),
        ("consoled", "consoled"),
        ("ruzt-kernel", "ruzt-kernel"),
    ] {
        std::fs::copy(bin.join(from), stage.join(to)).unwrap();
    }
    let image = tmp.path().join("unlock-test.img");
    let serial = tmp.path().join("serial.log");
    boot_x86_64::create_image(
        &image,
        &stage.join("ruzt-kernel"),
        &["rootsrv", "consoled", "budget-worker"],
    )
    .expect("build disposable BIOS guest");
    let mut guest = Command::new("timeout")
        .args(["125", "qemu-system-x86_64", "-m", "512", "-drive"])
        .arg(format!("format=raw,file={}", image.display()))
        .arg("-serial")
        .arg(format!("file:{}", serial.display()))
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
        .stdout(Stdio::null())
        .spawn()
        .expect("start RAM-only test guest");
    let deadline = Instant::now() + Duration::from_secs(110);
    let evidence = loop {
        let log = std::fs::read_to_string(&serial).unwrap_or_default();
        if log.lines().any(|line| {
            line == "budget probe: 64 MiB private mappings survived two isolated launches"
        }) || Instant::now() >= deadline
            || guest.try_wait().expect("poll guest").is_some()
        {
            break log;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if let Some(mut monitor) = guest.stdin.take() {
        let _ = writeln!(monitor, "quit");
    }
    let status = guest.wait().expect("reap RAM-only guest");
    assert!(status.success(), "QEMU exited {status}\n{evidence}");
    assert!(
        evidence
            .lines()
            .any(|line| line
                == "budget probe: 64 MiB private mappings survived two isolated launches"),
        "missing parent ownership proof\n{evidence}",
    );
    assert_eq!(
        evidence
            .matches("budget worker: validated all 64 MiB of private pages")
            .count(),
        2,
        "{evidence}"
    );
    assert_eq!(
        evidence
            .matches("budget worker: ordinary grant could not map 64 MiB")
            .count(),
        1,
        "{evidence}"
    );
    eprintln!("{evidence}");
}
