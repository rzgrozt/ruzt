use std::{fs, process::Command};
#[test]
fn create_is_exclusive_and_inspection_never_changes_data() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.img");
    let run = |op: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ruzt-image"))
            .arg(op)
            .arg(&file)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(!run("create-v0", &["1"]).status.success());
    assert!(!file.exists());
    assert!(run("create-v0", &["2"]).status.success());
    let before = fs::read(&file).unwrap();
    assert_eq!(before.len(), 2 * 1024 * 1024);
    assert!(!run("create-v0", &["4"]).status.success());
    let output = run("inspect", &[]);
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("generation 1"));
    assert_eq!(before, fs::read(&file).unwrap());
    let mut bad = before;
    bad[0] ^= 1;
    bad[4096] ^= 1;
    fs::write(&file, &bad).unwrap();
    assert!(!run("inspect", &[]).status.success());
    assert_eq!(bad, fs::read(&file).unwrap());
}
