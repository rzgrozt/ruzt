fn main() {
    println!("cargo:rerun-if-changed=probe.ld");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none")
    {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("probe.ld");
        println!("cargo:rustc-link-arg=-T{}", script.display());
        println!("cargo:rustc-link-arg=--build-id=none");
        println!("cargo:rustc-link-arg=-zmax-page-size=4096");
    }
}
