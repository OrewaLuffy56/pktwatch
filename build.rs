use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_LIVE_CAPTURE");

    let is_windows = env::var("CARGO_CFG_TARGET_OS").ok().as_deref() == Some("windows");
    let is_msvc = env::var("CARGO_CFG_TARGET_ENV").ok().as_deref() == Some("msvc");

    if is_windows && is_msvc {
        // Apply linker flags to all targets built by this crate (--lib tests, --bin, and [[test]])
        // without setting global RUSTFLAGS that pollute upstream dependency crates/proc-macros.
        println!("cargo:rustc-link-arg=/STACK:4194304");

        if env::var_os("CARGO_FEATURE_LIVE_CAPTURE").is_some() {
            // Delay-load wpcap.dll cleanly so offline CLI/unit/integration runs never fail
            // at process startup with STATUS_DLL_NOT_FOUND when Npcap runtime is absent.
            println!("cargo:rustc-link-arg=/DELAYLOAD:wpcap.dll");
            println!("cargo:rustc-link-arg=delayimp.lib");
        }
    }
}
