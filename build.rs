use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_LIVE_CAPTURE");

    let is_windows = env::var("CARGO_CFG_TARGET_OS").ok().as_deref() == Some("windows");
    let is_msvc = env::var("CARGO_CFG_TARGET_ENV").ok().as_deref() == Some("msvc");

    if is_windows && is_msvc {
        // Ensure Windows binaries and test harnesses receive a 4 MiB main-thread stack.
        println!("cargo:rustc-link-arg-bins=/STACK:4194304");
        println!("cargo:rustc-link-arg-tests=/STACK:4194304");

        if env::var_os("CARGO_FEATURE_LIVE_CAPTURE").is_some() {
            // Scope delay-loading to final pktwatch executables and test binaries rather than
            // global RUSTFLAGS so dependency crates and proc-macros are never polluted.
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:wpcap.dll");
            println!("cargo:rustc-link-arg-bins=delayimp.lib");
            println!("cargo:rustc-link-arg-tests=/DELAYLOAD:wpcap.dll");
            println!("cargo:rustc-link-arg-tests=delayimp.lib");
        }
    }
}
