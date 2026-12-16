use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_LIVE_CAPTURE");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");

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

            // Workaround for rust-lang/rust#165915 when `pcap 2.5.0` pulls `windows-sys 0.36.1`:
            // link Windows SDK `synchronization.lib` (`api-ms-win-core-synch-l1-2-0.dll`) ahead
            // of `windows_x86_64_msvc 0.36.1`'s bundled `windows.lib` (which misbinds WaitOnAddress
            // to `vertdll.dll`) and force `/INCLUDE:` resolution up front. Remove once `pcap 3.0` lands.
            println!("cargo:rustc-link-lib=synchronization");
            match env::var("CARGO_CFG_TARGET_ARCH").ok().as_deref() {
                Some("x86_64") | Some("aarch64") => {
                    println!("cargo:rustc-link-arg=/INCLUDE:__imp_WaitOnAddress");
                    println!("cargo:rustc-link-arg=/INCLUDE:__imp_WakeByAddressSingle");
                    println!("cargo:rustc-link-arg=/INCLUDE:__imp_WakeByAddressAll");
                }
                Some("x86") => {
                    println!("cargo:rustc-link-arg=/INCLUDE:__imp__WaitOnAddress@16");
                    println!("cargo:rustc-link-arg=/INCLUDE:__imp__WakeByAddressSingle@4");
                    println!("cargo:rustc-link-arg=/INCLUDE:__imp__WakeByAddressAll@4");
                }
                _ => {}
            }
        }
    }
}
