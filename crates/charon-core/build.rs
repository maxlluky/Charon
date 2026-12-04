use std::{env, fs, path::PathBuf};

use anyhow::Context as _;
use aya_build::{Package, Toolchain};

fn main() -> anyhow::Result<()> {
    let ebpf_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../charon-ebpf");
    println!(
        "cargo::rerun-if-changed={}/../charon-common",
        env!("CARGO_MANIFEST_DIR")
    );

    // The BPF target ships no prebuilt `core`, so it is built from source,
    // which needs unstable cargo features. With rustup, aya-build runs a
    // nightly toolchain. Without it (distribution packages: rust, rust-src,
    // bpf-linker) the stable toolchain has to be told to allow them.
    if !in_path("rustup") && env::var_os("RUSTC_BOOTSTRAP").is_none() {
        // SAFETY: build scripts are single-threaded at this point.
        unsafe { env::set_var("RUSTC_BOOTSTRAP", "1") };
    }

    aya_build::build_ebpf(
        [Package {
            name: "charon-ebpf",
            root_dir: ebpf_dir,
            ..Default::default()
        }],
        Toolchain::default(),
    )?;

    // With AYA_BUILD_SKIP=1 (type-checking without the BPF toolchain) no object
    // is produced; an empty placeholder keeps `include_bytes!` compiling.
    let object = PathBuf::from(env::var_os("OUT_DIR").context("OUT_DIR not set")?).join("charon");
    if !object.exists() {
        fs::write(&object, []).context("failed to write placeholder eBPF object")?;
    }
    Ok(())
}

fn in_path(program: &str) -> bool {
    env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}
