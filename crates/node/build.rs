// Rattle reads src/restart.rt directly. Keep the same function bodies for stable Rust.
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo::rerun-if-changed=src/restart.rt");
    println!("cargo::rustc-check-cfg=cfg(cargo_build)");
    println!("cargo::rustc-cfg=cargo_build");
    let source = fs::read_to_string("src/restart.rt").unwrap();
    let mut rust = String::new();
    for line in source.lines() {
        if line != "#[total]" && !line.starts_with("    ensures ") {
            rust.push_str(line);
            rust.push('\n');
        }
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("restart.rs"), rust).unwrap();
}
