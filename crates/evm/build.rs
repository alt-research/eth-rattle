// Rattle reads the contract file. Cargo compiles the same bodies.
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(cargo_build)");
    println!("cargo::rustc-cfg=cargo_build");
    println!("cargo::rerun-if-changed=src/retention.rt");
    let mut body = String::new();
    for line in fs::read_to_string("src/retention.rt").unwrap().lines() {
        if line != "#[total]" && !line.starts_with("    ensures ") {
            body.push_str(line);
            body.push('\n');
        }
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("retention.rs"), body).unwrap();
}
