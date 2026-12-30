// Rattle reads the .rt files directly. Keep the same function bodies for stable Rust.
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(cargo_build)");
    println!("cargo::rustc-cfg=cargo_build");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for (source, rust) in [
        ("src/pruning.rt", "pruning.rs"),
        ("src/restart.rt", "restart.rs"),
        ("src/store/mark.rt", "mark.rs"),
    ] {
        println!("cargo::rerun-if-changed={source}");
        let mut body = String::new();
        for line in fs::read_to_string(source).unwrap().lines() {
            if line != "#[total]" && !line.starts_with("    ensures ") {
                body.push_str(line);
                body.push('\n');
            }
        }
        fs::write(out.join(rust), body).unwrap();
    }
}
