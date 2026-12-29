// Rattle reads the .rt files directly. Keep the same function bodies for stable Rust.
use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(cargo_build)");
    println!("cargo::rustc-cfg=cargo_build");
    for name in ["codec", "access", "rewrite", "wire", "nodes/change"] {
        println!("cargo::rerun-if-changed=src/{name}.rt");
        let source = fs::read_to_string(format!("src/{name}.rt")).unwrap();
        let mut rust = String::new();
        for line in source.lines() {
            if line != "#[total]"
                && !line.trim_start().starts_with("ensures ")
                && !line.starts_with("ghost {")
            {
                rust.push_str(line);
                rust.push('\n');
            }
        }
        let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
        fs::write(
            out.join(format!("{}.rs", name.rsplit('/').next().unwrap())),
            rust,
        )
        .unwrap();
    }
}
