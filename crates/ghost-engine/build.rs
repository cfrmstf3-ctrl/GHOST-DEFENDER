//! Embeds the built-in YARA-lite rule packs with a rolling XOR mask so the shipped binary never
//! contains plaintext malware indicator strings (which would make GHOST DEFENDER — or any other
//! scanner — flag our own executable).

use std::path::Path;

const PACKS: &[&str] = &["ghost_core.yar", "ghost_scripts.yar", "ghost_hacktools.yar"];

fn main() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let rules_dir = Path::new(&manifest).join("../../config/yara");

    for pack in PACKS {
        let src = rules_dir.join(pack);
        println!("cargo:rerun-if-changed={}", src.display());
        let bytes = std::fs::read(&src).unwrap_or_else(|e| panic!("reading {}: {}", src.display(), e));
        let masked: Vec<u8> = bytes.iter().enumerate().map(|(i, b)| b ^ mask_byte(i)).collect();
        std::fs::write(Path::new(&out).join(format!("{}.bin", pack)), masked).expect("write masked pack");
    }
}

/// Must stay in sync with `yara_lite::mask_byte`.
fn mask_byte(i: usize) -> u8 {
    (i.wrapping_mul(131).wrapping_add(0x5D) ^ (i >> 7)) as u8
}
