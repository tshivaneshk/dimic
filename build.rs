use flate2::{write::GzEncoder, Compression};
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=instrumentation/bridges/java.js");
    println!("cargo:rerun-if-changed=observe.js");
    println!("cargo:rerun-if-changed=data/sdk_signatures.yaml");
    println!("cargo:rerun-if-changed=data/taxonomy_enrichment.json");
    println!("cargo:rerun-if-changed=rules/runtime_rules.yaml");

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR set by cargo");
    let out_path = Path::new(&out_dir);

    compress_asset(
        Path::new("instrumentation/bridges/java.js"),
        &out_path.join("java.js.gz"),
    );
    compress_asset(Path::new("observe.js"), &out_path.join("observe.js.gz"));
}

fn compress_asset(src: &Path, dst: &Path) {
    let raw = fs::read(src).unwrap_or_else(|e| {
        panic!("failed to read embedded JS asset {}: {e}", src.display());
    });
    let mut enc = GzEncoder::new(Vec::with_capacity(raw.len() / 3), Compression::best());
    enc.write_all(&raw).expect("gzip encode failed");
    let compressed = enc.finish().expect("gzip finish failed");
    fs::write(dst, compressed).unwrap_or_else(|e| {
        panic!("failed to write compressed asset {}: {e}", dst.display());
    });
}
