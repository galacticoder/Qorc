use std::{env, fs, io, path::PathBuf};

use sha2::{Digest, Sha256};
#[path = "android-pir-build.rs"]
mod android_pir;
#[path = "android-tor-build.rs"]
mod android_tor;
#[path = "tor-bundle-layout.rs"]
mod tor_bundle_layout;

const TOR_BUNDLE_VERSION: &str = "15.0.17";

fn byte_array_literal(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn compact_tor_bundle(source: &[u8]) -> io::Result<Vec<u8>> {
    let mut original = tar::Archive::new(flate2::read::GzDecoder::new(source));
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut compact = tar::Builder::new(gzip);
    for entry in original.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if tor_bundle_layout::unused_runtime_payload(&path) {
            continue;
        }
        compact.append_data(&mut entry.header().clone(), path, &mut entry)?;
    }
    compact.into_inner()?.finish()
}

fn embedded_tor_bundle(target: &str) -> (&'static str, &'static str, &'static str, &'static str) {
    match target {
        "x86_64-unknown-linux-gnu" => (
            "linux",
            "x86_64",
            "linux-x86_64",
            "4621e1573dbd6d5d6f4bb4121b37652a8b7204ae5abea600fb6b9e05e5695696",
        ),
        "aarch64-unknown-linux-gnu" => (
            "linux",
            "aarch64",
            "linux-aarch64",
            "ce2afbc62b1370bfb9c24a999eda25d217b315673d82d3a59ca0a3b5d7561cbf",
        ),
        "x86_64-pc-windows-msvc" | "x86_64-pc-windows-gnu" => (
            "windows",
            "x86_64",
            "windows-x86_64",
            "5f91e9426bf641dfe539dc28029088c72bed0b1d8f1c79104a0f89273cb3ebe1",
        ),
        _ => panic!(
            "no embedded Tor Expert Bundle is vendored for target {target}; supported client targets are x86_64 and aarch64 Linux GNU, plus x86_64 Windows"
        ),
    }
}

fn main() {
    let target = env::var("TARGET").expect("Cargo did not provide TARGET");
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("Cargo did not provide CARGO_MANIFEST_DIR"),
    );
    println!("cargo:rerun-if-changed=android-tor-build.rs");
    println!("cargo:rerun-if-changed=android-pir-build.rs");
    println!("cargo:rerun-if-changed=tor-bundle-layout.rs");
    if target.contains("android") {
        android_tor::generate(
            &target,
            &manifest_dir,
            &PathBuf::from(env::var("OUT_DIR").expect("Cargo did not provide OUT_DIR")),
        )
        .expect("failed to verify the authenticated Android Tor runtime");
        android_pir::generate(
            &target,
            &manifest_dir,
            &PathBuf::from(env::var("OUT_DIR").expect("Cargo did not provide OUT_DIR")),
        )
        .expect("failed to verify the authenticated Android PIR runtime");
    }
    if !target.contains("android") {
        let executable_suffix = if target.contains("windows") {
            ".exe"
        } else {
            ""
        };
        let staged_name = format!("qorc-pir-client-{target}{executable_suffix}");
        let staged_path = manifest_dir.join("binaries").join(&staged_name);

        println!("cargo:rerun-if-env-changed=TARGET");
        println!("cargo:rerun-if-changed={}", staged_path.display());

        let bytes = fs::read(&staged_path).unwrap_or_else(|error| {
            panic!(
                "embedded PIR client is missing at {} ({error}), run pnpm run build:pir first",
                staged_path.display()
            )
        });
        let digest = *blake3::hash(&bytes).as_bytes();
        let digest_literal = byte_array_literal(&digest);
        let source_path = format!("{:?}", staged_path.to_string_lossy());
        let generated = format!(
            "pub static EMBEDDED_PIR_CLIENT: &[u8] = include_bytes!({source_path});\n\
         pub const EMBEDDED_PIR_CLIENT_HASH: [u8; 32] = [{digest_literal}];\n\
         pub const EMBEDDED_PIR_CLIENT_FILE_NAME: &str = {file_name:?};\n",
            file_name = format!("qorc-pir-client{executable_suffix}")
        );
        let output = PathBuf::from(env::var("OUT_DIR").expect("Cargo did not provide OUT_DIR"))
            .join("embedded_pir_client.rs");
        fs::write(output, generated).expect("failed to generate embedded PIR client metadata");

        let (tor_platform, tor_arch, tor_target, expected_tor_sha256) =
            embedded_tor_bundle(&target);
        let tor_file_name = format!("tor-expert-bundle-{tor_target}-{TOR_BUNDLE_VERSION}.tar.gz");
        let tor_path = manifest_dir.join("vendor").join("tor").join(&tor_file_name);
        println!("cargo:rerun-if-changed={}", tor_path.display());

        let tor_bytes = fs::read(&tor_path).unwrap_or_else(|error| {
            panic!(
                "embedded Tor Expert Bundle is missing at {} ({error})",
                tor_path.display()
            )
        });
        let tor_digest: [u8; 32] = Sha256::digest(&tor_bytes).into();
        let actual_tor_sha256 = lowercase_hex(&tor_digest);
        assert_eq!(
            actual_tor_sha256,
            expected_tor_sha256,
            "vendored Tor Expert Bundle failed its release-pinned SHA-256 check: {}",
            tor_path.display()
        );

        let compact = compact_tor_bundle(&tor_bytes).expect("failed to pack authenticated Tor runtime");
        let (tor_path, embedded_digest) = if compact.len() < tor_bytes.len() {
            let path = PathBuf::from(env::var("OUT_DIR").expect("Cargo did not provide OUT_DIR"))
                .join("tor-runtime.tar.gz");
            fs::write(&path, &compact).expect("failed to write compact Tor runtime");
            (path, Sha256::digest(&compact).into())
        } else {
            (tor_path, tor_digest)
        };
        let tor_source_path = format!("{:?}", tor_path.to_string_lossy());
        let tor_generated = format!(
            "pub static EMBEDDED_TOR_BUNDLE: &[u8] = include_bytes!({tor_source_path});\n\
         pub const EMBEDDED_TOR_BUNDLE_SHA256: [u8; 32] = [{digest}];\n\
         pub const EMBEDDED_TOR_BUNDLE_SHA256_HEX: &str = {sha256:?};\n\
         pub const EMBEDDED_TOR_BUNDLE_VERSION: &str = {version:?};\n\
         pub const EMBEDDED_TOR_BUNDLE_TARGET: &str = {bundle_target:?};\n\
         pub const EMBEDDED_TOR_PLATFORM: &str = {platform:?};\n\
         pub const EMBEDDED_TOR_ARCH: &str = {arch:?};\n",
            digest = byte_array_literal(&embedded_digest),
            sha256 = expected_tor_sha256,
            version = TOR_BUNDLE_VERSION,
            bundle_target = tor_target,
            platform = tor_platform,
            arch = tor_arch,
        );
        let tor_output = PathBuf::from(env::var("OUT_DIR").expect("Cargo did not provide OUT_DIR"))
            .join("embedded_tor_bundle.rs");
        fs::write(tor_output, tor_generated)
            .expect("failed to generate embedded Tor bundle metadata");
    }

    println!("cargo:rerun-if-changed=windows-app-manifest.xml");
    tauri_build::try_build(
        tauri_build::Attributes::new().windows_attributes(
            tauri_build::WindowsAttributes::new()
                .app_manifest(include_str!("windows-app-manifest.xml")),
        ),
    )
    .expect("failed to build Tauri resources");
}
