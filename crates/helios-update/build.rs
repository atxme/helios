#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "build script: a panic is how a build script reports a failed build to Cargo"
)]

fn main() {
    let target = std::env::var("TARGET").expect("Cargo fournit TARGET au build script");
    println!("cargo:rustc-env=HELIOS_BUILD_TARGET={target}");
}
