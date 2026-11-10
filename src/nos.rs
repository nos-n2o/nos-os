//! Build the NOS workspace (../nos) with the image's Rust, offline (docs/rust.md). The dependencies are vendored on the host
//! (`cargo vendor`, the only network step) into <out>/nos/vendor; the build runs in nos-os-buildenv with --network none and the
//! sources mounted read-only. Result: <out>/nos/target/release/.
use crate::{docker::Session, sbom::Res, ui};
use std::{fs, os::unix::fs::MetadataExt, process::Command};

pub fn build(out: &str, src: &str, pkgs: &[String]) -> Res<()> {
    let src = fs::canonicalize(src).map_err(|e| format!("NOS source {src}: {e}"))?;
    let work = format!("{out}/nos");
    fs::create_dir_all(&work)?;
    let work = fs::canonicalize(&work)?;
    ui::begin("nos: cargo vendor on the host");
    let o = Command::new("cargo").args(["vendor", "--locked"]).arg(work.join("vendor")).current_dir(&src).stderr(ui::err()).output()?;
    if !o.status.success() { return Err("cargo vendor failed in the NOS source".into()); }
    fs::write(work.join("config.toml"), "[source.crates-io]\nreplace-with = \"vendored-sources\"\n[source.vendored-sources]\ndirectory = \"/work/vendor\"\n[net]\noffline = true\n")?;
    let m = fs::metadata(".")?;
    let (s_, w_) = (src.to_string_lossy().into_owned(), work.to_string_lossy().into_owned());
    let mut s = Session::start_as("nos-os-buildenv", &[(&s_, "/nos", true), (&w_, "/work", false)], Some(&format!("{}:{}", m.uid(), m.gid())))?;
    s.env("HOME", "/tmp");
    s.env("CARGO_TARGET_DIR", "/work/target");
    s.cwd = "/nos".into();
    ui::begin("nos: cargo build --release (offline)");
    let mut a = vec!["cargo", "build", "--release", "--offline", "--locked", "--config", "/work/config.toml"];
    if pkgs.is_empty() {
        a.extend(["--workspace", "--exclude", "nos-e2e", "--exclude", "nos-provision"]);
    }
    for p in pkgs {
        a.extend(["-p", p]);
    }
    s.run(&a)?;
    ui::end();
    println!("nos: built, binaries in {out}/nos/target/release");
    Ok(())
}
