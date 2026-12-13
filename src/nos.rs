//! Build the NOS workspace (../nos) with the image's Rust, offline (docs/rust.md), the way its manifest says (`build.musl`): shared
//! objects from unpatched sources. The dependencies are vendored on the host (`cargo vendor`, the only network step) into
//! <out>/nos/vendor; the build runs in nos-os-buildenv with --network none and the sources mounted read-only.
//! Result: <out>/nos/target/<profile>/, plus the source's manifest.json and nos-sshd.pam in <out>/nos, checked at packaging.
use crate::{docker::Session, manifest, sbom::Res, ui};
use std::{fs, os::unix::fs::MetadataExt, process::Command};

pub fn build(out: &str, src: &str) -> Res<()> {
    let src = fs::canonicalize(src).map_err(|e| format!("NOS source {src}: {e}"))?;
    let work = format!("{out}/nos");
    fs::create_dir_all(&work)?;
    let work = fs::canonicalize(&work)?;
    // written again only after a successful build, so they always describe the binaries beside them
    for f in ["manifest.json", "nos-sshd.pam"] {
        let _ = fs::remove_file(work.join(f));
    }
    let text = fs::read_to_string(src.join("packaging/manifest.json")).map_err(|e| format!("{}: packaging/manifest.json: {e}", src.display()))?;
    let pam = fs::read(src.join("pam/nos-sshd.pam")).map_err(|e| format!("{}: pam/nos-sshd.pam: {e}", src.display()))?;
    let m = manifest::parse(&text)?;
    let o = Command::new("git").arg("-C").arg(&src).args(["rev-parse", "--short", "HEAD"]).output()?;
    if !o.status.success() { return Err("git rev-parse failed in the NOS source (the daemons report their revision)".into()); }
    let rev = String::from_utf8_lossy(&o.stdout).trim().to_string();

    ui::begin("nos: cargo vendor on the host");
    let _ = fs::remove_dir_all(work.join("vendor"));
    let o = Command::new("cargo").args(["vendor", "--locked"]).arg(work.join("vendor")).current_dir(&src).stderr(ui::err()).output()?;
    if !o.status.success() { return Err("cargo vendor failed in the NOS source".into()); }
    fs::write(work.join("config.toml"), "[source.crates-io]\nreplace-with = \"vendored-sources\"\n[source.vendored-sources]\ndirectory = \"/work/vendor\"\n[net]\noffline = true\n")?;

    let md = fs::metadata(".")?;
    let (s_, w_) = (src.to_string_lossy().into_owned(), work.to_string_lossy().into_owned());
    crate::fetch::fetch("sbom/rootfs.cdx.json", "cache")?;
    let mut s = Session::start_as("nos-os-buildenv", &[(&s_, "/nos", true), (&w_, "/work", false), ("cache", "/cache", true)], Some(&format!("{}:{}", md.uid(), md.gid())))?;
    s.env("HOME", "/tmp");
    // nos-pam (pam_nos.so) links -lpam: the same Linux-PAM the rootfs ships, built here into the work dir
    ui::begin("nos: linux-pam");
    crate::boot::linux_pam(&mut s, "/work/pam-src", "/work/pam")?;
    s.env("LIBRARY_PATH", "/work/pam/lib");
    s.env("RUSTFLAGS", &m.build.rustflags);
    for (k, v) in &m.build.env {
        s.env(k, v);
    }
    s.env("NOS_BUILD_REV", &rev);
    s.env("CARGO_TARGET_DIR", "/work/target");
    s.cwd = "/nos".into();
    let features = s.out(&["cat", &format!("/nos/{}", m.build.features_file)])?;
    let cargo = ["cargo", "build", "--offline", "--locked", "--config", "/work/config.toml", "--profile", m.build.profile.as_str()];
    ui::begin("nos: cargo build (offline): daemons");
    let mut a: Vec<&str> = cargo.to_vec();
    a.push("--workspace");
    for x in &m.build.exclude {
        a.extend(["--exclude", x]);
    }
    a.extend(["--features", features.trim()]);
    for b in &m.binaries {
        a.extend(["--bin", &b.name]);
    }
    s.run(&a)?;
    ui::begin("nos: cargo build (offline): modules");
    let mut a: Vec<&str> = cargo.to_vec();
    for x in &m.modules {
        a.extend(["-p", &x.package]);
    }
    s.run(&a)?;
    fs::write(work.join("manifest.json"), text)?;
    fs::write(work.join("nos-sshd.pam"), pam)?;
    ui::end();
    println!("nos: built {rev}, binaries in {out}/nos/target/{}", m.build.profile);
    Ok(())
}
