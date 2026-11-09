//! Rust compiler bootstrap (docs/rust.md). Stage 1, here: mrustc 0.12.0 -> rustc 1.90.0, glibc, inside the Debian bootstrap image.
//! That compiler is a bootstrap tool only: it never ships and nothing it built is in an image (same status as Debian's gcc for the toolchain).
//! mrustc's own makefiles do the work, each issued from the host as one `docker exec` argv. /build is a host directory (<out>/rust/work), so a
//! failed or interrupted run resumes where make left off.
use crate::{docker::Session, fetch, image, sbom::{self, Res}, ui};
use std::{fs, os::unix::fs::MetadataExt, process::Command};

const VER: &str = "1.90.0";

/// Debian bootstrap image plus what mrustc and rustc's LLVM need (cmake, python3, patch, ...).
fn rustboot_image() -> Res<()> {
    ui::begin("rustboot image");
    let st = Command::new("docker").args(["build", "-q", "-f", "docker/rustboot.Dockerfile", "-t", "nos-os-rustboot", "docker"]).stdout(ui::out()).stderr(ui::err()).status()?;
    if st.success() { Ok(()) } else { Err("docker build rustboot failed".into()) }
}

/// mrustc -> glibc rustc/cargo/libstd 1.90.0 under <out>/rust/work/mrustc/run_rustc/output-1.90.0/prefix.
pub fn bootstrap(out: &str, base: Option<&str>, suite: Option<&str>) -> Res<()> {
    fetch::fetch("sbom/rust.cdx.json", "cache")?;
    image::builder(base, suite)?;
    rustboot_image()?;
    let (mrustc, rustc) = (sbom::tarball("sbom/rust.cdx.json", "mrustc")?, sbom::tarball("sbom/rust.cdx.json", "rustc")?);
    let work = format!("{out}/rust/work");
    fs::create_dir_all(&work)?;
    let m = fs::metadata(".")?; // run as the repo owner so the host can delete the work dir
    // ponytail: 8 jobs; rustc's generated C needs several GB per compiler process. Raise with more RAM.
    let jobs = std::thread::available_parallelism()?.get().min(8).to_string();
    let mut s = Session::start_as("nos-os-rustboot", &[(&work, "/build", false), ("cache", "/cache", true)], Some(&format!("{}:{}", m.uid(), m.gid())))?;
    s.env("HOME", "/tmp");
    // The environment of mrustc's own build-1.90.0.sh: without MRUSTC_TARGET_VER it parses 1.90 sources in 1.29 mode.
    for (k, v) in [("RUSTC_VERSION", VER), ("MRUSTC_TARGET_VER", "1.90"), ("OUTDIR_SUF", "-1.90.0"), ("LIBGIT2_SYS_USE_PKG_CONFIG", "1")] {
        s.env(k, v);
    }
    s.cwd = "/build".into();

    ui::begin("mrustc: unpack, patch rustc 1.90.0 source");
    let have = s.capture(&["test", "-e", "/build/mrustc/rustc-1.90.0-src/dl-version"])?.1;
    if !have {
        s.run(&["rm", "-rf", "/build/mrustc"])?;
        s.run(&["mkdir", "/build/mrustc"])?;
        s.run(&["tar", "-xzf", &format!("/cache/{mrustc}"), "-C", "/build/mrustc", "--strip-components=1"])?;
        s.run(&["ln", "-s", &format!("/cache/{rustc}"), &format!("/build/mrustc/{rustc}")])?; // the makefile would curl it otherwise
        s.cwd = "/build/mrustc".into();
        s.run(&["make", "-f", "minicargo.mk", "RUSTCSRC", &format!("RUSTC_VERSION={VER}")])?;
    }
    s.cwd = "/build/mrustc".into();
    let (v, j) = (format!("RUSTC_VERSION={VER}"), format!("PARLEVEL={jobs}"));
    ui::begin("mrustc: build mrustc, minicargo, LLVM, libstd, rustc (C output, slow)");
    s.run(&["make", "-f", "minicargo.mk", &v, &j])?;
    ui::begin("mrustc: build cargo");
    s.run(&["make", "-f", "minicargo.mk", &v, &j, &format!("output-{VER}/cargo")])?;
    ui::begin("rustc 1.90.0: rebuild std, rustc, cargo with itself (stage 2/3)");
    s.run(&["make", "-C", "run_rustc", &v, &j])?;

    ui::begin("check rustc 1.90.0");
    let rustc = format!("/build/mrustc/run_rustc/output-{VER}/prefix/bin/rustc");
    let ver = s.out(&[&rustc, "--version"])?;
    ui::end();
    println!("{ver}");
    Ok(())
}
