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
pub fn bootstrap(out: &str, base: Option<&str>, suite: Option<&str>, upto: Option<&str>) -> Res<()> {
    fetch::fetch("sbom/rust.cdx.json", "cache")?;
    image::builder(base, suite)?;
    rustboot_image()?;
    let (mrustc, rustc) = (sbom::tarball("sbom/rust.cdx.json", "mrustc")?, sbom::tarball("sbom/rust.cdx.json", "rustc")?);
    let work = format!("{out}/rust/work");
    fs::create_dir_all(&work)?;
    let m = fs::metadata(".")?; // run as the repo owner so the host can delete the work dir
    // ponytail: 8 jobs; rustc's generated C needs several GB per compiler process. Raise with more RAM.
    let jobs = std::thread::available_parallelism()?.get().min(8).to_string();
    let tc = format!("{out}/rust/tc"); // our musl toolchain, extracted for the final step
    let want = fs::read_to_string(format!("{out}/toolchain.tar.sha256")).unwrap_or_default();
    let marker = format!("{out}/rust/tc.sha256");
    if fs::read_to_string(&marker).ok().as_deref() != Some(&want) || !std::path::Path::new(&format!("{tc}/opt/nos-toolchain/bin")).exists() {
        let _ = fs::remove_dir_all(&tc); // a different toolchain: re-extract (the final step must use the current one)
        fs::create_dir_all(&tc)?;
        fs::write(&marker, &want)?;
        let mut z = Command::new("zstd").args(["-dc", &format!("{out}/toolchain.tar.zst")]).stdout(std::process::Stdio::piped()).spawn().map_err(|e| format!("zstd: {e}"))?;
        let st = Command::new("tar").args(["-x", "-C", &tc]).stdin(z.stdout.take().unwrap()).status()?;
        if !st.success() || !z.wait()?.success() { return Err("toolchain extract failed (run nos-build toolchain first)".into()); }
    }
    let tcm = format!("{tc}/opt/nos-toolchain");
    let mut s = Session::start_as("nos-os-rustboot", &[(&work, "/build", false), ("cache", "/cache", true), (&tcm, TC, true)], Some(&format!("{}:{}", m.uid(), m.gid())))?;
    s.env("HOME", "/tmp");
    // The environment of mrustc's own build-1.90.0.sh: without MRUSTC_TARGET_VER it parses 1.90 sources in 1.29 mode.
    for (k, v) in [("RUSTC_VERSION", VER), ("MRUSTC_TARGET_VER", "1.90"), ("OUTDIR_SUF", "-1.90.0"), ("LIBGIT2_SYS_USE_PKG_CONFIG", "1")] {
        s.env(k, v);
    }
    s.cwd = "/build".into();

    let prefix90 = format!("/build/mrustc/run_rustc/output-{VER}/prefix");
    if s.capture(&["test", "-x", &format!("{prefix90}/bin/rustc")])?.1 {
        return chain(&mut s, &prefix90, &jobs, upto, out); // stage 1 already done
    }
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
    let ver = s.out(&[&format!("{prefix90}/bin/rustc"), "--version"])?;
    ui::end();
    println!("{ver}");
    chain(&mut s, &prefix90, &jobs, upto, out)
}

/// The rustc versions after 1.90.0 in the SBOM, in chain order, minus the last (it is built for musl, separately).
fn versions() -> Res<Vec<String>> {
    let doc = sbom::load("sbom/rust.cdx.json")?;
    let mut v: Vec<(u32, String)> = sbom::components(&doc).iter().filter(|c| c["name"] == "rustc")
        .map(|c| (c["properties"][0]["value"].as_str().unwrap().parse().unwrap(), c["version"].as_str().unwrap().to_string())).collect();
    v.sort();
    Ok(v.into_iter().skip(1).map(|x| x.1).collect())
}

const HOST: &str = "x86_64-unknown-linux-gnu";

/// One chain step: build rustc `v` (glibc) with the compiler in `prev` as stage0 (bootstrap-only: stage 1 is enough to be the next stage0).
/// Result: /build/chain/prefix-<v> with bin/rustc, bin/cargo, lib/. ponytail: LLVM is rebuilt in every step; share one if the steps get too slow.
fn step(s: &mut Session, v: &str, prev: &str, jobs: &str) -> Res<String> {
    let prefix = format!("/build/chain/prefix-{v}");
    if s.capture(&["test", "-x", &format!("{prefix}/bin/cargo")])?.1 {
        return Ok(prefix);
    }
    let tarball = sbom::tarball_ver("sbom/rust.cdx.json", "rustc", v)?;
    // The 8-job cap is for mrustc's generated C (RAM per process); x.py steps can use more. ccache shares LLVM objects between versions
    // (LLVM changes little from release to release; paths are made relative so the per-version source dir does not miss).
    let _ = jobs;
    let xj = std::thread::available_parallelism()?.get().min(16);
    s.env("CCACHE_DIR", "/build/ccache");
    s.env("CCACHE_BASEDIR", "/build/chain");
    s.env("CCACHE_NOHASHDIR", "1");
    ui::begin(&format!("rustc {v}: unpack"));
    s.cwd = "/build".into();
    s.run(&["mkdir", "-p", "/build/chain"])?;
    let src = format!("/build/chain/rustc-{v}-src");
    s.run(&["rm", "-rf", &src, &prefix])?;
    s.run(&["tar", "-xzf", &format!("/cache/{tarball}"), "-C", "/build/chain"])?;
    s.write_file(&format!("{src}/bootstrap.toml"), &format!(
        "change-id = \"ignore\"\n[build]\nrustc = \"{prev}/bin/rustc\"\ncargo = \"{prev}/bin/cargo\"\nvendor = true\ndocs = false\ncompiler-docs = false\nsubmodules = false\njobs = {xj}\nccache = true\n\
         [llvm]\ndownload-ci-llvm = false\nninja = true\ntargets = \"X86\"\nexperimental-targets = \"\"\n\
         [rust]\nchannel = \"stable\"\ndownload-rustc = false\n"), "644")?;
    s.cwd = src.clone();
    let ld = format!("{prev}/lib/rustlib/{HOST}/lib:{prev}/lib");
    ui::begin(&format!("rustc {v}: x.py build --stage 1 (LLVM, compiler, std, cargo)"));
    s.run_env(&["python3", "./x.py", "build", "--stage", "1", "library", "compiler/rustc", "src/tools/cargo"], &[("LD_LIBRARY_PATH", &ld)])?;
    ui::begin(&format!("rustc {v}: collect"));
    let b = format!("{src}/build/{HOST}");
    s.run(&["cp", "-a", &format!("{b}/stage1"), &prefix])?;
    let cargo = s.out(&["find", &b, "-maxdepth", "2", "-path", "*-tools-bin/cargo", "-type", "f"])?;
    let cargo = cargo.lines().next().ok_or("no cargo binary after x.py")?.to_string();
    s.run(&["cp", &cargo, &format!("{prefix}/bin/cargo")])?;
    s.cwd = "/build".into(); // not inside the tree about to be removed
    s.run(&["rm", "-rf", &src])?;
    let ver = s.out(&[&format!("{prefix}/bin/rustc"), "--version"])?;
    ui::end();
    println!("{ver}");
    Ok(prefix)
}

fn chain(s: &mut Session, start: &str, jobs: &str, upto: Option<&str>, out: &str) -> Res<()> {
    let all = versions()?;
    let glibc = &all[..all.len() - 1];
    let mut prev = start.to_string();
    for v in glibc {
        prev = step(s, v, &prev, jobs)?;
        if upto == Some(v.as_str()) {
            return Ok(());
        }
    }
    musl(s, &prev, jobs, out)
}

const MUSL: &str = "x86_64-unknown-linux-musl";
const TC: &str = "/opt/nos-toolchain";

/// Final step: rustc/cargo/std for the last SBOM version, hosted on musl and linked by our musl gcc, stage0 = the glibc compiler `prev`.
/// Result: <out>/rust.tar.zst (opt/rust) plus rust.tar.sha256 (hash of the uncompressed tar). Build image only, never the runtime image.
fn musl(s: &mut Session, prev: &str, jobs: &str, out: &str) -> Res<()> {
    let v = versions()?.pop().ok_or("no final rustc")?;
    let stage = "/build/musl";
    // Written after a successful install, beside opt/ (not packed): a version or toolchain change must not repack the old compiler.
    let (marker, built) = (format!("{stage}/built"), format!("{v} {}", fs::read_to_string(format!("{out}/toolchain.tar.sha256"))?.trim()));
    if s.capture(&["grep", "-qxF", &built, &marker])?.1 {
        return pack(s, out);
    }
    let tarball = sbom::tarball_ver("sbom/rust.cdx.json", "rustc", &v)?;
    ui::begin(&format!("rustc {v} (musl host): unpack"));
    s.cwd = "/build".into();
    let src = format!("/build/musl-src-{v}");
    s.run(&["rm", "-rf", stage])?;
    // A failed run keeps its tree so the next run resumes (the final compiler alone takes 30+ min).
    if !s.capture(&["test", "-d", &src])?.1 {
        s.run(&["tar", "-xzf", &format!("/cache/{tarball}"), "-C", "/build"])?;
        s.run(&["mv", &format!("/build/rustc-{v}-src"), &src])?;
    }
    let t = format!("{TC}/x86_64-nos-linux-musl/usr"); // musl installed under the sysroot's usr/
    // ponytail: crt-static=false because rustc_driver is a dylib; the result needs /lib/ld-musl-x86_64.so.1 (the image adds it).
    s.write_file(&format!("{src}/bootstrap.toml"), &format!(
        "change-id = \"ignore\"\n[build]\nbuild = \"{HOST}\"\nhost = [\"{MUSL}\"]\ntarget = [\"{MUSL}\"]\nrustc = \"{prev}/bin/rustc\"\ncargo = \"{prev}/bin/cargo\"\nvendor = true\ndocs = false\ncompiler-docs = false\nsubmodules = false\njobs = {jobs}\ncargo-native-static = true\n\
         [llvm]\ndownload-ci-llvm = false\nninja = false\ntargets = \"X86\"\nexperimental-targets = \"\"\nstatic-libstdcpp = true\n\
         [rust]\nchannel = \"stable\"\ndownload-rustc = false\nremap-debuginfo = true\nllvm-libunwind = \"in-tree\"\n\
         [install]\nprefix = \"/opt/rust\"\nsysconfdir = \"etc\"\n\
         [target.{MUSL}]\ncc = \"{TC}/bin/x86_64-nos-linux-musl-gcc\"\ncxx = \"{TC}/bin/x86_64-nos-linux-musl-g++\"\nar = \"{TC}/bin/ar\"\nranlib = \"{TC}/bin/ranlib\"\nlinker = \"{TC}/bin/x86_64-nos-linux-musl-gcc\"\nmusl-root = \"{t}\"\ncrt-static = false\n"), "644")?;
    s.cwd = src.clone();
    let ld = format!("{prev}/lib/rustlib/{HOST}/lib:{prev}/lib");
    // `install` (not `build`): only it puts rust-std for the musl target into the sysroot next to rustc and cargo.
    ui::begin(&format!("rustc {v} (musl host): x.py install --stage 2 (two LLVMs, slow)"));
    s.run_env(&["python3", "./x.py", "install", "--stage", "2", "library/std", "compiler/rustc", "cargo"], &[("LD_LIBRARY_PATH", &ld), ("SOURCE_DATE_EPOCH", "1"), ("DESTDIR", stage)])?;
    s.write_file(&marker, &format!("{built}\n"), "644")?;
    s.cwd = "/build".into();
    // ponytail: the 10 GB source tree is kept (also on success) so a later fix does not redo the build; delete <out>/rust/work/musl-src-* to reclaim.
    pack(s, out)
}

fn pack(s: &mut Session, out: &str) -> Res<()> {
    ui::begin("pack rust.tar.zst");
    let sum = s.stream_hashed_zst(
        &["tar", "--sort=name", "--mtime=@1", "--owner=0", "--group=0", "--numeric-owner", "-cf", "-", "-C", "/build/musl", "opt/rust"],
        &std::path::Path::new(out).join("rust.tar.zst"),
    )?;
    fs::write(format!("{out}/rust.tar.sha256"), format!("{sum}  rust.tar\n"))?;
    ui::end();
    println!("rust.tar {sum}");
    Ok(())
}

/// Phase 3: build a crate that uses aws-lc-rs (as NOS does) inside nos-os-buildenv, offline. Dependencies are vendored on the host
/// (cargo vendor, the only network step) into <out>/smoke; the container has --network none.
pub fn smoke(out: &str) -> Res<()> {
    let d = format!("{out}/smoke");
    // vendor outside the repo tree: the repo's .cargo/config.toml (offline, vendored nos-build deps) would apply under <out>
    let tmp = std::env::temp_dir().join(format!("nos-smoke-{}", std::process::id()));
    ui::begin("rust-smoke: vendor aws-lc-rs on the host");
    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src"))?;
    for f in ["Cargo.toml", "Cargo.lock", "src/main.rs"] {
        fs::copy(format!("smoke/{f}"), tmp.join(f))?;
    }
    if !Command::new("cp").args(["-a", "smoke/shared"]).arg(&tmp).status()?.success() { return Err("copy smoke/shared failed".into()); }
    let o = Command::new("cargo").args(["vendor", "--locked", "vendor"]).current_dir(&tmp).stderr(ui::err()).output()?;
    if !o.status.success() { return Err("cargo vendor failed".into()); }
    let st = Command::new("cp").arg("-a").arg(&tmp).arg(&d).status()?; // keeps the vendor tree as is
    let _ = fs::remove_dir_all(&tmp);
    if !st.success() { return Err("copy smoke dir failed".into()); }
    fs::create_dir_all(format!("{d}/.cargo"))?;
    fs::write(format!("{d}/.cargo/config.toml"), String::from_utf8_lossy(&o.stdout).to_string() + "[net]\noffline = true\n")?;
    let m = fs::metadata(".")?;
    let mut s = Session::start_as("nos-os-buildenv", &[(&fs::canonicalize(&d)?.to_string_lossy(), "/smoke", false)], Some(&format!("{}:{}", m.uid(), m.gid())))?;
    s.env("HOME", "/tmp");
    s.cwd = "/smoke".into();
    ui::begin("rust-smoke: cargo build --release (offline)");
    s.run(&["cargo", "build", "--release", "--offline", "--locked"])?;
    s.env("LD_LIBRARY_PATH", "/smoke/target/release"); // the dylib crate (cargo >= 1.100 has no release/deps); libstd is found through /etc/ld-musl-x86_64.path
    let r = s.out(&["/smoke/target/release/smoke"])?;
    let needed = s.out(&["readelf", "-d", "/smoke/target/release/smoke"])?;
    let n = needed.lines().filter(|l| l.contains("NEEDED") && (l.contains("libshared") || l.contains("libstd"))).count();
    if n != 2 { return Err(format!("smoke is not dynamic against libshared and libstd (found {n} of 2)").into()); }
    ui::end();
    println!("rust-smoke: OK ({r})");
    Ok(())
}
