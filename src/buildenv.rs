//! Kernel build environment (was build/buildenv.sh): every component of sbom/buildenv.cdx.json, in nos-os:order, built with the
//! musl toolchain into /opt/nos-buildenv, then packed deterministically.
use crate::{docker::Session, recipes, sbom::{self, Res}};
use std::{fs, path::Path};

const TARGET: &str = "x86_64-nos-linux-musl";
const PREFIX: &str = "/opt/nos-buildenv";

pub struct Opts {
    pub image: String,        // nos-os-builder (pass A) or nos-os-boot (pass B)
    pub toolchain: String,    // host path of toolchain.tar.zst
    pub out: String,          // host dir for buildenv.tar.zst / .sha256
    pub boot: Option<String>, // pass B: where the bootstrap buildenv lives in the image
    pub only: Vec<String>,    // dev loop: rebuild just these on top of the existing out/buildenv.tar.zst
}

pub fn build(o: &Opts) -> Res<()> {
    crate::fetch::fetch("sbom/buildenv.cdx.json", "cache")?;
        let doc = sbom::load("sbom/buildenv.cdx.json")?;
    fs::create_dir_all(&o.out)?;
    let base = Path::new(&o.out).join("buildenv.tar.zst");
    let mut mounts: Vec<(&str, &str, bool)> = vec![("cache", "/cache", true), (&o.toolchain, "/in/toolchain.tar.zst", true)];
    let base_s = base.to_string_lossy().into_owned();
    if !o.only.is_empty() {
        mounts.push((&base_s, "/in/buildenv.tar.zst", true));
    }
    let mut s = Session::start(&o.image, &mounts)?;
    s.run(&["tar", "-xf", "/in/toolchain.tar.zst", "-C", "/"])?;
    // dynamic buildenv programs (bash first on PATH) need musl's loader; pass B stages it, the Debian builder does not have it
    s.run(&["mkdir", "-p", "/lib"])?;
    s.run(&["ln", "-sf", "/opt/nos-toolchain/x86_64-nos-linux-musl/usr/lib/libc.so", "/lib/ld-musl-x86_64.so.1"])?;

    let sys_path = s.out(&["printenv", "PATH"])?;
    let boot_bin = o.boot.as_ref().map(|b| format!(":{b}/bin")).unwrap_or_default();
    s.env("PATH", &format!("{PREFIX}/bin:/opt/nos-toolchain/bin{boot_bin}:{sys_path}"));
    s.env("LC_ALL", "C");
    s.env("TZ", "UTC");
    // Pass B: the bootstrap tools live under $BOOT but were built for /opt/nos-buildenv; perl and bison read their data at runtime.
    if let Some(b) = &o.boot {
        let list = |args: &[&str]| -> Res<Vec<String>> {
            let mut v: Vec<String> = s.out(args)?.lines().map(String::from).collect();
            v.sort();
            Ok(v)
        };
        let root = format!("{b}/lib/perl5");
        let vers = list(&["find", &root, "-mindepth", "1", "-maxdepth", "1", "-type", "d"])?;
        let mut dirs: Vec<String> = vers.iter().map(|d| format!("{d}/")).collect();
        dirs.extend(vers.iter().map(|d| format!("{d}/x86_64-linux")));
        s.env("PERL5LIB", &dirs.join(":"));
        s.env("BISON_PKGDATADIR", &format!("{b}/share/bison"));
    }
    // Native build of musl-static programs: build == host == target, so configure runs its test programs.
    for (k, v) in [("CC", "gcc"), ("AR", "ar"), ("RANLIB", "ranlib"), ("STRIP", "strip")] {
        s.env(k, v); // native musl toolchain: unprefixed, first on PATH
    }
    let cflags = format!("-O2 -ffile-prefix-map=/build=. -I{PREFIX}/include");
    s.env("CFLAGS", &cflags);
    s.env("CPPFLAGS", &format!("-I{PREFIX}/include"));
    s.env("LDFLAGS", &format!("--static -L{PREFIX}/lib"));
    for (k, v) in [("MAKEINFO", "true"), ("HELP2MAN", "true"), ("FORCE_UNSAFE_CONFIGURE", "1")] {
        s.env(k, v); // no docs; configure may run as root in a container
    }
    let j = std::thread::available_parallelism()?.get().to_string();

    s.run(&["rm", "-rf", "/build"])?;
    s.run(&["mkdir", "/build"])?;
    if !o.only.is_empty() {
        s.run(&["tar", "-xf", "/in/buildenv.tar.zst", "-C", "/"])?;
    }
    let mut comps: Vec<&serde_json::Value> = sbom::components(&doc).iter().collect();
    comps.sort_by_key(|c| c["properties"][0]["value"].as_str().unwrap().parse::<u32>().unwrap());
    let ctx = recipes::Ctx { prefix: PREFIX, target: TARGET, cflags: &cflags, j: &j };
    comps.retain(|c| o.only.is_empty() || o.only.iter().any(|x| x == c["name"].as_str().unwrap()));
    let total = comps.len();
    for (i, c) in comps.into_iter().enumerate() {
        let n = c["name"].as_str().unwrap();
        crate::ui::begin(&format!("[{}/{total}] {n} {}", i + 1, c["version"].as_str().unwrap_or("")));
        s.cwd = "/build".into();
        let tarball = sbom::url(c).unwrap().rsplit('/').next().unwrap();
        s.run(&["mkdir", n])?;
        s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "-C", n, "--strip-components=1"])?;
        s.cwd = format!("/build/{n}");
        recipes::build(&s, n, &ctx)?;
    }
    s.cwd = "/".into();

    crate::ui::begin("pack buildenv.tar.zst");
    // Drop docs, strip, pack deterministically (hash of the uncompressed tar: zstd output varies by version).
    s.run(&["rm", "-rf", &format!("{PREFIX}/man"), &format!("{PREFIX}/share/man"), &format!("{PREFIX}/share/info"), &format!("{PREFIX}/share/doc"), &format!("{PREFIX}/lib/pkgconfig")])?;
    s.run(&["find", &format!("{PREFIX}/lib"), "-maxdepth", "1", "-name", "*.la", "-delete"])?;
    s.run_lenient(&["find", PREFIX, "-type", "f", "-perm", "-u+x", "-exec", "strip", "--strip-unneeded", "{}", ";"])?;
    let epoch = s.out(&["printenv", "SOURCE_DATE_EPOCH"])?;
    let _ = fs::remove_file(&base);
    let sum = s.stream_hashed_zst(&["tar", "--sort=name", &format!("--mtime=@{epoch}"), "--owner=0", "--group=0", "--numeric-owner", "-cf", "-", "-C", "/", "opt/nos-buildenv"], &base)?;
    let line = format!("{sum}  buildenv.tar\n");
    fs::write(Path::new(&o.out).join("buildenv.tar.sha256"), &line)?;
    crate::ui::end();
    print!("buildenv.tar sha256 {line}");
    Ok(())
}
