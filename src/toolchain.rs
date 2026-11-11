//! Stages 1-6 of the musl GCC toolchain (was build/toolchain.sh) and its self-test (was build/verify.sh).
use crate::{docker::Session, sbom::{self, Res}};
use std::{fs, path::Path};

const TARGET: &str = "x86_64-nos-linux-musl";
const PREFIX: &str = "/opt/nos-toolchain";
const IMAGE: &str = "nos-os-builder";

struct Sb(serde_json::Value);
impl Sb {
    fn comp(&self, n: &str) -> &serde_json::Value {
        sbom::components(&self.0).iter().find(|c| c["name"] == n).unwrap_or_else(|| panic!("no component {n}"))
    }
    fn tarball(&self, n: &str) -> String {
        sbom::url(self.comp(n)).unwrap().rsplit('/').next().unwrap().to_string()
    }
}

/// unpack <name> <dest>: strip the top dir
fn unpack(s: &Session, sb: &Sb, name: &str, dest: &str) -> Res<()> {
    s.run(&["mkdir", "-p", dest])?;
    s.run(&["tar", "-xf", &format!("/cache/{}", sb.tarball(name)), "-C", dest, "--strip-components=1"])
}

pub fn build(out: &str) -> Res<()> {
    crate::fetch::fetch("sbom/toolchain.cdx.json", "cache")?;
        let sb = Sb(sbom::load("sbom/toolchain.cdx.json")?);
    fs::create_dir_all(out)?;
    for f in ["toolchain.tar.zst", "toolchain.tar.sha256"] {
        let _ = fs::remove_file(Path::new(out).join(f));
    }
    let mut s = Session::start(IMAGE, &[("cache", "/cache", true)])?;
    let sysroot = format!("{PREFIX}/{TARGET}");
    let j = std::thread::available_parallelism()?.get().to_string();
    let jf = format!("-j{j}");
    let path = format!("{PREFIX}/bin:{}", s.out(&["printenv", "PATH"])?);
    s.env("PATH", &path);
    s.env("LC_ALL", "C");
    s.env("TZ", "UTC");
    // Same-path builds keep debug info and __FILE__ identical; remap anyway so the path is not baked in.
    s.env("CFLAGS", &format!("-O2 -ffile-prefix-map=/build=. -ffile-prefix-map={PREFIX}=/opt/nos-toolchain"));
    s.env("CXXFLAGS", "-O2 -ffile-prefix-map=/build=.");
    s.run(&["rm", "-rf", "/build"])?;
    s.run(&["mkdir", "-p", "/build"])?;
    s.cwd = "/build".into();

    let (prefix, target) = (format!("--prefix={PREFIX}"), format!("--target={TARGET}"));
    let withsys = format!("--with-sysroot={sysroot}");
    let binutils_flags = ["--disable-nls", "--disable-multilib", "--disable-werror", "--disable-gprofng", "--enable-deterministic-archives"];

    crate::ui::begin("[1/6] binutils");
    unpack(&s, &sb, "binutils", "binutils-src")?;
    s.run(&["mkdir", "binutils-build"])?;
    s.cwd = "/build/binutils-build".into();
    let mut a = vec!["../binutils-src/configure", &prefix, &target, &withsys];
    a.extend(binutils_flags);
    s.run(&a)?;
    s.run(&["make", &jf])?;
    s.run(&["make", "install"])?;
    s.cwd = "/build".into();

    crate::ui::begin("[2/6] linux headers");
    unpack(&s, &sb, "linux", "linux-src")?;
    s.run(&["make", "-C", "linux-src", "ARCH=x86_64", &format!("INSTALL_HDR_PATH={sysroot}/usr"), "headers_install"])?;

    // gcc source with gmp/mpfr/mpc/isl built in-tree (no host libs)
    unpack(&s, &sb, "gcc", "gcc-src")?;
    for l in ["gmp", "mpfr", "mpc", "isl"] {
        unpack(&s, &sb, l, &format!("gcc-src/{l}"))?;
    }
    let build_sysroot = format!("--with-build-sysroot={sysroot}");
    let gcc_common: Vec<&str> = vec![&prefix, &target, &withsys, &build_sysroot, "--disable-nls", "--disable-multilib", "--disable-bootstrap",
        "--disable-werror", "--disable-lto", "--disable-libsanitizer", "--with-pkgversion=nos-os"];
    let in_dir = |s: &mut Session, d: &str| -> Res<()> {
        s.cwd = "/build".into();
        s.run(&["mkdir", d])?;
        s.cwd = format!("/build/{d}");
        Ok(())
    };
    let configure_gcc = |s: &Session, extra: &[&str]| -> Res<()> {
        let mut a = vec!["../gcc-src/configure"];
        a.extend(&gcc_common);
        a.extend(extra);
        s.run(&a)
    };

    crate::ui::begin("[3/6] gcc stage 1");
    in_dir(&mut s, "gcc-stage1")?;
    configure_gcc(&s, &["--enable-languages=c", "--disable-plugin", "--without-headers", "--with-newlib", "--disable-shared", "--disable-threads",
        "--disable-libatomic", "--disable-libgomp", "--disable-libquadmath", "--disable-libssp"])?;
    s.run(&["make", &jf, "all-gcc", "all-target-libgcc"])?;
    s.run(&["make", "install-gcc", "install-target-libgcc"])?;

    crate::ui::begin("[4/6] musl");
    s.cwd = "/build".into();
    unpack(&s, &sb, "musl", "musl-src")?;
    s.cwd = "/build/musl-src".into();
    s.run(&["./configure", "--prefix=/usr", &target, &format!("CC={TARGET}-gcc"), &format!("CROSS_COMPILE={TARGET}-"), "--enable-static", "CFLAGS=-fPIE"])?; // PIC libc.a: static-pie programs (Rust musl targets default to it) link against it
    s.run(&["make", &jf])?;
    s.run(&["make", "install", &format!("DESTDIR={sysroot}")])?;

    crate::ui::begin("[5/6] gcc final");
    in_dir(&mut s, "gcc-final")?;
    configure_gcc(&s, &["--enable-languages=c,c++", "--enable-shared", "--enable-threads=posix", "--disable-libsanitizer", "--disable-plugin"])?;
    s.run(&["make", &jf])?;
    s.run(&["make", "install"])?;

    crate::ui::begin("[6/6] rebuild with musl toolchain (shipped)");
    // Rebuild binutils + gcc as musl-hosted binaries with the toolchain just built, so nothing in the result was compiled
    // by the builder's own gcc/glibc (that is what makes it builder-agnostic).
    let build_triple = s.out(&["gcc", "-dumpmachine"])?;
    let s2 = "/stage2";
    s.env("LDFLAGS", "--static"); // libtool eats a plain -static; only the stage-6 (shipped) binaries need it
    let (b, h) = (format!("--build={build_triple}"), format!("--host={TARGET}"));
    in_dir(&mut s, "binutils2")?;
    let mut a = vec!["../binutils-src/configure", &prefix, &b, &h, &target, &withsys];
    a.extend(binutils_flags);
    s.run(&a)?;
    s.run(&["make", &jf])?;
    s.run(&["make", "install", &format!("DESTDIR={s2}")])?;
    // gcc itself is dynamic (musl loader) so it can dlopen plugins (kernel RANDSTRUCT/STACKLEAK); libstdc++/libgcc stay inside cc1.
    // The builder needs the loader to run the new cc1 while building the target libraries.
    s.run(&["ln", "-sf", &format!("{sysroot}/usr/lib/libc.so"), "/lib/ld-musl-x86_64.so.1"])?;
    s.env("LDFLAGS", "-static-libstdc++ -static-libgcc");
    in_dir(&mut s, "gcc2")?;
    // Hardened defaults of the shipped compiler (opt out per flag: -no-pie, -fno-stack-protector, -fno-stack-clash-protection, ...).
    // ponytail: no _FORTIFY_SOURCE (musl has no *_chk functions) and no CET (-fcf-protection); add if/when musl or the targets use them.
    let hardening = "--with-specs=%{!fno-stack-clash-protection:-fstack-clash-protection} %{!ftrivial-auto-var-init=*:-ftrivial-auto-var-init=zero} %{!c:%{!S:%{!E:%{!r:-Wl,-z,now}}}}";
    configure_gcc(&s, &[&b, &h, "--enable-languages=c,c++", "--enable-shared", "--enable-threads=posix", "--enable-default-pie", "--enable-default-ssp", "--enable-plugin", "--disable-libcc1", hardening])?;
    s.run(&["make", &jf])?;
    s.run(&["make", "install", &format!("DESTDIR={s2}")])?;
    // plugin headers include <gmp.h>, <mpfr.h> and <mpc.h>, which the in-tree libraries never install
    let ver = s.out(&[&format!("{TARGET}-gcc"), "-dumpversion"])?;
    for h in ["gmp.h", "mpfr.h", "mpc.h"] { // generated (gmp) or in the source tree (mpfr, mpc)
        let found = s.out(&["find", "/build/gcc2/gmp", "/build/gcc-src/mpfr", "/build/gcc-src/mpc", "-name", h])?;
        let src = found.lines().next().ok_or(format!("no {h} for the plugin headers"))?;
        s.run(&["cp", src, &format!("{s2}{PREFIX}/lib/gcc/{TARGET}/{ver}/plugin/include/")])?;
    }
    s.cwd = "/build".into();
    // musl + kernel headers from stage 4 (libgcc/libstdc++ from stage 6 win)
    s.run(&["cp", "-an", &format!("{sysroot}/."), &format!("{s2}{sysroot}/")])?;
    s.run(&["rm", "-rf", &format!("{s2}{PREFIX}/share/man"), &format!("{s2}{PREFIX}/share/info")])?;

    // Pack deterministically.
    // ponytail: the shell version meant to strip binaries here but `$TARGET` was unset inside its `sh -c`, so nothing was ever
    // stripped and every published hash (15cb74b0) is of unstripped binaries. Kept as is for hash parity; stripping is an
    // improvement that re-baselines every downstream hash (`find <stage2> -type f -perm -u+x -exec <target>-strip --strip-unneeded {} ;`).
    // The canonical hash is of the uncompressed tar: zstd output varies between zstd versions on different builders.
    let epoch = s.out(&["printenv", "SOURCE_DATE_EPOCH"])?;
    let sum = s.stream_hashed_zst(
        &["tar", "--sort=name", &format!("--mtime=@{epoch}"), "--owner=0", "--group=0", "--numeric-owner", "-cf", "-", "-C", s2, "opt/nos-toolchain"],
        &Path::new(out).join("toolchain.tar.zst"),
    )?;
    let line = format!("{sum}  toolchain.tar\n");
    fs::write(Path::new(out).join("toolchain.tar.sha256"), &line)?;
    print!("{line}");
    Ok(())
}

/// Unpack the tarball in a fresh builder container and prove it produces a static musl binary.
pub fn verify(out: &str) -> Res<()> {
    let t = std::env::temp_dir().join(format!("nos-verify-{}", std::process::id()));
    fs::create_dir_all(&t)?;
    fs::write(t.join("h.c"), "#include <stdio.h>\nint main(void){puts(\"hello\");return 0;}\n")?;
    fs::write(t.join("h.cc"), "#include <iostream>\nint main(){std::cout<<\"hi\\n\";}\n")?;
    let (outp, tp) = (out.to_string(), t.to_string_lossy().into_owned());
    let mut s = Session::start(IMAGE, &[(&outp, "/out", true), (&tp, "/t", true)])?;
    crate::ui::begin("verify toolchain");
    s.run(&["tar", "-xf", "/out/toolchain.tar.zst", "-C", "/"])?;
    s.run(&["ln", "-sf", &format!("{PREFIX}/{TARGET}/usr/lib/libc.so"), "/lib/ld-musl-x86_64.so.1"])?; // gcc is dynamic (plugins)
    let path = format!("{PREFIX}/bin:{}", s.out(&["printenv", "PATH"])?);
    s.env("PATH", &path);
    s.cwd = "/tmp".into();
    s.run(&[&format!("{TARGET}-gcc"), "-static", "-O2", "/t/h.c", "-o", "h"])?;
    s.run(&[&format!("{TARGET}-g++"), "-static", "-O2", "/t/h.cc", "-o", "hpp"])?;
    // hardened defaults: a plain dynamic compile (never run: no loader here) must be PIE, SSP, full RELRO + BIND_NOW, auto-zeroed locals
    fs::write(t.join("ssp.c"), "#include <string.h>\nint f(const char *s){char b[64];strcpy(b,s);return b[3];}\nint main(int c,char**v){return f(v[0]);}\n")?;
    s.run(&[&format!("{TARGET}-gcc"), "-O2", "/t/ssp.c", "-o", "ssp"])?;
    let (hdr, dynsec, syms) = (s.out(&["readelf", "-h", "ssp"])?, s.out(&["readelf", "-d", "-l", "ssp"])?, s.out(&["readelf", "-s", "ssp"])?);
    let check = |ok: bool, what: &str| if ok { Ok(()) } else { Err(format!("verify: {what}")) };
    check(s.out(&["./h"])? == "hello" && s.out(&["./hpp"])? == "hi", "hello programs print the wrong output")?;
    check(hdr.contains("DYN"), "default output is not PIE")?;
    check(syms.contains("__stack_chk_fail"), "no default stack protector")?;
    check(dynsec.contains("BIND_NOW") && dynsec.contains("GNU_RELRO"), "no default full RELRO")?;
    check(s.out(&[&format!("{TARGET}-gcc"), "-Q", "--help=common", "-O2"])?.lines().any(|l| l.contains("-ftrivial-auto-var-init=") && l.contains("zero")), "auto-var-init is not zero by default")?;
    check(!s.out(&["readelf", "-d", "h"])?.contains("NEEDED"), "h has dynamic dependencies")?;
    let strings = s.out(&["strings", "h"])?;
    check(!strings.contains("/build") && !strings.contains("/opt/nos-toolchain"), "builder paths in binary")?;
    // the compiler itself needs musl's libc and nothing else from the builder
    let needed = s.out(&["readelf", "-d", &format!("{PREFIX}/libexec/gcc/{TARGET}/{}/cc1", s.out(&[&format!("{TARGET}-gcc"), "-dumpversion"])?)])?;
    check(needed.lines().filter(|l| l.contains("NEEDED")).all(|l| l.contains("libc.so")), "cc1 needs more than musl libc")?;
    // plugin support: a gcc plugin built with the shipped g++ is loaded by cc1 (what the kernel's RANDSTRUCT/STACKLEAK need)
    fs::write(t.join("p.cc"), "#include \"gcc-plugin.h\"\n#include \"plugin-version.h\"\nint plugin_is_GPL_compatible;\nint plugin_init(struct plugin_name_args*a,struct plugin_gcc_version*v){(void)a;return !plugin_default_version_check(v,&gcc_version);}\n")?;
    let inc = format!("{}/include", s.out(&[&format!("{TARGET}-gcc"), "-print-file-name=plugin"])?);
    s.run(&[&format!("{TARGET}-g++"), "-shared", "-fPIC", "-fno-rtti", "-static-libstdc++", "-static-libgcc", "-I", &inc, "/t/p.cc", "-o", "p.so"])?;
    s.run(&[&format!("{TARGET}-gcc"), "-fplugin=./p.so", "-c", "/t/h.c", "-o", "h.o"])?;
    let _ = fs::remove_dir_all(&t);
    crate::ui::end();
    println!("verify: OK");
    Ok(())
}
