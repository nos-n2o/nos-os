//! Per-component build recipes for the buildenv (was build/recipes/*.sh). Default recipe:
//! `./configure --prefix=... --build=T --host=T --disable-nls <flags>; make -jN; make install`.
use crate::{docker::Session, sbom::Res};

pub struct Ctx<'a> {
    pub prefix: &'a str,
    pub target: &'a str,
    pub cflags: &'a str,
    pub j: &'a str,
}

fn flags(name: &str) -> &'static [&'static str] {
    match name {
        "bash" => &["--without-bash-malloc", "--disable-readline", "--disable-history", "--disable-bang-history", "--disable-progcomp", "--disable-help-builtin"],
        "bison" => &["--disable-yacc"],
        "coreutils" => &["--disable-acl", "--disable-xattr", "--disable-libcap", "--without-selinux", "--disable-libsmack", "--enable-install-program=hostname"],
        "e2fsprogs" => &["CPPFLAGS=-D_LARGEFILE64_SOURCE", "PKG_CONFIG=true", "ac_cv_func_lseek64=yes", "ac_cv_have_decl_lseek64=yes", "--disable-fsck", "--disable-uuidd", "--disable-e2initrd-helper", "--disable-defrag", "--disable-fuse2fs"], // musl declares lseek64 only with _LARGEFILE64_SOURCE; the bundled libuuid/libblkid are used
        "flex" => &["--disable-bootstrap"],
        "gawk" => &["--without-readline", "--without-mpfr", "--disable-extensions", "--disable-pma"],
        "grep" => &["--disable-perl-regexp"],
        "jq" => &["--disable-docs", "--disable-maintainer-mode", "--with-oniguruma=builtin", "--disable-shared", "--enable-all-static"],
        "make" => &["--without-guile", "--disable-load"],
        "sed" => &["--without-selinux", "--disable-acl"],
        "tar" => &["--without-selinux", "--disable-acl", "--without-posix-acls", "--without-xattrs", "--with-bzip2=bzip2", "--with-gzip=gzip", "--with-xz=xz", "--with-zstd=zstd"],
        "xz" => &["--disable-shared", "--disable-doc", "--disable-scripts"],
        _ => &[],
    }
}

/// Build one component in its unpacked source dir (the session cwd).
pub fn build(s: &Session, name: &str, c: &Ctx) -> Res<()> {
    let (p, j) = (c.prefix, format!("-j{}", c.j));
    let gnu = [format!("--prefix={p}"), format!("--build={}", c.target), format!("--host={}", c.target), "--disable-nls".to_string()];
    let gnu: Vec<&str> = gnu.iter().map(String::as_str).collect();
    let cflags: Vec<&str> = c.cflags.split_whitespace().collect();
    let lib = |f: &str| format!("{p}/lib/{f}");
    let inc = format!("{p}/include/");
    // The environment's LDFLAGS=--static (everything here is static) is replaced for the components that ship shared objects.
    let ld = format!("-L{p}/lib");
    let dynld = [("LDFLAGS", ld.as_str())];
    let make = |a: &[&str]| -> Res<()> {
        let mut v = vec!["make", &j];
        v.extend(a);
        s.run(&v)
    };
    match name {
        // musl has no argp; elfutils' configure insists on it. 1.3 needs -fgnu89-inline with modern gcc. Static lib + header only.
        "argp-standalone" => {
            let mut v = vec!["./configure"];
            v.extend(&gnu);
            s.run_env(&v, &[("CFLAGS", &format!("{} -fgnu89-inline", c.cflags))])?;
            make(&[])?;
            s.run(&["install", "-D", "-m", "644", "libargp.a", &lib("libargp.a")])?;
            s.run(&["install", "-m", "644", "argp.h", &inc])
        }
        "bc" => {
            s.run_env(&["./configure.sh", &format!("--prefix={p}"), "--disable-nls", "-G", "-H"], &[("HOSTCFLAGS", &format!("{} --static", c.cflags))])?;
            make(&[])?;
            s.run(&["make", "install"])
        }
        // Plain Makefile; static lib + bzip2 only (tar needs the program to read .tar.bz2 such as elfutils).
        "bzip2" => make(&["CC=gcc", "AR=ar", "RANLIB=ranlib", &format!("CFLAGS={} -D_FILE_OFFSET_BITS=64", c.cflags), "LDFLAGS=--static", &format!("PREFIX={p}"), "install"]),
        // Only libelf is needed (kernel objtool). configure's __thread probe links with -shared, which clashes with the
        // global --static; musl does support __thread, so answer it ourselves.
        // Needed by NOS's aws-lc-sys (AWS_LC_SYS_STATIC=0 builds libcrypto as a shared object through CMake). Build image only.
        // Bundled libraries, no TLS (nothing is downloaded by a build), no docs or help.
        "cmake" => {
            s.run(&["./bootstrap", &format!("--prefix={p}"), &format!("--parallel={}", c.j), "--", "-DCMAKE_USE_OPENSSL=OFF", "-DBUILD_TESTING=OFF"])?;
            make(&[])?;
            s.run(&["make", "install"])?;
            s.run(&["find", &format!("{p}/share"), "-mindepth", "2", "-maxdepth", "2", "-path", "*cmake*", "-name", "Help", "-exec", "rm", "-rf", "{}", "+"])
        }
        "elfutils" => {
            let mut v = vec!["./configure"];
            v.extend(&gnu);
            v.extend(["--disable-programs", "--disable-libdebuginfod", "--disable-debuginfod", "--disable-demangler", "--without-zstd", "--without-bzlib", "--without-lzma"]);
            s.run_env(&v, &[("ac_cv_tls", "yes")])?;
            make(&["-C", "lib"])?;
            make(&["-C", "libelf", "libelf.a"])?;
            s.run_lenient(&["make", "-C", "libelf", "install-includeHEADERS", "install-pkgincludeHEADERS"])?;
            // The kernel's objtool links a bare -lelf, but libelf.a needs zlib (mandatory in elfutils): fold libz.a into it.
            // ponytail: avoids shipping pkg-config; revisit if another consumer wants a separate libz.
            s.run_stdin(&["ar", "-M"], &format!("create {p}/lib/libelf.a\naddlib libelf/libelf.a\naddlib {p}/lib/libz.a\nsave\nend\n"))?;
            s.run(&["install", "-m", "644", "libelf/libelf.h", "libelf/gelf.h", "libelf/nlist.h", &inc])
        }
        // musl has no fts; one source file, so no autotools bootstrap. Static lib + header only.
        "musl-fts" => {
            s.run(&["touch", "config.h"])?;
            let mut v = vec!["gcc"];
            v.extend(&cflags);
            v.extend(["-I.", "-c", "fts.c", "-o", "fts.o"]);
            s.run(&v)?;
            s.run(&["ar", "rc", "libfts.a", "fts.o"])?;
            s.run(&["ranlib", "libfts.a"])?;
            s.run(&["install", "-D", "-m", "644", "libfts.a", &lib("libfts.a")])?;
            s.run(&["install", "-m", "644", "fts.h", &inc])
        }
        // musl has no obstack; two source files, so no autotools bootstrap. Static lib + header only.
        "musl-obstack" => {
            s.run(&["touch", "config.h"])?;
            for f in ["obstack", "obstack_printf"] {
                let mut v = vec!["gcc"];
                v.extend(&cflags);
                let (src, obj) = (format!("{f}.c"), format!("{f}.o"));
                v.extend(["-I.", "-DHAVE_CONFIG_H", "-c", &src, "-o", &obj]);
                s.run(&v)?;
            }
            s.run(&["ar", "rc", "libobstack.a", "obstack.o", "obstack_printf.o"])?;
            s.run(&["ranlib", "libobstack.a"])?;
            s.run(&["install", "-D", "-m", "644", "libobstack.a", &lib("libobstack.a")])?;
            s.run(&["install", "-m", "644", "obstack.h", &inc])
        }
        "openssl" => {
            // Shared + static: the runtime image links sshd dynamically; --static users still pick libcrypto.a.
            s.run_env(&["./Configure", "linux-x86_64", &format!("-Wl,-rpath,{p}/lib"), "no-tests", "no-docs", "no-module", "no-afalgeng", &format!("--prefix={p}"), "--libdir=lib"], &dynld)?;
            make(&["build_sw"])?;
            s.run(&["make", "install_sw"])
        }
        "perl" => {
            let l = "/opt/nos-toolchain/x86_64-nos-linux-musl/usr/lib"; // Configure otherwise inspects the host's libc
            // -Ud_eaccess: musl has no declared eaccess. cf_*/my*: Config.pm would otherwise record the builder's host and date.
            // Configure stamps `date` into Config.pm/config.h and ignores -Dcf_time: give it a fixed date (Configure only).
            s.run(&["mkdir", "-p", "/tmp/datefix"])?;
            s.write_file("/tmp/datefix/date", "#!/bin/sh\necho \"Tue Nov 14 22:13:20 UTC 2023\"\n", "755")?;
            let path = format!("/tmp/datefix:{}", s.out(&["printenv", "PATH"])?);
            s.run_env(&["sh", "./Configure", "-des", &format!("-Dprefix={p}"), "-Uusedl", "-Dusethreads=undef", "-Dman1dir=none", "-Dman3dir=none", "-Dcc=gcc",
                "-Dldflags=--static", &format!("-Dlibpth={l}"), &format!("-Dloclibpth={l}"), &format!("-Dglibpth={l}"), &format!("-Dlibc={l}/libc.a"), "-Dlibs=-lm",
                "-Dlocincpth= ", "-Ud_eaccess", "-Dcf_by=nos", "-Dcf_email=nos@nos-os", "-Dcf_time=reproducible", "-Dmyhostname=nos", "-Dmydomain=.nos",
                "-Dmyuname=nos-os", "-Dperladmin=root"], &[("PATH", &path)])?;
            make(&[])?;
            s.run(&["make", "install"])
        }
        "zlib" => {
            s.run_env(&["./configure", &format!("--prefix={p}")], &dynld)?; // libz.a and libz.so
            make(&[])?;
            s.run(&["make", "install"])
        }
        "zstd" => {
            make(&[&format!("PREFIX={p}"), "ZSTD_LEGACY_SUPPORT=0", "-C", "lib", "install-static", "install-includes"])?;
            make(&[&format!("PREFIX={p}"), "ZSTD_LEGACY_SUPPORT=0", "-C", "programs", "install"])
        }
        _ => {
            let mut v = vec!["./configure"];
            v.extend(&gnu);
            v.extend(flags(name));
            if name == "bash" {
                // dynamic: the global --static would silently make it static again
                s.run_env(&v, &dynld)?;
                return s.run_env(&["make", &j], &dynld).and_then(|_| s.run_env(&["make", "install"], &dynld));
            }
            s.run(&v)?;
            make(&[])?;
            s.run(&["make", "install"])
        }
    }
}
