//! The dev image's own tools (sbom/dev.cdx.json, image/dev/getent.c), built in the rootfs session into {w}/dev.
//! Where they go in the image is `DEV_FILES` (src/boot.rs); nothing here is ever in a prod or release image.
use crate::{docker::Session, sbom::{self, Res}, ui};

/// busybox: allnoconfig plus these.
const BUSYBOX: &[&str] = &[
    "BUSYBOX", "SH_IS_NONE", "BASH_IS_NONE",
    "STATIC", "LONG_OPTS", "SHOW_USAGE", "FEATURE_VERBOSE_USAGE",
    "PING", "PING6", "FEATURE_IPV6", "FEATURE_PREFER_IPV4_ADDRESS", "FEATURE_FANCY_PING", "ARPING", "FLOAT_DURATION",
    "AWK", "CAT", "GREP", "FEATURE_GREP_CONTEXT", "HEAD", "FEATURE_FANCY_HEAD", "RM", "SLEEP", "FEATURE_FANCY_SLEEP",
    "STAT", "FEATURE_STAT_FORMAT", "TAIL", "FEATURE_FANCY_TAIL", "TEST", "TIMEOUT", "TR", "FEATURE_TR_CLASSES", "WC",
];

/// What `busybox --list` must print (`DEV_FILES` links these, `ping` as a copy; `ping6` comes with PING6 and gets no link).
const APPLETS: &[&str] = &["arping", "awk", "cat", "grep", "head", "ping", "ping6", "rm", "sleep", "stat", "tail", "test", "timeout", "tr", "wc"];

fn unpack(s: &mut Session, name: &str) -> Res<()> {
    let tarball = sbom::tarball("sbom/dev.cdx.json", name)?;
    let dir = format!("/build/dev/{name}");
    s.cwd = "/".into();
    s.run(&["mkdir", "-p", &dir])?;
    s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "-C", &dir, "--strip-components=1"])?;
    s.cwd = dir;
    Ok(())
}

pub fn build(s: &mut Session, w: &str) -> Res<()> {
    let out = format!("{w}/dev");
    let j = format!("-j{}", std::thread::available_parallelism()?.get());
    for k in ["CPPFLAGS", "LDFLAGS", "LD_LIBRARY_PATH"] {
        s.unset(k); // left by the openssh recipe
    }
    s.env("CC", "gcc");
    s.env("CFLAGS", "-O2 -ffile-prefix-map=/build=.");
    s.env("KCONFIG_NOTIMESTAMP", "1"); // busybox stamps the build time otherwise
    s.run(&["rm", "-rf", "/build/dev", &out])?;
    s.run(&["mkdir", "-p", &out])?;
    let install = |s: &Session, f: &str, name: &str| -> Res<()> {
        let to = format!("{out}/{name}");
        s.run(&["install", "-m", "0755", f, &to])?;
        s.run(&["strip", "--strip-unneeded", &to])
    };

    ui::begin("dev: busybox");
    unpack(s, "busybox")?;
    let host = ["HOSTCC=gcc", "HOSTCFLAGS=-O2", "HOSTLDFLAGS=--static"];
    let make = |s: &Session, args: &[&str]| -> Res<()> {
        let mut v = vec!["make"];
        v.extend(host);
        v.extend(args);
        s.run_quiet(&v)
    };
    s.unset("CFLAGS"); // busybox takes its own from the config
    // everything off, then our symbols on (its kconfig ignores KCONFIG_ALLCONFIG for allnoconfig); oldconfig takes the defaults of the
    // sub-options that appear, without a terminal
    make(s, &["allnoconfig"])?;
    let mut cfg = s.out(&["cat", ".config"])? + "\n";
    cfg = cfg.replace("CONFIG_SH_IS_ASH=y\n", "# CONFIG_SH_IS_ASH is not set\n"); // no shell in busybox: the choice defaults to ash
    for c in BUSYBOX {
        let (on, off) = (format!("CONFIG_{c}=y\n"), format!("# CONFIG_{c} is not set\n"));
        if cfg.contains(&off) {
            cfg = cfg.replace(&off, &on);
        } else if !cfg.contains(&on) {
            cfg += &on;
        }
    }
    s.write_file(".config", &cfg, "644")?;
    make(s, &["oldconfig"])?;
    let got = s.out(&["cat", ".config"])?;
    if let Some(c) = BUSYBOX.iter().find(|c| !got.lines().any(|l| l == format!("CONFIG_{c}=y"))) {
        return Err(format!("busybox: CONFIG_{c} did not survive kconfig").into());
    }
    make(s, &[&j, "busybox"])?;
    // exactly these applets: a sub-option must not drag in another one
    let applets = s.out(&["./busybox", "--list"])?;
    if applets.split_whitespace().collect::<Vec<_>>() != APPLETS {
        return Err(format!("busybox has other applets than expected: {}", applets.replace('\n', " ")).into());
    }
    install(s, "busybox", "busybox")?;
    s.env("CFLAGS", "-O2 -ffile-prefix-map=/build=.");

    ui::begin("dev: ip (iproute2)");
    unpack(s, "iproute2")?;
    // optional libraries off: PKG_CONFIG=false makes every probe fail; no eBPF
    s.run_env(&["./configure"], &[("PKG_CONFIG", "false"), ("LIBBPF_FORCE", "off")])?;
    s.run_env(&["make", &j, "SUBDIRS=lib ip"], &[("LDFLAGS", "--static")])?;
    install(s, "ip/ip", "ip")?;

    ui::begin("dev: libpcap, tcpdump");
    unpack(s, "libpcap")?;
    s.run_quiet(&["./configure", "--prefix=/build/dev/pcap", "--disable-shared", "--disable-usb", "--disable-netmap", "--disable-bluetooth", "--disable-dbus", "--disable-rdma", "--without-dpdk", "--without-libnl"])?;
    s.run_quiet(&["make", &j])?;
    s.run_quiet(&["make", "install"])?;
    unpack(s, "tcpdump")?;
    s.env("PKG_CONFIG", "false");
    let path = s.out(&["printenv", "PATH"])?;
    s.env("PATH", &format!("/build/dev/pcap/bin:{path}")); // pcap-config
    s.env("CPPFLAGS", "-I/build/dev/pcap/include");
    s.env("LDFLAGS", "--static -L/build/dev/pcap/lib");
    s.run_quiet(&["./configure", "--without-crypto", "--disable-smb"])?;
    s.run_quiet(&["make", &j])?;
    install(s, "tcpdump", "tcpdump")?;
    s.env("PATH", &path);
    for k in ["PKG_CONFIG", "CPPFLAGS", "LDFLAGS"] {
        s.unset(k);
    }

    ui::begin("dev: pamtester, getent");
    unpack(s, "pamtester")?;
    // a 2005 configure: name the triplet (its config.guess predates musl) and let today's gcc accept its probes
    let cflags = "-O2 -ffile-prefix-map=/build=. -Wno-implicit-function-declaration -Wno-implicit-int -Wno-int-conversion -Wno-incompatible-pointer-types";
    s.env("CFLAGS", cflags);
    s.env("CPPFLAGS", &format!("-I{w}/pam/usr/include"));
    s.env("LDFLAGS", &format!("-L{w}/pam/lib"));
    s.env("LD_LIBRARY_PATH", &format!("{w}/pam/lib")); // configure's test programs
    s.run_quiet(&["./configure", "--build=x86_64-pc-linux-gnu", "--host=x86_64-pc-linux-gnu"])?;
    s.run_quiet(&["make", &j, &format!("CFLAGS={cflags}")])?; // src/Makefile.am sets its own CFLAGS
    install(s, "src/pamtester", "pamtester")?;
    for k in ["CPPFLAGS", "LDFLAGS", "LD_LIBRARY_PATH", "CFLAGS", "CC", "KCONFIG_NOTIMESTAMP"] {
        s.unset(k);
    }
    s.cwd = "/".into();
    s.run(&["gcc", "-O2", "-static", "-Wall", "-Wextra", "-Werror", "-ffile-prefix-map=/src=.", "-o", &format!("{out}/getent"), "/src/image/dev/getent.c"])?;
    s.run(&["strip", "--strip-unneeded", &format!("{out}/getent")])
}
