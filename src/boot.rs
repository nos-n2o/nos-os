//! Kernel, GRUB, OpenSSH and the rootfs content, built offline in the shipped image (nos-os-buildenv). Was build/{kernel,grub,openssh,
//! kernel-smoke}.sh. The repo is mounted read-only at /src as *input*; results are read back by the host (nothing is written by the container
//! onto the host, so outputs are host-owned).
use crate::{docker::Session, manifest::{self, Manifest}, sbom::{self, Res}};
use std::{fs, path::Path};

const IMAGE: &str = "nos-os-buildenv";
const BUILDENV: &str = "/opt/nos-buildenv";

fn session() -> Res<Session> {
    Session::start(IMAGE, &[(".", "/src", true), ("cache", "/cache", true)])
}

fn sha_line(p: &Path) -> Res<String> {
    crate::ui::end();
    Ok(format!("{}  {}", sbom::sha256_file(p)?, p.file_name().unwrap().to_string_lossy()))
}

fn randstruct_seed(creds: &str, release: bool) -> Res<String> {
    let path = format!("{creds}/local/randstruct.seed");
    if let Ok(v) = fs::read_to_string(&path) {
        return Ok(v);
    }
    if release {
        return Err(format!("--release: {path} missing; release keys are never created by a build (nos-build keygen --release)").into());
    }
    new_seed(creds)
}

/// A fresh secret seed in `<creds>/local/randstruct.seed` (0600).
pub fn new_seed(creds: &str) -> Res<String> {
    use std::io::Read;
    let path = format!("{creds}/local/randstruct.seed");
    let mut b = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect::<String>() + "\n";
    fs::create_dir_all(format!("{creds}/local"))?;
    fs::write(&path, &hex)?;
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(hex)
}

pub fn kernel(out: &str, creds: &str, release: bool) -> Res<()> {
    crate::fetch::fetch("sbom/toolchain.cdx.json", "cache")?;
        let tarball = sbom::tarball("sbom/toolchain.cdx.json", "linux")?;
    fs::create_dir_all(out)?;
    let keydir = crate::sign::keys(creds, release)?.join("pub").to_string_lossy().into_owned();
    let mut s = Session::start(IMAGE, &[(".", "/src", true), ("cache", "/cache", true), (keydir.as_str(), "/sign", true)])?;
    let epoch = s.out(&["printenv", "SOURCE_DATE_EPOCH"])?;
    // Reproducibility: fixed path, user, host, time (no wall clock or builder name in the image).
    for (k, v) in [("KBUILD_BUILD_TIMESTAMP", format!("@{epoch}")), ("KBUILD_BUILD_USER", "nos".into()), ("KBUILD_BUILD_HOST", "nos-os".into()), ("KBUILD_BUILD_VERSION", "1".into()),
        ("ARCH", "x86_64".into()), ("CC", "gcc".into()), ("HOSTCC", "gcc".into()), ("HOSTCXXFLAGS", "-O2 -static-libstdc++ -static-libgcc".into()), ("HOSTLDFLAGS", format!("--static -L{BUILDENV}/lib")), ("HOSTCFLAGS", format!("-I{BUILDENV}/include")),
        ("KCFLAGS", "-ffile-prefix-map=/build/linux=.".into()), ("KAFLAGS", "-ffile-prefix-map=/build/linux=.".into())] {
        s.env(k, &v);
    }
    crate::ui::begin("kernel: configure");
    s.run(&["rm", "-rf", "/build/linux"])?;
    s.run(&["mkdir", "-p", "/build/linux"])?;
    s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "-C", "/build/linux", "--strip-components=1"])?;
    // RANDSTRUCT's seed comes from /dev/urandom, so every build would differ. The first build generates a secret seed under <creds>/local/
    // (gitignored, like the other credentials) and later builds reuse it: reproducible with the same creds dir, a different layout per creds dir.
    // Delete the file to re-roll. Anyone holding the seed can compute the layout, so keep it out of git and out of the image.
    let seed = randstruct_seed(creds, release)?;
    s.write_file("/build/linux/scripts/gen-randstruct-seed.sh", &format!("#!/bin/sh\nSEED={}\necho \"$SEED\" > \"$1\"\nHASH=$(echo -n \"$SEED\" | sha256sum | cut -d\" \" -f1)\necho \"#define RANDSTRUCT_HASHED_SEED \\\"$HASH\\\"\" > \"$2\"\n", seed.trim()), "755")?;
    s.cwd = "/build/linux".into();
    s.run(&["make", "-s", "tinyconfig"])?;

    let mut names: Vec<_> = fs::read_dir("kernel/fragments")?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "config")).collect();
    names.sort();
    let frags: String = names.iter().map(fs::read_to_string).collect::<Result<_, _>>()?;
    s.write_file("/tmp/frags.config", &frags, "644")?;
    s.run_quiet(&["scripts/kconfig/merge_config.sh", "-m", "-O", ".", ".config", "/tmp/frags.config"])?;
    s.run(&["./scripts/config", "--set-str", "LOCALVERSION", "-nos"])?;
    s.run(&["./scripts/config", "--set-str", "SYSTEM_TRUSTED_KEYS", "/sign/ca.pem"])?; // IMA trusts only this cert (per creds): see src/sign.rs
    s.run(&["make", "-s", "olddefconfig"])?;

    // Audit: every requested symbol must have survived kconfig dependency resolution; no forbidden one may be on.
    let config = s.out(&["cat", ".config"])?;
    let has = |l: &str| config.lines().any(|x| x == l);
    let on = |sym: &str| config.lines().any(|x| x.strip_prefix(sym).is_some_and(|r| r.starts_with("=y") || r.starts_with("=m")));
    let mut fail = false;
    for line in frags.lines() {
        if line.starts_with("CONFIG_") {
            if !has(line) {
                crate::ui::note(&format!("AUDIT: requested {line} not in final .config (unmet dependency?)"));
                fail = true;
            }
        } else if line.starts_with("# CONFIG_") && line.ends_with(" is not set") {
            let sym = line[2..].split(' ').next().unwrap();
            if on(sym) {
                crate::ui::note(&format!("AUDIT: {sym} should be off but is on"));
                fail = true;
            }
        }
    }
    for sym in fs::read_to_string("kernel/forbidden.txt")?.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if on(&format!("CONFIG_{sym}")) {
            crate::ui::note(&format!("AUDIT: forbidden CONFIG_{sym} is enabled"));
            fail = true;
        }
    }
    // What NOS needs (the reviewed manifest): every module and feature symbol built in, and a new enough kernel.
    let nos = manifest::parse(&fs::read_to_string(manifest::REVIEWED)?)?;
    for sym in &nos.kernel_symbols {
        if !has(&format!("{sym}=y")) {
            crate::ui::note(&format!("AUDIT: {sym} required by {} is not =y", manifest::REVIEWED));
            fail = true;
        }
    }
    let ver = |v: &str| v.split('.').map(|x| x.parse().unwrap_or(0)).collect::<Vec<u32>>();
    let have = tarball.trim_start_matches("linux-").split(".tar").next().unwrap_or("");
    if ver(have) < ver(&nos.kernel_min) {
        crate::ui::note(&format!("AUDIT: linux {have} is older than the manifest's {}", nos.kernel_min));
        fail = true;
    }
    if fail {
        return Err("kernel config audit failed".into());
    }

    let j = std::thread::available_parallelism()?.get().to_string();
    crate::ui::begin("kernel: build bzImage");
    s.run(&["make", &format!("-j{j}"), "bzImage"])?;
    let o = Path::new(out);
    s.fetch_file("arch/x86/boot/bzImage", &o.join("bzImage"))?;
    s.fetch_file("System.map", &o.join("System.map"))?;
    s.fetch_file(".config", &o.join("config"))?;
    for f in ["bzImage", "System.map", "config"] {
        println!("{}", sha_line(&o.join(f))?);
    }
    Ok(())
}

pub fn grub(out: &str, creds: &str, release: bool) -> Res<()> {
    crate::fetch::fetch("sbom/boot.cdx.json", "cache")?;
        let tarball = sbom::tarball("sbom/boot.cdx.json", "grub")?;
    fs::create_dir_all(out)?;
    let key = crate::sign::keys(creds, release)?; // the public key is embedded: GRUB refuses anything not signed by it
    let keydir = key.join("pub").to_string_lossy().into_owned();
    let mut s = Session::start(IMAGE, &[(".", "/src", true), ("cache", "/cache", true), (keydir.as_str(), "/sign", true)])?;
    let epoch = s.out(&["printenv", "SOURCE_DATE_EPOCH"])?;
    s.env("CFLAGS", "-O2 -ffile-prefix-map=/build=."); // host tools (grub-mkimage) static, like everything else
    s.env("LDFLAGS", "--static");
    crate::ui::begin("grub: build");
    s.run(&["rm", "-rf", "/build/grub"])?;
    s.run(&["mkdir", "-p", "/build/grub", "/tmp/gr"])?;
    s.cwd = "/build/grub".into();
    s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "--strip-components=1"])?;
    s.env("MAKEINFO", "true");
    s.env("HELP2MAN", "true");
    // configure demands a Python, but only gentpl.py (makefile regeneration, not needed for a release tarball) uses it.
    // ponytail: PYTHON=true; if make ever tries to regenerate it fails loudly instead of silently building wrong.
    s.env("PYTHON", "true");
    s.env("BUILD_LDFLAGS", "--static"); // build-time helpers (gentrigtables) run during make; must be static like everything here
    s.write_file("grub-core/extra_deps.lst", "depends bli part_gpt\n", "644")?; // normally written by upstream autogen.sh; release tarballs omit it
    s.run_quiet(&["./configure", "--prefix=/opt/grub", "--with-platform=efi", "--target=x86_64", "--disable-nls", "--disable-werror",
        "--disable-grub-mkfont", "--disable-grub-themes", "--disable-device-mapper", "--disable-libzfs"])?;
    let j = std::thread::available_parallelism()?.get().to_string();
    s.run_quiet(&["make", &format!("-j{j}")])?;
    s.run_quiet(&["make", "install", "DESTDIR=/tmp/gr"])?;

    // Memdisk holds only boot/grub/grub.cfg; build the tar ourselves so its metadata is fixed (grub-mkstandalone uses mtimes).
    s.run(&["mkdir", "-p", "/tmp/md/boot/grub"])?;
    s.run(&["cp", "/src/boot/grub.cfg", "/tmp/md/boot/grub/grub.cfg"])?;
    s.run(&["tar", "--sort=name", &format!("--mtime=@{epoch}"), "--owner=0", "--group=0", "--numeric-owner", "-cf", "/tmp/memdisk.tar", "-C", "/tmp/md", "boot"])?;
    crate::ui::begin("grub: mkimage");
    s.run(&["/tmp/gr/opt/grub/bin/grub-mkimage", "-O", "x86_64-efi", "-d", "/tmp/gr/opt/grub/lib/grub/x86_64-efi", "-p", "(memdisk)/boot/grub",
        "-m", "/tmp/memdisk.tar", "--disable-shim-lock", "--pubkey", "/sign/pub.gpg", "-o", "/tmp/grubx64.efi",
        "part_gpt", "fat", "normal", "linux", "boot", "configfile", "echo", "test", "search", "search_fs_file", "serial", "terminal", "memdisk", "tar", "halt", "pgp", "gcry_rsa", "gcry_sha256"])?;
    let o = Path::new(out);
    s.fetch_file("/tmp/grubx64.efi", &o.join("grubx64.efi"))?;
    println!("{}", sha_line(&o.join("grubx64.efi"))?);
    Ok(())
}

/// Dynamic (musl, libcrypto.so, libz.so) sshd (+ sshd-session, sshd-auth) and ssh-keygen installed into `dest`/usr (inside the container). No ssh client, scp, sftp,
/// PAM, utmp, kerberos or security-key support.
/// Linux-PAM's libpam alone (the one module, pam_nos.so, comes from NOS), built dynamic in `build`, installed under `dest` (`lib/`, `usr/include/security`).
/// Called by `nos-build nos` (NOS's pam crate links -lpam) and by the rootfs stage (sshd --with-pam, libpam.so.0 in /lib): same recipe, same bytes.
pub fn linux_pam(s: &mut Session, build: &str, dest: &str) -> Res<()> {
    let tarball = sbom::tarball("sbom/rootfs.cdx.json", "linux-pam")?;
    s.cwd = "/".into();
    s.run(&["rm", "-rf", build, dest])?;
    s.run(&["mkdir", "-p", build, dest])?;
    s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "-C", build, "--strip-components=1"])?;
    s.cwd = build.into();
    s.env("CC", "gcc");
    s.env("CFLAGS", "-O2 -ffile-prefix-map=/build=.");
    s.run_quiet(&["./configure", "--prefix=/usr", "--libdir=/lib", "--sysconfdir=/etc", "--enable-securedir=/lib/security", "--disable-static", "--disable-nis", "--disable-audit", "--disable-selinux",
        "--disable-econf", "--disable-logind", "--disable-db", "--disable-doc", "--disable-regenerate-docu", "--disable-prelude", "--disable-openssl", "--disable-examples"])?;
    let j = std::thread::available_parallelism()?.get().to_string();
    for d in ["libpam_internal", "libpam"] {
        s.run_quiet(&["make", "-C", d, &format!("-j{j}")])?;
    }
    s.run_quiet(&["make", "-C", "libpam", "install", &format!("DESTDIR={dest}")])?;
    // pam_permit: Linux-PAM refuses a pam_open_session with no session module (sshd then ends every login with exit 254); NOS's stack has none of its own
    s.run_quiet(&["make", "-C", "modules/pam_permit", &format!("-j{j}")])?;
    s.run_quiet(&["make", "-C", "modules/pam_permit", "install", &format!("DESTDIR={dest}")])?;
    s.unset("CC");
    s.unset("CFLAGS"); // the caller's own environment (NOS's cargo build) must not inherit the recipe's
    Ok(())
}

/// `pam`: the libpam tree from `linux_pam` (NOS images: sshd authenticates through PAM); None: no PAM.
fn openssh(s: &mut Session, dest: &str, pam: Option<&str>) -> Res<()> {
    let tarball = sbom::tarball("sbom/rootfs.cdx.json", "openssh")?;
    s.cwd = "/".into();
    s.run(&["rm", "-rf", "/build/openssh"])?;
    s.run(&["mkdir", "-p", "/build/openssh"])?;
    s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "-C", "/build/openssh", "--strip-components=1"])?;
    s.cwd = "/build/openssh".into();
    s.env("CC", "gcc");
    s.env("CFLAGS", "-O2 -ffile-prefix-map=/build=.");
    let (pinc, plib) = pam.map_or((String::new(), String::new()), |p| (format!(" -I{p}/usr/include"), format!(":{p}/lib")));
    s.env("CPPFLAGS", &format!("-I{BUILDENV}/include{pinc}"));
    s.env("LD_LIBRARY_PATH", &format!("{BUILDENV}/lib{plib}")); // configure's test programs run before anything is installed
    s.env("LDFLAGS", &format!("-L{BUILDENV}/lib{}", plib.replace(':', " -L"))); // dynamic: libcrypto, libz (and libpam) are shared objects in the rootfs /lib
    s.run_quiet(&["./configure", "--prefix=/usr", "--without-rpath", "--sysconfdir=/etc/ssh", "--libexecdir=/usr/libexec", "--with-privsep-path=/var/empty",
        if pam.is_some() { "--with-pam" } else { "--without-pam" }, "--without-selinux", "--disable-strip", "--disable-security-key",
        "--disable-utmp", "--disable-utmpx", "--disable-wtmp", "--disable-wtmpx", "--disable-lastlog", "--disable-pututline", "--disable-pututxline",
        &format!("--with-ssl-dir={BUILDENV}"), &format!("--with-zlib={BUILDENV}")])?;
    let j = std::thread::available_parallelism()?.get().to_string();
    s.run_quiet(&["make", &format!("-j{j}"), "sshd", "sshd-session", "sshd-auth", "ssh-keygen"])?;
    for (f, d) in [("sshd", "usr/sbin"), ("sshd-session", "usr/libexec"), ("sshd-auth", "usr/libexec"), ("ssh-keygen", "usr/bin")] {
        let to = format!("{dest}/{d}/{f}");
        s.run(&["install", "-D", "-m", "0755", f, &to])?;
        s.run(&["strip", "--strip-unneeded", &to])?;
    }
    Ok(())
}

/// The rootfs content as a list of dir/file/slink lines (the source of the disk image's root tree; devtmpfs provides the device nodes). Credentials are build inputs, never in git:
/// <creds>/authorized_keys (public keys) and optional <creds>/root.hash (sha512-crypt). Default is image/ (empty keys, root locked).
/// `nos`: a `nos-build nos` work dir (<out>/nos). Everything NOS comes from the reviewed manifest (src/manifest.rs): its binaries and exactly
/// the shared objects they need, ids, and init (-DNOS). `boot_test`: init also reports processes on the console; never a release.
pub fn stage(out: &str, creds: &str, nos: Option<&str>, keys: &str, release: bool, boot_test: bool) -> Res<(Session, String, Vec<String>, Option<Manifest>)> {
    if release && boot_test {
        return Err("--release refused: the boot-test init hook".into());
    }
    let m = nos.map(|d| manifest::reviewed(Path::new(d), false)).transpose()?;
    if let Some(m) = &m {
        m.check_min_sysctls(&fs::read_to_string("init/init.c")?)?;
    }
    crate::fetch::fetch("sbom/toolchain.cdx.json", "cache")?;
    crate::fetch::fetch("sbom/rootfs.cdx.json", "cache")?;
    fs::create_dir_all(out)?;
    let nos_host = nos.zip(m.as_ref()).map(|(d, m)| fs::canonicalize(format!("{d}/target/{}", m.build.profile)).map(|p| p.to_string_lossy().into_owned())).transpose().map_err(|e| format!("NOS build dir (run nos-build nos): {e}"))?;
    let keydir = crate::sign::keys(keys, release)?.join("pub").to_string_lossy().into_owned();
    let mut mounts = vec![(".", "/src", true), ("cache", "/cache", true), (keydir.as_str(), "/sign", true)];
    if let Some(n) = &nos_host {
        mounts.push((n.as_str(), "/nos-bin", true));
    }
    let mut s = Session::start(IMAGE, &mounts)?;
    let epoch = s.out(&["printenv", "SOURCE_DATE_EPOCH"])?;
    let w = "/build/rootfs";
    crate::ui::begin("rootfs: init");
    s.run(&["rm", "-rf", w])?;
    s.run(&["mkdir", "-p", w])?;

    let init_out = format!("{w}/init");
    let mut cc = vec!["gcc", "-O2", "-static", "-Wall", "-Wextra", "-std=gnu11", "-ffile-prefix-map=/src=."];
    let include = format!("-I{w}");
    if let Some(m) = &m {
        s.write_file(&format!("{w}/nos_manifest.h"), &m.init_header()?, "644")?;
        cc.extend(["-DNOS", include.as_str()]);
    }
    if boot_test {
        cc.push("-DBOOT_TEST");
    }
    cc.extend(["-o", init_out.as_str(), "/src/init/init.c"]);
    s.run(&cc)?;
    s.run(&["strip", "--strip-unneeded", &format!("{w}/init")])?;
    let mut roothash = String::new();
    for f in ["image/local/root.hash".to_string(), format!("{creds}/root.hash")] {
        if let Ok(h) = fs::read_to_string(&f) {
            roothash = h.trim_end_matches('\n').to_string();
        }
    }
    let roothash = if roothash.is_empty() || nos.is_some() { "!" } else { &roothash };
    s.write_file(&format!("{w}/shadow"), &format!("root:{roothash}:20000:0:99999:7:::\nsshd:!:20000:0:99999:7:::\n"), "600")?;
    s.write_file(&format!("{w}/authorized_keys"), &if nos.is_some() { fs::read_to_string(format!("{creds}/authorized_keys")).unwrap_or_default() } else { fs::read_to_string(format!("{creds}/authorized_keys"))? }, "600")?; // NOS images ship no root ssh keys, so a release creds dir needs none
    let pam = if nos.is_some() {
        crate::ui::begin("rootfs: linux-pam");
        linux_pam(&mut s, "/build/pam-src", &format!("{w}/pam"))?;
        Some(format!("{w}/pam"))
    } else {
        None
    };
    crate::ui::begin("rootfs: openssh");
    openssh(&mut s, &format!("{w}/ssh"), pam.as_deref())?;

    let mut l = vec![
        "dir /dev 0755 0 0".to_string(),
    ];
    for d in ["proc", "sys", "run", "bin", "etc", "etc/ssh", "usr", "usr/bin", "usr/sbin", "usr/libexec", "var", "var/empty", "var/lib"] {
        l.push(format!("dir /{d} 0755 0 0"));
    }
    l.extend(["dir /etc/keys 0755 0 0", "file /etc/keys/x509_ima.der /sign/ima.der 0644 0 0", "dir /lib 0755 0 0", "dir /tmp 1777 0 0", "dir /root 0700 0 0", "dir /root/.ssh 0700 0 0", "slink /var/run /run 0777 0 0"].map(String::from));
    l.push("dir /sbin 0755 0 0".into());
    l.push(format!("file /sbin/init {w}/init 0755 0 0"));
    // shared objects: musl's loader (which is also libc), libcrypto and libz
    l.push("file /lib/ld-musl-x86_64.so.1 /opt/nos-toolchain/x86_64-nos-linux-musl/usr/lib/libc.so 0755 0 0".into());
    l.push(format!("file /lib/libcrypto.so.3 {BUILDENV}/lib/libcrypto.so.3 0755 0 0"));
    l.push(format!("file /lib/libz.so.1.3.1 {BUILDENV}/lib/libz.so.1.3.1 0755 0 0"));
    l.push("slink /lib/libz.so.1 libz.so.1.3.1 0777 0 0".into());
    if nos.is_none() {
        // bring-up only: NOS images have no shell, no root login and no ssh outside nos-sshd
        l.push(format!("file /bin/bash {BUILDENV}/bin/bash 0755 0 0"));
        l.push("slink /bin/sh bash 0777 0 0".into());
        l.push(format!("file /usr/bin/ssh-keygen {w}/ssh/usr/bin/ssh-keygen 0755 0 0"));
        l.push("file /etc/ssh/sshd_config /src/image/etc/ssh/sshd_config 0600 0 0".into());
        l.push(format!("file /root/.ssh/authorized_keys {w}/authorized_keys 0600 0 0"));
    }
    l.push(format!("file /usr/sbin/sshd {w}/ssh/usr/sbin/sshd 0755 0 0"));
    l.push(format!("file /usr/libexec/sshd-session {w}/ssh/usr/libexec/sshd-session 0755 0 0"));
    l.push(format!("file /usr/libexec/sshd-auth {w}/ssh/usr/libexec/sshd-auth 0755 0 0"));
    if let Some(m) = &m {
        for d in ["usr/local", "usr/local/bin"] {
            l.push(format!("dir /{d} 0755 0 0"));
        }
        // PAM: libpam, the one module (NOS's pam_nos.so, from the payload below), its stack, and `nos` as the login shell of NOS users
        let libpam = s.out(&["readlink", "-f", &format!("{w}/pam/lib/libpam.so.0")])?;
        s.run(&["cp", libpam.trim(), &format!("{w}/libpam.so.0")])?;
        s.run(&["strip", "--strip-unneeded", &format!("{w}/libpam.so.0")])?;
        l.push(format!("file /lib/libpam.so.0 {w}/libpam.so.0 0755 0 0"));
        l.push("dir /lib/security 0755 0 0".into());
        s.run(&["strip", "--strip-unneeded", &format!("{w}/pam/lib/security/pam_permit.so")])?;
        l.push(format!("file /lib/security/pam_permit.so {w}/pam/lib/security/pam_permit.so 0755 0 0"));
        l.extend(["dir /etc/pam.d 0755 0 0", "file /etc/pam.d/nos-sshd /src/image/etc/pam.d/nos-sshd 0644 0 0", "slink /usr/bin/nos /usr/local/bin/nos 0777 0 0"].map(String::from));
        l.extend(nos_payload(&mut s, w, m)?); // needs /lib/security above
        for (path, target) in &m.links {
            l.push(format!("slink {path} {target} 0777 0 0"));
        }
    }
    l.push("dir /var/lib/nos 0755 0 0".into()); // mount point of the persistent data partition (disk boot), else plain rootfs
    l.push(format!("file /etc/shadow {w}/shadow 0600 0 0"));
    for f in ["passwd", "group", "shells"] {
        if let Some(m) = &m {
            // NOS images: the manifest's users and groups next to root and sshd; root has no shell and no password; /etc/shells is only `nos`
            let extra = match f { "passwd" => m.passwd(), "group" => m.group_lines(), _ => String::new() };
            let base = if f == "shells" { "/usr/bin/nos\n".to_string() } else { fs::read_to_string(format!("image/etc/{f}"))?.replace("/bin/bash", "/bin/false") };
            s.write_file(&format!("{w}/{f}"), &(base + &extra), "644")?;
            l.push(format!("file /etc/{f} {w}/{f} 0644 0 0"));
        } else {
            l.push(format!("file /etc/{f} /src/image/etc/{f} 0644 0 0"));
        }
    }
    if release {
        release_check(&l, nos.is_some(), roothash)?;
    }
    Ok((s, epoch, l, m))
}

/// A release tree must be a NOS image: no bring-up shell, no root ssh, no root password, init built with -DNOS (only `nos.is_some()` adds that flag).
fn release_check(l: &[String], init_nos: bool, roothash: &str) -> Res<()> {
    let mut bad = vec![];
    if !init_nos {
        bad.push("init not built with -DNOS (--nos missing)".to_string());
    }
    if roothash != "!" {
        bad.push("root has a password hash".into());
    }
    for e in l {
        let p = e.split(' ').nth(1).unwrap_or("");
        if ["/bin/bash", "/bin/sh", "/usr/bin/ssh-keygen", "/etc/ssh/sshd_config"].contains(&p) || p.starts_with("/root/.ssh/") {
            bad.push(format!("bring-up entry {p}"));
        }
    }
    if bad.is_empty() { Ok(()) } else { Err(format!("--release refused: {}", bad.join(", ")).into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_check_trips() {
        let ok = vec!["dir /root/.ssh 0700 0 0".to_string(), "file /sbin/init /x 0755 0 0".into()];
        assert!(release_check(&ok, true, "!").is_ok());
        assert!(release_check(&ok, false, "!").is_err());
        assert!(release_check(&ok, true, "$6$x").is_err());
        for p in ["/bin/bash", "/bin/sh", "/usr/bin/ssh-keygen", "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys"] {
            let mut l = ok.clone();
            l.push(format!("file {p} /x 0755 0 0"));
            assert!(release_check(&l, true, "!").is_err(), "{p}");
        }
    }
}

/// Kernel host tools (kconfig, objtool, sign-file) build inside the shipped image, offline: proves flex, bison, bc, perl, openssl, libelf
/// and the shell tools are enough for kbuild.
pub fn smoke() -> Res<()> {
    crate::fetch::fetch("sbom/toolchain.cdx.json", "cache")?;
        let tarball = sbom::tarball("sbom/toolchain.cdx.json", "linux")?;
    let mut s = session()?;
    crate::ui::begin("kernel host tools");
    s.run(&["mkdir", "/k"])?;
    s.cwd = "/k".into();
    s.run(&["tar", "-xf", &format!("/cache/{tarball}"), "--strip-components=1"])?;
    for (k, v) in [("HOSTCC", "gcc".to_string()), ("HOSTLDFLAGS", format!("--static -L{BUILDENV}/lib")), ("HOSTCFLAGS", format!("-I{BUILDENV}/include")), ("CC", "gcc".into())] {
        s.env(k, &v);
    }
    s.run_quiet(&["make", "defconfig"])?;
    s.run(&["scripts/config", "-e", "MODULES", "-e", "MODULE_SIG", "-e", "SYSTEM_TRUSTED_KEYRING"])?; // only so kbuild builds its openssl hostprogs
    s.run_quiet(&["make", "olddefconfig"])?;
    let j = std::thread::available_parallelism()?.get().to_string();
    s.run_quiet(&["make", &format!("-j{j}"), "prepare", "scripts"])?;
    for f in ["tools/objtool/objtool", "scripts/kconfig/conf", "scripts/sign-file"] {
        if !s.capture(&["test", "-x", f])?.1 {
            return Err(format!("MISSING {f}").into());
        }
    }
    crate::ui::end();
    println!("kernel-smoke: OK");
    Ok(())
}

/// The manifest's binaries (their modes and groups) and modules from /nos-bin (<out>/nos/target/<profile>), and the closure of their shared
/// objects, stripped, as list lines. Libraries come from /nos-bin (libnos_dylib.so), its build/ directory (libaws_lc_*_crypto.so, made by
/// aws-lc-sys) or the image's rustlib dir (libstd-*.so); musl's loader already ships. /lib is musl's default path.
fn nos_payload(s: &mut Session, w: &str, m: &Manifest) -> Res<Vec<String>> {
    let rustlib = "/opt/rust/lib/rustlib/x86_64-unknown-linux-musl/lib";
    s.run(&["mkdir", "-p", &format!("{w}/nos/bin"), &format!("{w}/nos/lib"), &format!("{w}/nos/security")])?;
    let mut l = vec![];
    let mut todo = vec![];
    for b in &m.binaries {
        let (src, to) = (format!("/nos-bin/{}", b.name), format!("{w}/nos/bin/{}", b.name));
        if !s.capture(&["test", "-f", &src])?.1 {
            return Err(format!("NOS binary {} is missing from the build (nos-build nos)", b.name).into());
        }
        s.run(&["cp", &src, &to])?;
        s.run(&["strip", "--strip-unneeded", &to])?;
        l.push(format!("file /usr/local/bin/{} {to} {:04o} 0 {}", b.name, b.mode, b.gid));
        todo.push(to);
    }
    // loaded by libpam from /lib/security; 0755: IMA appraises what sshd maps executable
    for x in &m.modules {
        let to = format!("{w}/nos/security/{}", x.name);
        s.run(&["cp", &format!("/nos-bin/{}", x.artifact), &to])?;
        s.run(&["strip", "--strip-unneeded", "-R", ".rustc", &to])?;
        l.push(format!("file /lib/security/{} {to} 0755 0 0", x.name));
        todo.push(to);
    }
    let mut seen = std::collections::BTreeSet::new();
    while let Some(f) = todo.pop() {
        for line in s.out(&["readelf", "-d", &f])?.lines().filter(|x| x.contains("(NEEDED)")) {
            let n = line.split('[').nth(1).and_then(|x| x.split(']').next()).unwrap_or("").to_string();
            if n == "libc.so" || n == "libpam.so.0" || n.is_empty() || !seen.insert(n.clone()) {
                continue;
            }
            let src = shared_object(s, &n, rustlib)?.ok_or(format!("shared object {n} (needed by {f}) not found"))?;
            let to = format!("{w}/nos/lib/{n}");
            s.run(&["cp", &src, &to])?;
            s.run(&["strip", "--strip-unneeded", "-R", ".rustc", &to])?; // .rustc: the crate metadata, only rustc reads it
            l.push(format!("file /lib/{n} {to} 0755 0 0"));
            todo.push(to);
        }
    }
    l.sort();
    Ok(l)
}

fn shared_object(s: &Session, n: &str, rustlib: &str) -> Res<Option<String>> {
    let top = format!("/nos-bin/{n}");
    if s.capture(&["test", "-f", &top])?.1 {
        return Ok(Some(top));
    }
    let found = s.out(&["find", "/nos-bin/build", "-type", "f", "-name", n])?;
    if let Some(first) = found.lines().next() {
        // a stale target dir can hold a second, different build of the same name: never pick one silently
        let mut argv = vec!["sha256sum"];
        argv.extend(found.lines());
        let sums: std::collections::BTreeSet<String> = s.out(&argv)?.lines().filter_map(|x| x.split(' ').next().map(String::from)).collect();
        if sums.len() != 1 {
            return Err(format!("{n}: different copies under <out>/nos/target (remove it and run nos-build nos): {found}").into());
        }
        return Ok(Some(first.into()));
    }
    let std = format!("{rustlib}/{n}");
    Ok(s.capture(&["test", "-f", &std])?.1.then_some(std))
}
