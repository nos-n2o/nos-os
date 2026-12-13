//! Host-side workflow (was the Makefile): the builder image, FROM scratch staging, pass B, checksums, repro, `all`.
//! Host tools only (docker, tar, zstd); no shell anywhere.
use crate::{boot, buildenv, disk, sbom::{self, Res}, toolchain, ui};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};

const RENOVATE: &str = "ghcr.io/renovatebot/renovate:44.222.2@sha256:227e723ed8c57f1b8b629066c7e0ad8d8f933d905f4a2f6fb4d597a74118637c";

/// Run a host command with its output going where the progress UI says.
fn host(c: &mut Command) -> Res<()> {
    let name = c.get_program().to_string_lossy().into_owned();
    if c.stdout(ui::out()).stderr(ui::err()).status()?.success() { Ok(()) } else { Err(format!("{name} failed").into()) }
}

/// The Debian bootstrap image. Base image and suite default to the Dockerfile's pinned ARGs (the one place Renovate tracks).
pub fn builder(base: Option<&str>, suite: Option<&str>) -> Res<()> {
    ui::begin("builder image");
    let mut c = Command::new("docker");
    c.args(["build", "-q", "-f", "docker/builder.Dockerfile", "-t", "nos-os-builder"]);
    for (k, v) in [("BASE", base), ("SUITE", suite)] {
        if let Some(v) = v {
            c.arg("--build-arg").arg(format!("{k}={v}"));
        }
    }
    host(c.arg("docker"))
}

fn untar(archive: &str, dir: &str, extra: &[&str]) -> Res<()> {
    let mut z = Command::new("zstd").args(["-dcq", archive]).stdout(Stdio::piped()).spawn()?;
    let st = Command::new("tar").args(["-xf", "-", "-C", dir]).args(extra).stdin(z.stdout.take().unwrap()).stderr(ui::err()).status()?;
    if !z.wait()?.success() || !st.success() {
        return Err(format!("cannot unpack {archive}").into());
    }
    Ok(())
}

/// A FROM scratch rootfs: toolchain + one buildenv at /opt/<name>, /bin/sh, /usr/bin/env, empty /tmp /root /build /out
/// (created here so the Dockerfile needs no RUN, hence no shell in the image at build time).
fn stage(toolchain: &str, buildenv: &str, dir: &str, name: &str) -> Res<()> {
    let _ = fs::remove_dir_all(dir);
    for d in ["bin", "usr/bin", "etc", "tmp", "root", "build", "out"] {
        fs::create_dir_all(format!("{dir}/{d}"))?;
    }
    fs::set_permissions(format!("{dir}/tmp"), fs::Permissions::from_mode(0o1777))?;
    untar(toolchain, dir, &[])?;
    untar(buildenv, dir, &["--transform", &format!("s,^opt/nos-buildenv,opt/{name},")])?;
    symlink(format!("/opt/{name}/bin/bash"), format!("{dir}/bin/sh"))?;
    symlink(format!("/opt/{name}/bin/env"), format!("{dir}/usr/bin/env"))?;
    fs::write(format!("{dir}/etc/passwd"), "root:x:0:0:root:/root:/bin/sh\n")?;
    // musl's dynamic loader (also its libc): the buildenv ships dynamic bash, openssl, zlib
    fs::create_dir_all(format!("{dir}/lib"))?;
    symlink("/opt/nos-toolchain/x86_64-nos-linux-musl/usr/lib/libc.so", format!("{dir}/lib/ld-musl-x86_64.so.1"))?;
    Ok(())
}

/// Pass B: rebuild the buildenv inside a FROM scratch image holding only the toolchain + pass-A buildenv.
/// Output: <bout>/buildenv.tar.zst (the shipped one).
pub fn buildenv_b(out: &str, bout: &str) -> Res<()> {
    let tc = format!("{out}/toolchain.tar.zst");
    ui::begin("pass B: stage bootstrap image");
    stage(&tc, &format!("{out}/buildenv.tar.zst"), &format!("{out}/fs"), "nos-bootstrap")?;
    host(Command::new("docker").args(["build", "-q", "-f", "docker/buildenv.Dockerfile", "--build-arg", "ROOT=nos-bootstrap", "-t", "nos-os-boot", &format!("{out}/fs")]))?;
    let _ = fs::remove_dir_all(bout);
    fs::create_dir_all(bout)?;
    fs::copy(&tc, format!("{bout}/toolchain.tar.zst"))?;
    buildenv::build(&buildenv::Opts { image: "nos-os-boot".into(), toolchain: tc, out: bout.into(), boot: Some("/opt/nos-bootstrap".into()), only: vec![] })
}

/// The shipped kernel build environment: toolchain + pass-B buildenv, nothing else.
pub fn image(out: &str, bout: &str) -> Res<()> {
    ui::begin("nos-os-buildenv image");
    let dir = format!("{out}/imgfs");
    stage(&format!("{out}/toolchain.tar.zst"), &format!("{bout}/buildenv.tar.zst"), &dir, "nos-buildenv")?;
    // Build-only Rust layer (nos-build rust): /opt/rust is musl-hosted, so it needs the musl loader and a `cc` to link with.
    let rust = format!("{out}/rust.tar.zst");
    if Path::new(&rust).exists() {
        untar(&rust, &dir, &[])?;
        // musl searches only this list (plus /lib, /usr/local/lib, /usr/lib): the buildenv libs and the Rust shared libraries (libstd)
        fs::write(format!("{dir}/etc/ld-musl-x86_64.path"), "/lib\n/opt/nos-buildenv/lib\n/opt/rust/lib/rustlib/x86_64-unknown-linux-musl/lib\n/opt/rust/lib\n")?;
        symlink("/opt/nos-toolchain/bin/x86_64-nos-linux-musl-gcc", format!("{dir}/usr/bin/cc"))?;
    }
    host(Command::new("docker").args(["build", "-q", "-f", "docker/buildenv.Dockerfile", "-t", "nos-os-buildenv", &dir]))
}

/// SHA256SUMS of the boot artifacts (same format as sha256sum).
pub fn boot_sums(dir: &str) -> Res<()> {
    let mut s = String::new();
    for f in ["bzImage", "System.map", "config", "grubx64.efi"] {
        s += &format!("{}  {f}\n", sbom::sha256_file(&Path::new(dir).join(f))?);
    }
    fs::write(Path::new(dir).join("SHA256SUMS"), &s)?;
    ui::end();
    print!("{s}");
    Ok(())
}

/// Same sources, different builder OS: the toolchain tar hash must not change.
pub fn repro(base: Option<&str>, suite: Option<&str>) -> Res<()> {
    builder(base, suite)?;
    toolchain::build("out/a")?;
    builder(Some("debian:trixie-slim"), Some("trixie"))?;
    toolchain::build("out/b")?;
    let (a, b) = (fs::read_to_string("out/a/toolchain.tar.sha256")?, fs::read_to_string("out/b/toolchain.tar.sha256")?);
    ui::end();
    if a == b {
        println!("repro: identical {}", &a[..8]);
        Ok(())
    } else {
        Err(format!("repro: DIFFERENT\n{a}{b}").into())
    }
}

/// The whole build, in order (stages are not independent). boot-test needs host QEMU/OVMF, so it stays separate.
pub fn all(out: &str, base: Option<&str>, suite: Option<&str>, creds: &str) -> Res<()> {
    let bout = format!("{out}/passB");
    builder(base, suite)?;
    toolchain::build(out)?;
    buildenv::build(&buildenv::Opts { image: "nos-os-builder".into(), toolchain: format!("{out}/toolchain.tar.zst"), out: out.into(), boot: None, only: vec![] })?;
    buildenv_b(out, &bout)?;
    image(out, &bout)?;
    boot(out, creds, false)?;
    disk::build(out, creds, None, creds, None, false, false)
}

/// kernel + GRUB + checksums, in <out>/boot.
pub fn boot(out: &str, creds: &str, release: bool) -> Res<()> {
    let d = format!("{out}/boot");
    boot::kernel(&d, creds, release)?;
    boot::grub(&d, creds, release)?;
    boot_sums(&d)
}

/// List (and with `apply`, apply) upstream updates for the SBOM components, using the same renovate.json as CI (local platform, no token
/// needed; export GITHUB_COM_TOKEN to avoid GitHub rate limits and see GitHub-hosted updates).
pub fn sbom_update(out: &str, apply: bool, only: Option<&str>) -> Res<()> {
    use std::os::unix::fs::MetadataExt;
    fs::create_dir_all(out)?;
    ui::begin("renovate (upstream releases)");
    host(Command::new("git").args(["add", "-N", "renovate.json"]))?; // the local platform only sees git-tracked files
    let (m, cwd) = (fs::metadata(".")?, fs::canonicalize(".")?); // ponytail: run as the repo owner, so the report is host-owned
    host(Command::new("docker").args(["run", "--rm", "--user", &format!("{}:{}", m.uid(), m.gid()), "-e", "HOME=/tmp", "-e", "GITHUB_COM_TOKEN", "--security-opt", "label=disable"])
        .arg("-v").arg(format!("{}:/repo", cwd.display()))
        .args(["-w", "/repo", "-e", "RENOVATE_REPORT_TYPE=file", "-e", &format!("RENOVATE_REPORT_PATH=/repo/{out}/renovate.json"), RENOVATE, "renovate", "--platform=local"]))?;
    ui::end();
    crate::fetch::updates(&format!("{out}/renovate.json"), out, apply, only)
}
