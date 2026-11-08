//! Host-side image plumbing (was Makefile recipes): the builder image, FROM scratch staging, pass B, checksums, repro, `all`.
//! Host tools only (docker, tar, zstd); no shell anywhere.
use crate::{boot, buildenv, sbom::{self, Res}, toolchain, ui};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
};

/// Run a host command with its output going where the progress UI says.
fn host(c: &mut Command) -> Res<()> {
    let name = c.get_program().to_string_lossy().into_owned();
    if c.stdout(ui::out()).stderr(ui::err()).status()?.success() { Ok(()) } else { Err(format!("{name} failed").into()) }
}

pub fn builder(base: &str, suite: &str) -> Res<()> {
    ui::begin("builder image");
    let (b, s) = (format!("BASE={base}"), format!("SUITE={suite}"));
    host(Command::new("docker").args(["build", "-q", "-f", "docker/builder.Dockerfile", "--build-arg", &b, "--build-arg", &s, "-t", "nos-os-builder", "."]))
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
    host(Command::new("docker").args(["build", "-q", "-f", "docker/buildenv.Dockerfile", "-t", "nos-os-buildenv", &dir]))
}

/// SHA256SUMS of the boot artifacts (same format as sha256sum).
pub fn boot_sums(dir: &str) -> Res<()> {
    let mut s = String::new();
    for f in ["bzImage", "System.map", "config", "grubx64.efi", "initramfs.cpio.sha256"] {
        s += &format!("{}  {f}\n", sbom::sha256_file(&Path::new(dir).join(f))?);
    }
    fs::write(Path::new(dir).join("SHA256SUMS"), &s)?;
    ui::end();
    print!("{s}");
    Ok(())
}

/// Same sources, different builder OS: the toolchain tar hash must not change.
pub fn repro(base: &str, suite: &str) -> Res<()> {
    builder(base, suite)?;
    toolchain::build("out/a")?;
    builder("debian:trixie-slim", "trixie")?;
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
pub fn all(out: &str, base: &str, suite: &str, creds: &str) -> Res<()> {
    let bout = format!("{out}/passB");
    let boot_dir = format!("{out}/boot");
    builder(base, suite)?;
    toolchain::build(out)?;
    buildenv::build(&buildenv::Opts { image: "nos-os-builder".into(), toolchain: format!("{out}/toolchain.tar.zst"), out: out.into(), boot: None, only: vec![] })?;
    buildenv_b(out, &bout)?;
    image(out, &bout)?;
    boot::kernel(&boot_dir)?;
    boot::grub(&boot_dir)?;
    boot::initramfs(&boot_dir, creds)?;
    boot_sums(&boot_dir)
}
