//! UEFI Secure Boot: one self-signed cert is PK, KEK and db. `grubx64.efi` and the kernel (an EFI stub) are Authenticode-signed with it
//! (sbsign, in the throwaway container docker/sbtools.Dockerfile: host needs only docker), and boot-test enrolls it into a copy of OVMF's variable store.
//! Key: `<creds>/local/sign/sb.key|sb.crt`, created on first use next to the other signing keys.
use crate::sbom::Res;
use std::{fs, path::{Path, PathBuf}, process::{Command, Stdio}};

const IMAGE: &str = "nos-os-sbtools";
const OWNER: &str = "6e6f7300-0000-4000-8000-0000000000aa"; // the owner GUID of the enrolled keys

fn docker(mounts: &[(&Path, &str)], argv: &[&str]) -> Res<()> {
    use std::os::unix::fs::MetadataExt;
    let me = fs::metadata(".")?; // the repo is ours: files written by the tools must be too
    let mut c = Command::new("docker");
    c.args(["run", "--rm", "--user", &format!("{}:{}", me.uid(), me.gid()), "--network", "none", "--security-opt", "label=disable", "-e", "SOURCE_DATE_EPOCH=1700000000"]);
    for (h, g) in mounts {
        c.arg("-v").arg(format!("{}:{g}", fs::canonicalize(h)?.display()));
    }
    let o = c.arg(IMAGE).args(argv).stdout(Stdio::null()).output()?;
    if o.status.success() { Ok(()) } else { Err(format!("{argv:?}: {}", String::from_utf8_lossy(&o.stderr)).into()) }
}

/// The tools image (built once, cached by docker) and the key pair; returns the key directory.
pub fn keys(sign_home: &Path) -> Res<PathBuf> {
    let o = Command::new("docker").args(["build", "-q", "-f", "docker/sbtools.Dockerfile", "-t", IMAGE, "docker"]).stdout(Stdio::null()).output()?;
    if !o.status.success() {
        return Err(format!("docker build sbtools: {}", String::from_utf8_lossy(&o.stderr)).into());
    }
    let dir = sign_home.join("sb");
    if !dir.join("sb.crt").exists() {
        if crate::sign::release() {
            return Err(format!("--release: {}/sb.crt missing; release keys are never created by a build", dir.display()).into());
        }
        create(sign_home)?;
    }
    Ok(dir)
}

/// The Secure Boot key pair under `<sign_home>/sb`.
pub fn create(sign_home: &Path) -> Res<()> {
    let dir = sign_home.join("sb");
    {
        fs::create_dir_all(&dir)?;
        let h = |p: &str| dir.join(p).to_string_lossy().into_owned();
        let o = Command::new("openssl").args(["req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "36500", "-sha256", "-subj", "/CN=nos-os Secure Boot",
            "-keyout", &h("sb.key"), "-out", &h("sb.crt")]).output()?;
        if !o.status.success() {
            return Err(format!("openssl: {}", String::from_utf8_lossy(&o.stderr)).into());
        }
        fs::set_permissions(dir.join("sb.key"), std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    }
    Ok(())
}

/// Replaces `file` with its Authenticode-signed version.
pub fn sign(dir: &Path, file: &Path) -> Res<()> {
    let (parent, name) = (file.parent().unwrap(), file.file_name().unwrap().to_string_lossy().into_owned());
    docker(&[(dir, "/k:ro"), (parent, "/w")], &["faketime", "-f", "@2023-11-14 22:13:20", "sbsign", "--key", "/k/sb.key", "--cert", "/k/sb.crt", "--output", &format!("/w/{name}.signed"), &format!("/w/{name}")])?;
    fs::rename(parent.join(format!("{name}.signed")), file)?;
    Ok(())
}

/// `vars_in` (OVMF_VARS.fd) -> `vars_out`: our cert as PK, KEK and db, Secure Boot on.
pub fn enroll(dir: &Path, vars_in: &Path, vars_out: &Path) -> Res<()> {
    let work = vars_out.parent().unwrap();
    fs::copy(vars_in, work.join("vars.in"))?;
    docker(&[(dir, "/k:ro"), (work, "/w")], &["virt-fw-vars", "--input", "/w/vars.in", "--output", "/w/vars.out", "--set-pk", OWNER, "/k/sb.crt",
        "--add-kek", OWNER, "/k/sb.crt", "--add-db", OWNER, "/k/sb.crt", "--secure-boot"])?;
    fs::rename(work.join("vars.out"), vars_out)?;
    let _ = fs::remove_file(work.join("vars.in"));
    Ok(())
}
