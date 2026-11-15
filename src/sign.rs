//! Boot-chain signing with the host's gpg: GRUB (built with the public key, check_signatures=enforce) refuses any file without a valid
//! detached `.sig`. The key lives in `<creds>/local/sign/` (gitignored, never in an image) and is created on first use; RSA because GRUB's pgp module has no EdDSA.
//! Signatures are RSA PKCS#1 v1.5 with a fixed signing time, so the same inputs sign to the same bytes.
use crate::sbom::Res;
use std::{fs, path::{Path, PathBuf}, process::Command};

/// Same as SOURCE_DATE_EPOCH in docker/buildenv.Dockerfile: the key's creation time and every signing time (a signing time before the key's would be refused).
const EPOCH: &str = "1700000000";

fn gpg(home: &Path, args: &[&str]) -> Res<()> {
    let o = Command::new("gpg").arg("--homedir").arg(home).args(["--batch", "--yes", "--faked-system-time", &format!("{EPOCH}!")]).args(args).output()?;
    if o.status.success() { Ok(()) } else { Err(format!("gpg {args:?}: {}", String::from_utf8_lossy(&o.stderr)).into()) }
}

/// The key directory (<creds>/local/sign), with `pub.gpg` (what GRUB trusts). Created if missing; 
pub fn key(creds: &str) -> Res<PathBuf> {
    let home = fs::canonicalize(creds)?.join("local/sign");
    if !home.join("pub.gpg").exists() {
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        gpg(&home, &["--quick-generate-key", "--passphrase", "", "nos-os boot signing", "rsa3072", "sign", "never"])?;
        gpg(&home, &["--export", "-o", &home.join("pub.gpg").to_string_lossy()])?;
    }
    Ok(home)
}

/// Writes `<file>.sig` next to `file`.
pub fn sign(home: &Path, file: &Path) -> Res<()> {
    let sig = format!("{}.sig", file.display());
    let _ = fs::remove_file(&sig);
    gpg(home, &["--digest-algo", "SHA256", "--detach-sign", "-o", &sig, &file.to_string_lossy()])
}
