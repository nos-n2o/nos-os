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

/// The IMA key: `ima.key` (private, stays on the host), `ima.pem`/`ima.der` (cert signed by a throwaway CA, `ca.pem`). The kernel is built with the CA as a trusted key
/// and the rootfs carries `ima.der`; IMA only accepts files whose `security.ima` xattr is a signature by it. Created with the boot key.
fn ima_files(home: &Path) -> Res<()> {
    if home.join("ima.pem").exists() {
        return Ok(());
    }
    let h = |p: &str| home.join(p).to_string_lossy().into_owned();
    let run = |args: &[&str]| -> Res<()> {
        let o = Command::new("openssl").args(args).output()?;
        if o.status.success() { Ok(()) } else { Err(format!("openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr)).into()) }
    };
    // Two levels: the kernel's restricted .ima keyring only takes a cert signed by a built-in trusted key (a self-signed one is refused with ENOKEY).
    // The CA (built into the kernel) signs the signing cert once; its private key is then deleted.
    run(&["req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "36500", "-sha256", "-subj", "/CN=nos-os IMA CA",
        "-addext", "subjectKeyIdentifier=hash", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", &h("ca.key"), "-out", &h("ca.pem")])?;
    run(&["req", "-new", "-newkey", "rsa:3072", "-nodes", "-subj", "/CN=nos-os IMA signing", "-keyout", &h("ima.key"), "-out", &h("ima.csr")])?;
    fs::write(home.join("ima.ext"), "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\n")?;
    run(&["x509", "-req", "-in", &h("ima.csr"), "-CA", &h("ca.pem"), "-CAkey", &h("ca.key"), "-CAcreateserial", "-days", "36500", "-sha256", "-extfile", &h("ima.ext"), "-out", &h("ima.pem")])?;
    for f in ["ca.key", "ca.srl", "ima.csr", "ima.ext"] {
        fs::remove_file(home.join(f))?;
    }
    fs::set_permissions(home.join("ima.key"), std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    run(&["x509", "-in", &h("ima.pem"), "-outform", "DER", "-out", &h("ima.der")])
}

/// Key dir with the boot (gpg) key and the IMA key.
pub fn keys(creds: &str) -> Res<PathBuf> {
    let home = key(creds)?;
    ima_files(&home)?;
    // what containers may see: public parts only (the private keys never enter a container)
    fs::create_dir_all(home.join("pub"))?;
    for f in ["pub.gpg", "ca.pem", "ima.der"] {
        fs::copy(home.join(f), home.join("pub").join(f))?;
    }
    Ok(home)
}

/// The `security.ima` xattr value (IMA signature v2, sha256, RSA) for `file`: type 3, version 2, hash algo 4, key id = last 4 bytes of the cert's SKID.
pub fn ima_sig(home: &Path, file: &Path) -> Res<Vec<u8>> {
    let o = Command::new("openssl").args(["dgst", "-sha256", "-sign"]).arg(home.join("ima.key")).arg(file).output()?;
    if !o.status.success() {
        return Err(format!("openssl dgst: {}", String::from_utf8_lossy(&o.stderr)).into());
    }
    let skid = Command::new("openssl").args(["x509", "-noout", "-ext", "subjectKeyIdentifier", "-in"]).arg(home.join("ima.pem")).output()?;
    let text = String::from_utf8_lossy(&skid.stdout);
    let hex: Vec<u8> = text.lines().nth(1).ok_or("no SKID")?.trim().split(':').map(|b| u8::from_str_radix(b, 16)).collect::<Result<_, _>>()?;
    let mut v = vec![3, 2, 4];
    v.extend(&hex[hex.len() - 4..]);
    v.extend((o.stdout.len() as u16).to_be_bytes());
    v.extend(o.stdout);
    Ok(v)
}
