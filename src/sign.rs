//! Boot-chain signing with the host's gpg: GRUB (built with the public key, check_signatures=enforce) refuses any file without a valid
//! detached `.sig`. The key lives in `<creds>/local/sign/` (gitignored, never in an image) and is created on first use; RSA because GRUB's pgp module has no EdDSA.
//! Signatures are RSA PKCS#1 v1.5 with a fixed signing time, so the same inputs sign to the same bytes.
use crate::sbom::Res;
use std::{fs, path::{Path, PathBuf}, process::Command, sync::atomic::{AtomicBool, Ordering}};

/// Same as SOURCE_DATE_EPOCH in docker/buildenv.Dockerfile: the key's creation time and every signing time (a signing time before the key's would be refused).
const EPOCH: &str = "1700000000";

fn gpg(home: &Path, args: &[&str]) -> Res<()> {
    let o = Command::new("gpg").arg("--homedir").arg(home).args(["--batch", "--yes", "--faked-system-time", &format!("{EPOCH}!")]).args(args).output()?;
    if o.status.success() { Ok(()) } else { Err(format!("gpg {args:?}: {}", String::from_utf8_lossy(&o.stderr)).into()) }
}

/// `--release` (set once by main): builds then use release keys only and never create any (see `keygen`).
// ponytail: process-global instead of a parameter through every key/keys/sb/stage call; one build per process, so no ceiling short of library use.
static RELEASE: AtomicBool = AtomicBool::new(false);
pub fn set_release(b: bool) {
    RELEASE.store(b, Ordering::Relaxed);
}
pub fn release() -> bool {
    RELEASE.load(Ordering::Relaxed)
}

/// `<home>/KIND`: `dev` or `release`. Host-side only, never in an image. A missing marker (older creds dirs) means dev.
pub fn require_kind(home: &Path, release: bool) -> Res<()> {
    let kind = fs::read_to_string(home.join("KIND")).map(|k| k.trim().to_string()).unwrap_or_else(|_| "dev".into());
    match (release, kind.as_str()) {
        (true, "release") | (false, "dev") => Ok(()),
        (true, k) => Err(format!("--release: {} holds {k} keys; use a creds dir made by `nos-build keygen --release`", home.display()).into()),
        (false, k) => Err(format!("{} holds {k} keys: they only sign with --release (a dev image must not be signed by them)", home.display()).into()),
    }
}

/// `--release` needs an explicit creds dir that is not the default `image/` (which holds the dev keys and bring-up credentials).
pub fn release_creds(creds: Option<&str>) -> Res<()> {
    let c = creds.ok_or("--release needs an explicit --creds <dir>")?;
    if fs::canonicalize(c).ok().is_some_and(|c| Some(c) == fs::canonicalize("image").ok()) {
        return Err("--release refuses the default creds dir image/ (dev keys and bring-up credentials)".into());
    }
    Ok(())
}

/// The key directory (<creds>/local/sign), with `pub.gpg` (what GRUB trusts). Dev: created if missing (marker `dev`). Release: must exist, nothing is created.
pub fn key(creds: &str) -> Res<PathBuf> {
    let home = fs::canonicalize(creds)?.join("local/sign");
    if release() {
        if !home.join("pub.gpg").exists() {
            return Err(format!("--release: no release keys in {}; make them with `nos-build keygen --release --creds {creds}`", home.display()).into());
        }
    } else if !home.join("pub.gpg").exists() {
        create_key(&home, "dev")?;
    }
    require_kind(&home, release())?;
    Ok(home)
}

fn create_key(home: &Path, kind: &str) -> Res<()> {
    fs::create_dir_all(home)?;
    fs::set_permissions(home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    fs::write(home.join("KIND"), format!("{kind}\n"))?;
    gpg(home, &["--quick-generate-key", "--passphrase", "", "nos-os boot signing", "rsa3072", "sign", "never"])?;
    gpg(home, &["--export", "-o", &home.join("pub.gpg").to_string_lossy()])
}

/// `nos-build keygen --release --creds <dir>`: the release keys (boot gpg, IMA, Secure Boot cert) and the RANDSTRUCT seed, marked `release`.
/// Refuses an existing `<dir>/local/sign`. Keep the dir offline / on an HSM-backed host: whoever holds it can sign images.
pub fn keygen_release(creds: &str) -> Res<()> {
    release_creds(Some(creds))?;
    set_release(false); // keygen is the one command allowed to create release keys; builds' no-create mode must not apply to it
    let local = Path::new(creds).join("local");
    if local.join("sign").exists() || local.join("randstruct.seed").exists() {
        return Err(format!("{}: release keys already exist (never overwritten)", local.display()).into());
    }
    fs::create_dir_all(&local)?;
    let home = fs::canonicalize(&local)?.join("sign");
    create_key(&home, "release")?;
    ima_files(&home)?;
    publish(&home)?;
    crate::sb::create(&home)?;
    crate::boot::new_seed(creds)?;
    println!("release keys in {}", home.display());
    Ok(())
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
    if release() {
        return Err(format!("--release: {}/ima.pem missing; release keys are never created by a build", home.display()).into());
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
    publish(&home)?;
    Ok(home)
}

/// What containers may see: public parts only (the private keys never enter a container).
fn publish(home: &Path) -> Res<()> {
    fs::create_dir_all(home.join("pub"))?;
    for f in ["pub.gpg", "ca.pem", "ima.der"] {
        fs::copy(home.join(f), home.join("pub").join(f))?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nos-sign-test-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn kind_marker() {
        let d = tmp("kind");
        assert!(require_kind(&d, false).is_ok(), "missing marker = dev");
        assert!(require_kind(&d, true).is_err());
        fs::write(d.join("KIND"), "release\n").unwrap();
        assert!(require_kind(&d, true).is_ok());
        assert!(require_kind(&d, false).is_err());
        fs::write(d.join("KIND"), "dev\n").unwrap();
        assert!(require_kind(&d, true).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn release_creds_refused() {
        assert!(release_creds(None).is_err());
        assert!(release_creds(Some("image")).is_err());
        assert!(release_creds(Some("./image/")).is_err());
        assert!(release_creds(Some("/nonexistent-release-creds")).is_ok());
    }

    #[test]
    fn release_build_creates_nothing() {
        let d = tmp("nocreate");
        set_release(true);
        let r = key(&d.to_string_lossy());
        set_release(false);
        assert!(r.is_err());
        assert!(fs::read_dir(&d).unwrap().next().is_none(), "release build must not create files");
        let _ = fs::remove_dir_all(&d);
    }
}
