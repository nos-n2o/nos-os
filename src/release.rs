//! `nos-build release vX.Y.Z --creds <release keys>` (docs/release.md): build NOS at that tag, test it (boot-test, container-test, the whole
//! NOS e2e suite on the dev container), build and check the release artifacts, write <out>/release/vX.Y.Z/. Stops at the first failure and
//! writes nothing then (the last statement renames a finished directory). Nothing is tagged, pushed or published.
use crate::{bootest, container, disk, image, nos, sbom::{self, Res}, sign, ui};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

pub const NOS_URL: &str = "https://github.com/nos-n2o/nos";
const TOOLS: &[&str] = &["docker", "git", "cargo", "qemu-system-x86_64", "sgdisk", "mcopy", "mtype", "mkfs.fat", "mke2fs", "mkpasswd", "ssh", "ssh-keygen", "ssh-keyscan", "curl", "gpg", "openssl", "sh"];

/// `vMAJOR.MINOR.PATCH`, digits only.
fn check_version(v: &str) -> Res<()> {
    let n: Vec<&str> = v.strip_prefix('v').unwrap_or("").split('.').collect();
    if n.len() != 3 || n.iter().any(|x| x.is_empty() || !x.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("{v:?} is not vMAJOR.MINOR.PATCH").into());
    }
    Ok(())
}

fn output(c: &mut Command) -> Res<String> {
    let o = c.output()?;
    if !o.status.success() {
        return Err(format!("{:?}: {}", c, String::from_utf8_lossy(&o.stderr).trim()).into());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn git(repo: &Path, args: &[&str]) -> Res<String> {
    output(Command::new("git").arg("-C").arg(repo).args(args))
}

/// The tree is clean and HEAD carries the tag; returns HEAD. (Tags need not be signed: the commit hash is what is recorded.)
fn check_tree(repo: &Path, version: &str) -> Res<String> {
    let dirty = git(repo, &["status", "--porcelain"])?;
    if !dirty.is_empty() {
        return Err(format!("the tree is not clean:\n{dirty}").into());
    }
    if !git(repo, &["tag", "--points-at", "HEAD"])?.lines().any(|t| t == version) {
        return Err(format!("HEAD is not tagged {version}").into());
    }
    git(repo, &["rev-parse", "HEAD"])
}

fn preflight(version: &str, creds: Option<&str>, out: &str) -> Res<(String, String)> {
    check_version(version)?;
    let head = check_tree(Path::new("."), version)?;
    let dest = Path::new(out).join("release").join(version);
    if dest.exists() {
        return Err(format!("{} exists: a release is never overwritten", dest.display()).into());
    }
    sign::release_creds(creds)?;
    let creds = creds.unwrap_or_default().to_string();
    let home = sign::key(&creds, true)?;
    for f in [home.join("ima.pem"), home.join("ima.key"), home.join("sb/sb.crt"), home.join("sb/sb.key"), home.parent().unwrap().join("randstruct.seed")] {
        if !f.exists() {
            return Err(format!("release key material missing: {} (nos-build keygen --release)", f.display()).into());
        }
    }
    output(Command::new("docker").args(["image", "inspect", "-f", "{{.Id}}", "nos-os-buildenv"]))?;
    for f in ["toolchain.tar.sha256", "rust.tar.sha256"] {
        if !Path::new(out).join(f).exists() {
            return Err(format!("{out}/{f} missing: the release records what the build image was made from (nos-build toolchain, rust)").into());
        }
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let missing: Vec<&str> = TOOLS.iter().filter(|t| !std::env::split_paths(&path).any(|d| d.join(t).exists())).copied().collect();
    if !missing.is_empty() || !Path::new("/dev/kvm").exists() {
        return Err(format!("host needs /dev/kvm and: {}", missing.join(" ")).into());
    }
    Ok((head, creds))
}

/// The steps of the run, with what came of them.
struct Steps(Vec<Value>);

impl Steps {
    fn run<T>(&mut self, name: &str, f: impl FnOnce() -> Res<T>) -> Res<T> {
        let t = Instant::now();
        ui::begin(&format!("release: {name}"));
        let r = f().map_err(|e| format!("release step {name:?}: {e}"))?;
        ui::end();
        println!("release: {name} ok ({}s)", t.elapsed().as_secs());
        self.0.push(json!({ "step": name, "result": "ok", "seconds": t.elapsed().as_secs() }));
        Ok(r)
    }
}

/// The last rustc of the SBOM chain: what the images' NOS is built with.
pub fn sbom_rustc() -> Res<String> {
    let doc = sbom::load("sbom/rust.cdx.json")?;
    sbom::components(&doc)
        .iter()
        .filter(|c| c["name"] == "rustc")
        .max_by_key(|c| c["properties"][0]["value"].as_str().and_then(|v| v.parse::<u32>().ok()))
        .and_then(|c| c["version"].as_str().map(String::from))
        .ok_or_else(|| "no rustc in sbom/rust.cdx.json".into())
}

/// `channel = "X"` of a rust-toolchain.toml.
fn channel(toml: &str) -> Option<&str> {
    toml.lines().find_map(|l| l.trim().strip_prefix("channel")?.trim_start().strip_prefix('=')?.trim().strip_prefix('"')?.split('"').next())
}

fn loud(c: &mut Command) -> Res<()> {
    if c.stdout(ui::out()).stderr(ui::err()).status()?.success() { Ok(()) } else { Err(format!("{:?} failed", c.get_program()).into()) }
}

/// The tag's whole e2e suite, group by group, on the dev container. A failed group is retried once, and the retry is recorded.
/// ponytail: lab slot 0 without nos's lock script: do not run another lab during a release.
fn e2e(steps: &mut Steps, src: &Path, target: &Path) -> Res<()> {
    let image = container::tag(true);
    steps.run("e2e preflight and harness", || {
        loud(Command::new("sh").arg("tools/ci/e2e-preflight.sh").env("IMAGE", image).current_dir(src).stdin(std::process::Stdio::null()))?;
        loud(Command::new("cargo").args(["build", "--release", "--locked", "-p", "nos-e2e"]).env("CARGO_TARGET_DIR", target).current_dir(src))
    })?;
    let bin = target.join("release/nos-e2e");
    let groups = output(Command::new(&bin).arg("groups"))?;
    for g in groups.lines() {
        let run = || loud(Command::new(&bin).arg(g).env("NOS_E2E_IMAGE", image).current_dir(src));
        let mut retried = false;
        steps.run(&format!("e2e {g}"), || {
            run().or_else(|e| {
                ui::note(&format!("e2e {g} failed ({e}), retrying once"));
                retried = true;
                run()
            })
        })?;
        if retried {
            steps.0.last_mut().unwrap()["retried"] = true.into();
        }
    }
    Ok(())
}

/// `sha256sum` format.
fn sums(dir: &Path, names: &[String]) -> Res<String> {
    let mut s = String::new();
    for n in names {
        s += &format!("{}  {n}\n", sbom::sha256_file(&dir.join(n))?);
    }
    Ok(s)
}

/// Fill <release>/.<version>.partial and rename it to <release>/<version> only if `fill` succeeded.
fn publish(release: &Path, version: &str, fill: impl FnOnce(&Path) -> Res<()>) -> Res<PathBuf> {
    let (partial, dest) = (release.join(format!(".{version}.partial")), release.join(version));
    let _ = fs::remove_dir_all(&partial);
    fs::create_dir_all(&partial)?;
    fill(&partial)?;
    if dest.exists() {
        return Err(format!("{} exists", dest.display()).into());
    }
    fs::rename(partial, &dest)?;
    Ok(dest)
}

pub fn release(version: &str, creds: Option<&str>, src: Option<&str>, out: &str) -> Res<()> {
    ui::begin("release: preflight");
    let (head, creds) = preflight(version, creds, out)?;
    let home = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cache"))).ok_or("no HOME")?;
    // on disk, never /tmp (RAM): boot-test copies disk images to the temp dir. Kept after a failure, for a look.
    let work = home.join("nos-os-release").join(version);
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(work.join("tmp"))?;
    fs::create_dir_all(work.join("creds"))?;
    std::env::set_var("TMPDIR", work.join("tmp"));
    let w = |p: &str| work.join(p).to_string_lossy().into_owned();
    let (nos_src, dev_creds, out_test, out_rel) = (work.join("nos"), w("creds"), w("out"), w("release-build"));
    let mut steps = Steps(vec![]);

    let url = src.unwrap_or(NOS_URL);
    let nos_commit = steps.run("sources", || {
        // git ignores --depth for a plain local path
        output(Command::new("git").args(["clone", "-q", "--depth", "1", "--branch", version, url]).arg(&nos_src))?;
        let want = sbom_rustc()?;
        let got = fs::read_to_string(nos_src.join("rust-toolchain.toml"))?;
        if channel(&got) != Some(want.as_str()) {
            return Err(format!("NOS {version} wants Rust {:?}, sbom/rust.cdx.json has {want}", channel(&got)).into());
        }
        // the e2e harness is built with the host's cargo: rustup reads the tag's rust-toolchain.toml, otherwise PATH must have that version
        let host = output(Command::new("rustc").arg("--version").current_dir(&nos_src))?;
        if host.split_whitespace().nth(1) != Some(want.as_str()) {
            return Err(format!("the host rustc in the NOS tree is {host:?}, the tag wants {want} (rustup, or that toolchain on PATH)").into());
        }
        crate::verify_sbom()?;
        git(&nos_src, &["rev-parse", "HEAD"])
    })?;

    let (work_prod, work_dev) = (nos::work(&out_test, false), nos::work(&out_test, true));
    let s = nos_src.to_string_lossy().into_owned();
    steps.run("NOS prod build", || nos::build(&out_test, &s, false))?;
    steps.run("NOS dev build", || nos::build(&out_test, &s, true))?;
    steps.run("kernel and GRUB (throwaway dev keys)", || image::boot(&out_test, &dev_creds, false))?;
    steps.run("boot-test --nos", || bootest::run_test(&format!("{out_test}/boot"), &work_prod, &dev_creds, false))?;
    // no key material in a container: this exact archive is the one released
    steps.run("prod container", || container::build(&out_test, &work_prod, true, false))?;
    steps.run("container-test", || container::test(&out_test, &work_prod))?;
    steps.run("dev container", || {
        container::build(&out_test, &work_dev, false, true)?;
        loud(Command::new("docker").args(["load", "-i"]).arg(container::archive(&out_test, true)))
    })?;
    e2e(&mut steps, &nos_src, &work.join("e2e-target"))?;

    steps.run("kernel and GRUB (release keys)", || image::boot(&out_rel, &creds, true))?;
    steps.run("disk --nos --release", || disk::build(&out_rel, &creds, &work_prod, &creds, None, true, false, false))?;
    let img = Path::new(&out_rel).join("disk/nos.img");
    steps.run("signed disk smoke (Secure Boot, release certificate)", || {
        let before = sbom::sha256_file(&img)?;
        bootest::release_smoke(&img, &work_prod, &creds)?;
        if sbom::sha256_file(&img)? != before {
            return Err("the smoke test changed the artifact".into());
        }
        Ok(())
    })?;

    ui::begin("release: write");
    if check_tree(Path::new("."), version)? != head {
        return Err("HEAD moved during the run".into());
    }
    let dest = write_release(&Run { version, head, nos_commit, url, out, creds: &creds, out_test: &out_test, out_rel: &out_rel }, steps.0)?;
    ui::end();
    let _ = fs::remove_dir_all(&work);
    println!("release: {} written (not tagged, pushed or published: that needs the owner)", dest.display());
    Ok(())
}

/// What a finished run leaves to record and copy.
struct Run<'a> {
    version: &'a str,
    head: String,
    nos_commit: String,
    url: &'a str,
    out: &'a str,
    creds: &'a str,
    out_test: &'a str,
    out_rel: &'a str,
}

/// <out>/release/<version>/: the prod disk and container, release.json, SHA256SUMS and its signature.
fn write_release(r: &Run, steps: Vec<Value>) -> Res<PathBuf> {
    let Run { version, head, nos_commit, url, out, creds, out_test, out_rel } = r;
    let img = Path::new(out_rel).join("disk/nos.img");
    let read = |p: String| -> Res<String> { Ok(fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?) };
    let first = |s: String| s.split_whitespace().next().unwrap_or("").to_string();
    let roothash = read(format!("{out_rel}/disk/SHA256SUMS"))?.lines().find_map(|l| l.strip_suffix("  verity-root-hash").map(String::from)).ok_or("no verity root hash")?;
    let record = json!({
        "version": version,
        "nos_os_commit": head,
        "nos_commit": nos_commit,
        "nos_source": url,
        "rustc": sbom_rustc()?,
        "toolchain_tar_sha256": first(read(format!("{out}/toolchain.tar.sha256"))?),
        "rust_tar_sha256": first(read(format!("{out}/rust.tar.sha256"))?),
        "buildenv_image": output(Command::new("docker").args(["image", "inspect", "-f", "{{.Id}}", "nos-os-buildenv"]))?,
        "epoch": read(format!("{creds}/local/epoch"))?.trim(),
        "verity_root_hash": roothash,
        "steps": steps,
    });
    let release = Path::new(out).join("release");
    fs::create_dir_all(&release)?;
    publish(&release, version, |d| {
        let names = [format!("nos-os-{version}.img"), format!("nos-os-{version}-container.tar"), "release.json".into()];
        fs::copy(&img, d.join(&names[0]))?;
        fs::copy(container::archive(out_test, false), d.join(&names[1]))?;
        fs::write(d.join(&names[2]), serde_json::to_string_pretty(&record)? + "\n")?;
        fs::write(d.join("SHA256SUMS"), sums(d, &names)?)?;
        sign::sign(&sign::key(creds, true)?, &d.join("SHA256SUMS"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nos-release-test-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn versions() {
        assert!(check_version("v1.0.0").is_ok() && check_version("v10.2.33").is_ok());
        for v in ["1.0.0", "v1.0", "v1.0.0-rc1", "v1..0", "v1.0.x", "v1.0.0/../..", ""] {
            assert!(check_version(v).is_err(), "{v}");
        }
        assert_eq!(channel("[toolchain]\nchannel = \"1.100.1\"\n"), Some("1.100.1"));
        assert_eq!(channel("[toolchain]\n"), None);
    }

    #[test]
    fn tree_must_be_clean_and_tagged() {
        let d = tmp("git");
        let g = |args: &[&str]| git(&d, &[&["-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"], args].concat()).unwrap();
        g(&["init", "-q"]);
        fs::write(d.join("a"), "1").unwrap();
        g(&["add", "a"]);
        g(&["commit", "-qm", "a"]);
        assert!(check_tree(&d, "v1.0.0").is_err(), "not tagged");
        g(&["tag", "v1.0.0"]);
        assert_eq!(check_tree(&d, "v1.0.0").unwrap().len(), 40);
        fs::write(d.join("a"), "2").unwrap();
        assert!(check_tree(&d, "v1.0.0").is_err(), "modified");
        g(&["checkout", "-q", "a"]);
        fs::write(d.join("b"), "2").unwrap();
        assert!(check_tree(&d, "v1.0.0").is_err(), "untracked");
        fs::remove_file(d.join("b")).unwrap();
        g(&["commit", "-qm", "b", "--allow-empty"]);
        assert!(check_tree(&d, "v1.0.0").is_err(), "HEAD moved off the tag");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_failure_publishes_nothing() {
        let d = tmp("publish");
        let r = publish(&d, "v1.0.0", |p| {
            fs::write(p.join("x"), "x")?;
            Err("boom".into())
        });
        assert!(r.is_err() && !d.join("v1.0.0").exists());
        publish(&d, "v1.0.0", |p| Ok(fs::write(p.join("x"), "abc")?)).unwrap();
        assert_eq!(sums(&d.join("v1.0.0"), &["x".into()]).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  x\n");
        assert!(publish(&d, "v1.0.0", |_| Ok(())).is_err(), "never overwritten");
        let _ = fs::remove_dir_all(&d);
    }
}
