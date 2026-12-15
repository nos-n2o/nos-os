//! `nos-build container`: the same tree as the disk (src/boot.rs `stage`, no init, keys or creds) as an OCI image layout archive that
//! `docker load` reads. We write the tar ourselves (ustar, PAX only for `security.capability`, sorted, fixed mtime, ids from the list), so the
//! bytes are reproducible. `nos-build container-test` loads it and runs it under the contract of docs/container.md.
use crate::{boot, bootest, disk, manifest::{self, Manifest}, sbom::{self, Res}, ui};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread::sleep,
    time::Duration,
};

const CAP_XATTR: &str = "SCHILY.xattr.security.capability";

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Entry {
    /// Relative, no leading or trailing slash.
    pub path: String,
    /// ustar type flag: b'0' file, b'2' symlink, b'5' directory.
    pub kind: u8,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub link: String,
    pub data: Vec<u8>,
    pub cap: Option<Vec<u8>>,
}

fn octal(field: &mut [u8], v: u64) {
    let s = format!("{v:0w$o}", w = field.len() - 1);
    field[..s.len()].copy_from_slice(s.as_bytes());
}

fn header(out: &mut Vec<u8>, e: &Entry, name: &str, kind: u8, size: usize, mtime: u64) -> Res<()> {
    let mut h = [0u8; 512];
    // ponytail: no ustar prefix or GNU long names; every path of the image is far below 100 bytes, a longer one fails the build
    if name.len() > 100 || e.link.len() > 100 {
        return Err(format!("tar: name longer than 100 bytes: {name}").into());
    }
    h[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut h[100..108], e.mode.into());
    octal(&mut h[108..116], e.uid.into());
    octal(&mut h[116..124], e.gid.into());
    octal(&mut h[124..136], size as u64);
    octal(&mut h[136..148], mtime);
    h[148..156].fill(b' ');
    h[156] = kind;
    if kind == b'2' {
        h[157..157 + e.link.len()].copy_from_slice(e.link.as_bytes());
    }
    h[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out.extend_from_slice(&h);
    Ok(())
}

fn pad(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(512), 0);
}

pub fn write_tar(entries: &[Entry], mtime: u64) -> Res<Vec<u8>> {
    let mut out = vec![];
    for e in entries {
        let name = if e.kind == b'5' { format!("{}/", e.path) } else { e.path.clone() };
        if let Some(cap) = &e.cap {
            // "<len> <key>=<value>\n", where len counts itself
            let body = 1 + CAP_XATTR.len() + 1 + cap.len() + 1;
            let mut len = body;
            while len != body + len.to_string().len() {
                len = body + len.to_string().len();
            }
            let mut rec = format!("{len} {CAP_XATTR}=").into_bytes();
            rec.extend_from_slice(cap);
            rec.push(b'\n');
            let pax = Entry { mode: 0o644, ..Default::default() };
            header(&mut out, &pax, &format!("PaxHeaders/{}", e.path.rsplit('/').next().unwrap_or("x")), b'x', rec.len(), mtime)?;
            out.extend(rec);
            pad(&mut out);
        }
        let size = if e.kind == b'0' { e.data.len() } else { 0 };
        header(&mut out, e, &name, e.kind, size, mtime)?;
        if e.kind == b'0' {
            out.extend_from_slice(&e.data);
            pad(&mut out);
        }
    }
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

/// Reads what we write and what `docker export` / `docker cp` write (ustar with prefix, PAX path, linkpath and xattrs).
pub fn read_tar(t: &[u8]) -> Res<Vec<Entry>> {
    let (mut at, mut out, mut pax) = (0, vec![], BTreeMap::<String, Vec<u8>>::new());
    let text = |b: &[u8]| String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned();
    let num = |b: &[u8]| u64::from_str_radix(text(b).trim(), 8).unwrap_or(0);
    while at + 512 <= t.len() && t[at] != 0 {
        let h = &t[at..at + 512];
        at += 512;
        let size = num(&h[124..136]) as usize;
        let data = t.get(at..at + size).ok_or("tar: truncated")?;
        at += size.next_multiple_of(512);
        match h[156] {
            b'x' => {
                let mut r = data;
                while !r.is_empty() {
                    let sp = r.iter().position(|&c| c == b' ').ok_or("tar: bad PAX record")?;
                    let len: usize = std::str::from_utf8(&r[..sp])?.parse()?;
                    let rec = r.get(sp + 1..len.saturating_sub(1)).ok_or("tar: bad PAX record")?;
                    let eq = rec.iter().position(|&c| c == b'=').ok_or("tar: bad PAX record")?;
                    pax.insert(String::from_utf8_lossy(&rec[..eq]).into_owned(), rec[eq + 1..].to_vec());
                    r = &r[len..];
                }
            }
            b'g' => {}
            k => {
                let prefix = text(&h[345..500]);
                let mut path = text(&h[..100]);
                if !prefix.is_empty() {
                    path = format!("{prefix}/{path}");
                }
                if let Some(p) = pax.get("path") {
                    path = String::from_utf8_lossy(p).into_owned();
                }
                let link = pax.get("linkpath").map_or_else(|| text(&h[157..257]), |p| String::from_utf8_lossy(p).into_owned());
                out.push(Entry {
                    path: path.trim_end_matches('/').trim_start_matches("./").into(),
                    kind: if k == 0 { b'0' } else { k },
                    mode: num(&h[100..108]) as u32,
                    uid: num(&h[108..116]) as u32,
                    gid: num(&h[116..124]) as u32,
                    link,
                    data: data.to_vec(),
                    cap: pax.remove(CAP_XATTR),
                });
                pax.clear();
            }
        }
    }
    Ok(out)
}

/// The image's tag inside the archive.
pub fn tag(dev: bool) -> &'static str {
    if dev { "nos-os:dev" } else { "nos-os:prod" }
}

pub fn archive(out: &str, dev: bool) -> PathBuf {
    Path::new(out).join(if dev { "container-dev" } else { "container" }).join("nos-container.tar")
}

fn blob(entries: &mut Vec<Entry>, data: Vec<u8>) -> (String, usize) {
    use sha2::{Digest, Sha256};
    let digest: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    let size = data.len();
    entries.push(Entry { path: format!("blobs/sha256/{digest}"), kind: b'0', mode: 0o644, data, ..Default::default() });
    (digest, size)
}

/// The OCI image layout (plus the `manifest.json` `docker load` also reads) around one uncompressed layer.
fn oci(layer: Vec<u8>, m: &Manifest, epoch: u64, tag: &str) -> Res<Vec<u8>> {
    let mut e = vec![];
    let (layer_d, layer_n) = blob(&mut e, layer);
    let created = String::from_utf8(Command::new("date").args(["-u", &format!("--date=@{epoch}"), "+%Y-%m-%dT%H:%M:%SZ"]).output()?.stdout)?.trim().to_string();
    let config = json!({
        "architecture": "amd64", "os": "linux", "created": created,
        "config": {
            "User": format!("{}:{}", m.entry_uid, m.gid),
            "Entrypoint": m.entry_argv,
            // Docker's default PATH: `docker exec` finds `ip`, `nos-provision` and the stubs in the dev image
            "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "RUST_LOG=info"],
        },
        "rootfs": { "type": "layers", "diff_ids": [format!("sha256:{layer_d}")] },
    });
    let (config_d, config_n) = blob(&mut e, serde_json::to_vec(&config)?);
    let image = json!({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{config_d}"), "size": config_n },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{layer_d}"), "size": layer_n }],
    });
    let (image_d, image_n) = blob(&mut e, serde_json::to_vec(&image)?);
    let index = json!({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{ "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": format!("sha256:{image_d}"), "size": image_n,
            "annotations": { "io.containerd.image.name": format!("docker.io/library/{tag}"), "org.opencontainers.image.ref.name": tag.rsplit(':').next() } }],
    });
    let docker = json!([{ "Config": format!("blobs/sha256/{config_d}"), "RepoTags": [tag], "Layers": [format!("blobs/sha256/{layer_d}")] }]);
    for (path, v) in [("oci-layout", json!({ "imageLayoutVersion": "1.0.0" })), ("index.json", index), ("manifest.json", docker)] {
        e.push(Entry { path: path.into(), kind: b'0', mode: 0o644, data: serde_json::to_vec(&v)?, ..Default::default() });
    }
    e.sort_by(|a, b| a.path.cmp(&b.path));
    write_tar(&e, epoch)
}

/// `dir`/`file`/`slink` lines (src/boot.rs) to sorted tar entries (a parent sorts before its children), with the capability xattrs.
fn entries(list: &[String], caps: &[(String, u32)], read: impl Fn(&str) -> Res<Vec<u8>>) -> Res<Vec<Entry>> {
    let mut v = vec![];
    for line in list {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (kind, path, mode, uid, gid, link, data) = match f[..] {
            ["dir", p, mode, uid, gid] => (b'5', p, mode, uid, gid, String::new(), vec![]),
            ["file", p, src, mode, uid, gid] => (b'0', p, mode, uid, gid, String::new(), read(src)?),
            ["slink", p, to, mode, uid, gid] => (b'2', p, mode, uid, gid, to.to_string(), vec![]),
            _ => return Err(format!("unreadable list line {line:?}").into()),
        };
        v.push(Entry {
            path: path.trim_start_matches('/').into(),
            kind,
            mode: u32::from_str_radix(mode, 8)?,
            uid: uid.parse()?,
            gid: gid.parse()?,
            link,
            data,
            cap: caps.iter().find(|c| c.0 == path).map(|c| disk::cap_blob(c.1).to_vec()),
        });
    }
    v.sort_by(|a, b| a.path.cmp(&b.path));
    if let Some(w) = v.windows(2).find(|w| w[0].path == w[1].path) {
        return Err(format!("{} is listed twice", w[0].path).into());
    }
    Ok(v)
}

/// <out>/container[-dev]/nos-container.tar and SHA256SUMS. `work`: the `nos-build nos [--dev]` result.
pub fn build(out: &str, work: &str, release: bool, dev: bool) -> Res<()> {
    let path = archive(out, dev);
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir)?;
    let st = boot::stage(&dir.to_string_lossy(), "", work, None, release, false, dev)?;
    ui::begin("container: archive");
    let caps = boot::cap_files(&st.manifest, dev);
    let layer = write_tar(&entries(&st.list, &caps, |src| st.s.read_file(src))?, st.epoch.parse()?)?;
    fs::write(&path, oci(layer, &st.manifest, st.epoch.parse()?, tag(dev))?)?;
    let line = format!("{}  nos-container.tar\n", sbom::sha256_file(&path)?);
    fs::write(dir.join("SHA256SUMS"), &line)?;
    ui::end();
    print!("{line}");
    Ok(())
}

// ---- container-test ----

fn docker(args: &[&str]) -> Res<String> {
    let o = Command::new("docker").args(args).output()?;
    if !o.status.success() {
        return Err(format!("docker {}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()).into());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Docker's default masked and read-only paths, with `/proc/sys` split per entry so that `/proc/sys/net` stays writable (nos#1872,
/// nos tools/e2e/src/docker.rs). Only the Engine API can say this; docs/container.md has the same body.
const MASKED: &[&str] = &["/proc/asound", "/proc/acpi", "/proc/interrupts", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
    "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"];
const READONLY: &[&str] = &["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sysrq-trigger", "/proc/sys/abi", "/proc/sys/debug", "/proc/sys/dev",
    "/proc/sys/fs", "/proc/sys/kernel", "/proc/sys/user", "/proc/sys/vm"];
/// The tmpfs mounts of the contract; owners and modes are the manifest's.
const TMPFS: &[&str] = &["/run/nos", "/run/nos-users", "/run/nos-sshd", "/run/nscd", "/tmp"];

const SOCKET: &str = "/var/run/docker.sock";

/// A Docker Engine API `POST` with a JSON body (host curl): the answer's JSON.
fn engine(path: &str, body: &Value) -> Res<Value> {
    let o = Command::new("curl").args(["-sS", "--fail-with-body", "--unix-socket", SOCKET, "-H", "Content-Type: application/json", "-d", &body.to_string()])
        .arg(format!("http://localhost{path}")).output()?;
    if !o.status.success() {
        return Err(format!("docker API {path}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).into());
    }
    Ok(serde_json::from_slice(&o.stdout)?)
}

/// The documented run contract as a `POST /containers/create` body.
fn create_body(m: &Manifest, image: &str, volume: &str, network: &str) -> Res<Value> {
    let mut tmpfs = BTreeMap::new();
    for p in TMPFS {
        let d = m.dir(p)?;
        tmpfs.insert(*p, format!("uid={},gid={},mode={:04o}", d.uid, d.gid, d.mode));
    }
    Ok(json!({
        "Image": image,
        "HostConfig": {
            "ReadonlyRootfs": true,
            "CapDrop": ["ALL"],
            "CapAdd": m.container_caps,
            // no `no-new-privileges`: it disables file capabilities
            "SecurityOpt": ["apparmor=unconfined"],
            "Sysctls": m.sysctls.iter().cloned().collect::<BTreeMap<_, _>>(),
            "Tmpfs": tmpfs,
            "Binds": [format!("{volume}:/var/lib/nos")],
            "MaskedPaths": MASKED,
            "ReadonlyPaths": READONLY,
            "NetworkMode": network,
        },
    }))
}

/// What one test run creates, removed on drop.
struct Lab {
    name: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let n = &self.name;
        for a in [vec!["rm", "-f", n.as_str()], vec!["volume", "rm", n.as_str()], vec!["network", "rm", &format!("{n}-a"), &format!("{n}-b")]] {
            let _ = Command::new("docker").args(a).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
}

impl Lab {
    fn logs(&self) -> String {
        let o = Command::new("docker").args(["logs", &self.name]).output();
        o.map(|o| String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)).unwrap_or_default()
    }

    fn fail(&self, msg: &str) -> Box<dyn std::error::Error> {
        ui::end();
        println!("FAIL: {msg}\n--- docker logs tail ---");
        let s = self.logs();
        let l: Vec<&str> = s.lines().collect();
        for x in &l[l.len().saturating_sub(30)..] {
            println!("{x}");
        }
        msg.into()
    }

    fn waitfor(&self, secs: u32, f: impl Fn(&Lab) -> bool) -> bool {
        for _ in 0..secs * 2 {
            if f(self) {
                return true;
            }
            sleep(Duration::from_millis(500));
        }
        false
    }

    /// Type `lines` into `nos` run on a tty (it reads the password from the terminal): an Engine API exec, its start request hijacked into
    /// the terminal stream (`docker exec -it` wants a terminal on our side).
    fn nos(&self, lines: &[(String, u64)]) -> Res<()> {
        let exec = engine(&format!("/containers/{}/exec", self.name), &json!({ "AttachStdin": true, "AttachStdout": true, "AttachStderr": true, "Tty": true, "User": "nos", "Cmd": ["/usr/local/bin/nos"] }))?;
        let id = exec["Id"].as_str().ok_or("no exec id")?.to_string();
        let body = r#"{"Detach":false,"Tty":true}"#;
        let mut s = UnixStream::connect(SOCKET)?;
        write!(s, "POST /exec/{id}/start HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: {}\r\n\r\n{body}", body.len())?;
        let mut head = vec![];
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            std::io::Read::read_exact(&mut s, &mut b)?;
            head.push(b[0]);
        }
        if !head.starts_with(b"HTTP/1.1 101") {
            return Err(format!("docker exec start: {}", String::from_utf8_lossy(&head)).into());
        }
        sleep(Duration::from_millis(500));
        bootest::drive(s, lines)
    }

    /// The running processes as init's boot-test report prints them, from the host's /proc (`docker top` gives host pids).
    fn procs(&self) -> Res<String> {
        let mut s = String::new();
        for pid in docker(&["top", &self.name, "-eo", "pid"])?.lines().skip(1) {
            let pid = pid.trim();
            let (Ok(cmd), Ok(st)) = (fs::read(format!("/proc/{pid}/cmdline")), fs::read_to_string(format!("/proc/{pid}/status"))) else { continue };
            let exe = String::from_utf8_lossy(cmd.split(|&c| c == 0).next().unwrap_or_default()).into_owned();
            let field = |k: &str, i: usize| st.lines().find_map(|l| l.strip_prefix(k)).and_then(|l| l.split_whitespace().nth(i)).unwrap_or("").to_string();
            s += &format!("nos-init: proc {exe} uid={} gid={} capeff={}\n", field("Uid:", 1), field("Gid:", 1), field("CapEff:", 0));
        }
        Ok(s + "nos-init: proc end\n")
    }

    fn host_key(&self, addr: &str) -> Res<String> {
        let o = Command::new("ssh-keyscan").args(["-T", "5", "-t", "ed25519", addr]).output()?;
        let k = String::from_utf8_lossy(&o.stdout).split_whitespace().nth(2).unwrap_or("").to_string();
        if k.is_empty() { Err("ssh-keyscan got no host key".into()) } else { Ok(k) }
    }

    fn machine_id(&self) -> Res<String> {
        let o = Command::new("docker").args(["cp", &format!("{}:/var/lib/nos/machine-id", self.name), "-"]).output()?;
        let e = read_tar(&o.stdout)?;
        let id = String::from_utf8_lossy(&e.first().ok_or("no machine-id in the volume")?.data).trim().to_string();
        if id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) { Ok(id) } else { Err(format!("machine-id is {id:?}").into()) }
    }
}

fn pass(msg: &str) {
    ui::end();
    println!("PASS: {msg}");
}

/// `docker export` of the loaded image against the manifest: no shell, and exactly its binaries, modes, groups and file capabilities.
fn check_export(lab: &Lab, m: &Manifest, image: &str) -> Res<()> {
    let id = docker(&["create", image])?;
    let o = Command::new("docker").args(["export", &id]).output();
    docker(&["rm", &id])?;
    let tree = read_tar(&o?.stdout)?;
    let mut bad = vec![];
    for e in &tree {
        if e.kind != b'5' && ["sh", "bash", "busybox"].contains(&e.path.rsplit('/').next().unwrap_or("")) {
            bad.push(format!("a shell: /{}", e.path));
        }
        let want = m.binaries.iter().find(|b| b.caps != 0 && e.path == format!("usr/local/bin/{}", b.name)).map(|b| disk::cap_blob(b.caps).to_vec());
        if e.cap != want {
            bad.push(format!("/{}: security.capability {:?}, want {want:?}", e.path, e.cap));
        }
    }
    let shipped: Vec<&str> = tree.iter().filter_map(|e| e.path.strip_prefix("usr/local/bin/")).collect();
    for b in &m.binaries {
        match tree.iter().find(|e| e.path == format!("usr/local/bin/{}", b.name)) {
            Some(e) if (e.mode & 0o7777, e.uid, e.gid) == (b.mode, 0, b.gid) => {}
            Some(e) => bad.push(format!("{}: mode {:o} {}:{}", b.name, e.mode, e.uid, e.gid)),
            None => bad.push(format!("{}: absent", b.name)),
        }
    }
    bad.extend(shipped.iter().filter(|n| !m.binaries.iter().any(|b| b.name == **n)).map(|n| format!("unlisted binary {n}")));
    if !bad.is_empty() {
        return Err(lab.fail(&format!("the image differs from the manifest: {}", bad.join("; "))));
    }
    pass(&format!("no shell; modes, groups and file capabilities of {} binaries match the manifest; no other capability", m.binaries.len()));
    Ok(())
}

/// Host: docker (its socket at /var/run/docker.sock), curl, ssh, ssh-keyscan and the `vrf` kernel module.
pub fn test(out: &str, work: &str) -> Res<()> {
    let m = manifest::reviewed(Path::new(work), false)?;
    if !Path::new("/sys/module/vrf").exists() {
        return Err("container-test: the host needs the vrf kernel module (modprobe vrf)".into());
    }
    let image = tag(false);
    ui::begin("container: docker load");
    docker(&["load", "-i", &archive(out, false).to_string_lossy()])?;
    let lab = Lab { name: format!("nos-os-test-{}", std::process::id()) };
    check_export(&lab, &m, image)?;

    ui::begin("container: start under the documented contract");
    let n = lab.name.clone();
    let (net_a, net_b) = (format!("{n}-a"), format!("{n}-b"));
    let addr = "10.231.15.10"; // eth1, the second network
    docker(&["network", "create", &net_a])?;
    docker(&["network", "create", "--subnet", "10.231.15.0/24", &net_b])?;
    docker(&["volume", "create", &n])?;
    engine(&format!("/containers/create?name={n}"), &create_body(&m, image, &n, &net_a)?)?;
    // Docker does not promise which network becomes eth1: name it (the other one is then eth0)
    docker(&["network", "connect", "--driver-opt", "com.docker.network.endpoint.ifname=eth1", "--ip", addr, &net_b, &n])?;
    docker(&["start", &n])?;
    if !lab.waitfor(60, |l| l.logs().contains("connected to nos-configd diff stream")) {
        return Err(lab.fail("NOS daemons did not come up"));
    }
    pass("the container starts with the documented capabilities, a read-only root and tmpfs mounts");

    ui::begin("container: configure with nos");
    lab.nos(&bootest::nos_config(addr))?;
    // the listeners below only exist once the configuration is committed (`nos` prints the commit on its terminal, not in the logs)
    if !lab.waitfor(60, |l| { let s = l.logs(); s.contains("ssh listening") && s.contains("rest api listening") }) {
        return Err(lab.fail("the configuration typed into `nos` was not applied: nos-sshd / nos-restd do not listen"));
    }
    pass("`docker exec ... nos` configures the router; nos-sshd and nos-restd listen in the VRF");

    // the `nos` shell we configured with is gone; every daemon must be there with the manifest's ids and capabilities
    // nos-sshd keeps AUDIT_WRITE when it can; the contract does not give it (sshd is built without audit)
    let want: Vec<(String, String)> = bootest::expected_procs(&m, !(1 << 29))?.into_iter().filter(|w| !w.0.ends_with("/nos")).collect();
    let mut why = String::new();
    if !lab.waitfor(90, |l| l.procs().is_ok_and(|p| bootest::snapshot_ok(&p, &want).is_ok())) {
        if let Err(e) = bootest::snapshot_ok(&lab.procs()?, &want) {
            why = e;
        }
        return Err(lab.fail(&format!("daemons do not run as the manifest says: {why}")));
    }
    pass(&format!("all {} daemons run with the manifest's uid, gid and CapEff", want.len()));

    let session = |pw: &str| bootest::ssh_session(addr, 22, "admin", pw, "exit\n");
    let login = |pw: &str| session(pw).contains("NOS interactive shell");
    let got = session("admin");
    if !got.contains("NOS interactive shell") {
        return Err(lab.fail(&format!("ssh login as admin failed (set BOOT_TEST_ONLY_SSH=1 for ssh's own messages): {got:?}")));
    }
    if login("wrong") {
        return Err(lab.fail("a wrong password was accepted over ssh"));
    }
    pass("ssh login as admin works, a wrong password is refused");

    // nos-sshd puts its host key in the running config only once it starts, which can be after the `save` of nos_config: save again
    lab.nos(&[("admin".into(), 800), ("admin".into(), 3000), ("save".into(), 3000)])?;
    let (key, id) = (lab.host_key(addr)?, lab.machine_id()?);
    let seen = lab.logs().matches("ssh listening").count();
    docker(&["restart", &n])?;
    if !lab.waitfor(90, |l| l.logs().matches("ssh listening").count() > seen) {
        return Err(lab.fail("the saved ssh-server configuration did not come back after a restart"));
    }
    if lab.host_key(addr)? != key || lab.machine_id()? != id {
        return Err(lab.fail("the ssh host key or the machine-id changed across a restart"));
    }
    if !login("admin") {
        return Err(lab.fail("ssh login failed after the restart"));
    }
    pass("configuration, ssh host key, machine-id and login persist across a restart");

    let o = Command::new("docker").args(["run", "--rm", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--entrypoint", "nos-ribd", image, "--driver=noop"]).output()?;
    let err = String::from_utf8_lossy(&o.stderr).into_owned() + &String::from_utf8_lossy(&o.stdout);
    if o.status.success() || !err.contains("unexpected argument") {
        return Err(lab.fail(&format!("a dev flag was not refused: {err}")));
    }
    pass("dev flags are refused (nos-ribd --driver=noop: unexpected argument)");
    println!("container-test: OK");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_round_trip() {
        let list = ["dir /run/nos 1770 990 991", "dir /usr 0755 0 0", "file /usr/x /src 2755 0 991", "slink /usr/y x 0777 0 0"].map(String::from);
        let caps = [("/usr/x".to_string(), 1u32 << 13)];
        let e = entries(&list, &caps, |_| Ok(vec![7u8; 700])).unwrap();
        let t = write_tar(&e, 1_700_000_000).unwrap();
        assert_eq!(t.len() % 512, 0);
        let back = read_tar(&t).unwrap();
        assert_eq!(back, e, "modes, ids, links, data and capabilities survive");
        assert_eq!(back[2].cap.as_deref(), Some(&disk::cap_blob(1 << 13)[..]));
        assert_eq!(write_tar(&e, 1_700_000_000).unwrap(), t);
    }

    #[test]
    fn contract_body() {
        let m = manifest::parse(&fs::read_to_string(manifest::REVIEWED).unwrap()).unwrap();
        let b = create_body(&m, "img", "vol", "net").unwrap();
        let h = &b["HostConfig"];
        assert_eq!(h["CapDrop"][0], "ALL");
        assert_eq!(h["CapAdd"].as_array().unwrap().len(), 10);
        assert_eq!(h["Tmpfs"]["/run/nos"], "uid=990,gid=991,mode=1770");
        assert_eq!(h["Sysctls"].as_object().unwrap().len(), 4);
        assert!(!h["SecurityOpt"].to_string().contains("no-new-privileges"));
    }

    /// docs/container.md shows the create body: it must be the one the test runs.
    #[test]
    fn documented_body_is_the_tested_one() {
        let m = manifest::parse(&fs::read_to_string(manifest::REVIEWED).unwrap()).unwrap();
        let doc = fs::read_to_string("docs/container.md").unwrap();
        let json = doc.split("```json\n").nth(1).and_then(|x| x.split("```").next()).expect("a json block in docs/container.md");
        assert_eq!(serde_json::from_str::<Value>(json).unwrap(), create_body(&m, "nos-os:prod", "nos-data", "nos-mgmt").unwrap());
    }
}
