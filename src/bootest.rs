//! Host-side boot test (was tools/boot-test.sh): throwaway ESP disk -> OVMF -> GRUB -> kernel -> init; serial login; ssh by key and password.
//! Two boots: (1) no network config: ssh must NOT be reachable; (2) nos.ip= on the cmdline: ssh works.
//! Needs gpg (the disk build signs), qemu-system-x86_64, OVMF, mtools, dosfstools, sgdisk, KVM, ssh, ssh-keygen, mkpasswd, docker (builds a test rootfs with throwaway credentials).
use crate::{disk, docker::Session, manifest::{self, Manifest}, sbom::Res, ui};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::{fs::FileExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::Duration,
};

/// Secure Boot capable firmware and its variable store (the keys are enrolled per boot): Fedora's, then Debian/Ubuntu's (CI).
const OVMF: [(&str, &str); 2] = [("/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"), ("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd")];
type E = Box<dyn std::error::Error>;

struct T {
    quiet: bool, // an expected failure: no report
    disk: PathBuf, // the GPT image (nos-build disk); copied once, it persists across the test's boots
    keys: String, // creds dir holding local/sign, the key GRUB trusts
    stale_sig: bool, // boot_vm leaves cmdline.cfg.sig as it is (invalid after the edit)
    base_cmd: String,
    nos: bool, // serial login is `nos`, not bash
    ssh_port: u16, // the guest port of root's sshd (dev images)
    pristine: bool, // the image is a release: its ESP is never touched, Secure Boot is enrolled with the release certificate
    report: bool, // init was built with -DBOOT_TEST (process and machine-id reports)
    hostile: Option<PathBuf>, // a second disk with a partition named nos-data (not ours): init must never mount it
    nic2: bool, // a second NIC (eth1, 10.0.3.0/24) whose port 22 is forwarded to `port2`: where nos-sshd listens
    dir: PathBuf,
    port: String,
    qemu: Option<Child>,
}

impl Drop for T {
    fn drop(&mut self) {
        if let Some(q) = self.qemu.as_mut() {
            let _ = q.kill();
            let _ = q.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pass(msg: &str) {
    ui::end();
    println!("PASS: {msg}");
}

fn run(c: &mut Command) -> Res<()> {
    let n = c.get_program().to_string_lossy().into_owned();
    if c.stdout(Stdio::null()).stderr(Stdio::null()).status()?.success() { Ok(()) } else { Err(format!("{n} failed").into()) }
}

/// `bash-5.2#` style prompt: "bash-", digits and dots, then '#'.
fn has_prompt(l: &str) -> bool {
    l.match_indices("bash-").any(|(i, _)| {
        let r = &l[i + 5..];
        let n = r.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(0);
        n > 0 && r[n..].starts_with('#')
    })
}

impl T {
    fn serial(&self) -> String {
        String::from_utf8_lossy(&fs::read(self.dir.join("serial.log")).unwrap_or_default()).into_owned()
    }

    fn waitfor(&self, f: impl Fn(&str) -> bool, secs: u32) -> bool {
        for _ in 0..secs * 5 {
            if f(&self.serial()) {
                return true;
            }
            sleep(Duration::from_millis(200));
        }
        false
    }

    fn fail(&self, msg: &str) -> E {
        if self.quiet {
            return msg.into();
        }
        ui::end();
        println!("FAIL: {msg}\n--- serial log tail ---");
        let s = self.serial();
        if let Some(f) = std::env::var_os("BOOT_TEST_SERIAL_COPY") {
            let _ = fs::write(f, &s); // development: the whole console log, not just its tail
        }
        let l: Vec<&str> = s.lines().collect();
        for x in &l[l.len().saturating_sub(30)..] {
            println!("{x}");
        }
        msg.into()
    }

    /// Type into the guest console; stay connected a moment, QEMU drops unread input on close.
    fn serial_send(&self, text: &str) -> Res<()> {
        let mut s = UnixStream::connect(self.dir.join("ser.sock"))?;
        s.write_all(text.as_bytes())?;
        sleep(Duration::from_millis(1500));
        Ok(())
    }

    /// (success, stdout) of an ssh to the guest; `env` sets the askpass for password logins.
    fn ssh(&self, opts: &[&str], cmd: Option<&str>, env: &[(&str, &str)]) -> (bool, String) {
        let mut c = Command::new("ssh");
        c.args(["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "-p", &self.port]).args(opts).arg("root@127.0.0.1");
        c.envs(env.iter().copied()).stdin(Stdio::null()).stderr(Stdio::null());
        if let Some(x) = cmd {
            c.arg(x);
        }
        match c.output() {
            Ok(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_string()),
            Err(_) => (false, String::new()),
        }
    }

    /// Type `lines` into the console over one connection, one line per `ms[i]` ms.
    fn serial_drive(&self, lines: &[(String, u64)]) -> Res<()> {
        drive(UnixStream::connect(self.dir.join("ser.sock"))?, lines)
    }

    fn port2(&self) -> u32 {
        self.port.parse::<u32>().unwrap_or(2222) + 1
    }

    /// An interactive ssh login as a NOS user to the second NIC's forward (nos-sshd).
    fn ssh_shell(&self, user: &str, pw: &str, input: &str) -> String {
        ssh_session("127.0.0.1", self.port2(), user, pw, input)
    }

    fn key(&self) -> String {
        self.dir.join("creds/id").to_string_lossy().into_owned()
    }

    fn pw(&self, pw: &str) -> String {
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let env = [("SSH_ASKPASS", me.as_str()), ("SSH_ASKPASS_REQUIRE", "force"), ("NOS_ASKPASS_PW", pw)];
        self.ssh(&["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1"], Some("echo PW-$((6*7))"), &env).1
    }

    fn boot_vm(&mut self, extra: &str) -> Res<()> {
        let d = &self.dir;
        let p = |n: &str| d.join(n).to_string_lossy().into_owned();
        for f in ["serial.log", "ser.sock"] {
            let _ = fs::remove_file(d.join(f));
        }
        let disk = p("disk.img");
        let off = format!("{}@@1048576", disk); // the ESP starts at 1 MiB
        if !Path::new(&disk).exists() {
            fs::copy(&self.disk, &disk)?;
            let o = Command::new("mtype").args(["-i", &off, "::/cmdline.cfg"]).output()?;
            self.base_cmd = String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        // the kernel command line lives on the ESP; boot 2 appends nos.ip=. GRUB checks its signature, so sign the edit with the build key.
        if !self.pristine {
            let cfg = if extra.is_empty() { self.base_cmd.clone() } else { self.base_cmd.replacen("rootwait", &format!("rootwait {extra}"), 1) };
            fs::write(d.join("cmdline.cfg"), cfg + "\n")?;
            run(Command::new("mcopy").args(["-o", "-i", &off, &p("cmdline.cfg"), "::/cmdline.cfg"]))?;
            if !self.stale_sig {
                crate::sign::sign(&crate::sign::key(&self.keys, false)?, &d.join("cmdline.cfg"))?;
                run(Command::new("mcopy").args(["-o", "-i", &off, &p("cmdline.cfg.sig"), "::/cmdline.cfg.sig"]))?;
            }
        }
        let (ovmf, vars) = OVMF.into_iter().find(|(c, v)| Path::new(c).exists() && Path::new(v).exists()).ok_or("no Secure Boot OVMF firmware (Fedora edk2-ovmf, Debian/Ubuntu ovmf)")?;
        crate::sb::enroll(&crate::sb::keys(&crate::sign::keys(&self.keys, self.pristine)?, self.pristine)?, Path::new(vars), &d.join("vars.fd"))?;
        let q = Command::new("qemu-system-x86_64")
            .args(["-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on", "-enable-kvm", "-cpu", "host", "-m", "1024", "-display", "none", "-no-reboot"])
            .args(["-drive", &format!("if=pflash,format=raw,readonly=on,file={ovmf}"), "-drive", &format!("if=pflash,format=raw,file={}", p("vars.fd"))])
            .args(["-drive", &format!("if=none,id=d0,format=raw,file={disk}"), "-device", "virtio-blk-pci,drive=d0"])
            .args(self.hostile.iter().flat_map(|h| ["-drive".to_string(), format!("if=none,id=d1,format=raw,file={}", h.display()), "-device".into(), "virtio-blk-pci,drive=d1".into()]))
            .args(["-netdev", &format!("user,id=n0,hostfwd=tcp:127.0.0.1:{}-:{}", self.port, self.ssh_port), "-device", "virtio-net-pci,netdev=n0", "-device", "virtio-rng-pci"])
            .args(if self.nic2 { vec!["-netdev".to_string(), format!("user,id=n1,net=10.0.3.0/24,hostfwd=tcp:127.0.0.1:{}-:22", self.port2()), "-device".into(), "virtio-net-pci,netdev=n1".into()] } else { vec![] })
            .args(["-chardev", &format!("socket,id=s0,path={},server=on,wait=off,logfile={}", p("ser.sock"), p("serial.log")), "-serial", "chardev:s0"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        self.qemu = Some(q);
        if !self.waitfor(|l| l.contains("Linux version") || l.contains("Booting"), 60) {
            return Err(self.fail("no kernel output on serial"));
        }
        if !self.waitfor(|l| l.contains("nos-init: ready"), 60) {
            return Err(self.fail("init never became ready"));
        }
        if !self.waitfor(|l| has_prompt(l) || (self.nos && l.contains("login:")), 30) {
            return Err(self.fail("no bash prompt on serial"));
        }
        Ok(())
    }

    fn poweroff(&mut self) -> Res<()> {
        if self.nos {
            // no shell and no root ssh in NOS images: the data is saved (`save`, journaled ext4), then the VM is stopped hard
            self.qemu.as_mut().unwrap().kill()?;
        } else {
            self.serial_send("kill -USR2 1\n")?;
        }
        for _ in 0..100 {
            if self.qemu.as_mut().unwrap().try_wait()?.is_some() {
                self.qemu = None;
                return Ok(());
            }
            sleep(Duration::from_millis(200));
        }
        Err(self.fail("poweroff via SIGUSR2 did not stop the VM"))
    }
}

/// Type `lines` into a terminal stream (the serial console, or a `docker exec` tty), answering the shell's cursor-position query (ESC[6n)
/// like a real terminal, one line per `ms[i]` ms.
pub fn drive(r: UnixStream, lines: &[(String, u64)]) -> Res<()> {
    let mut w = r.try_clone()?;
    let mut ans = r.try_clone()?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let st = stop.clone();
    let mut r = r;
    r.set_read_timeout(Some(Duration::from_millis(100)))?;
    let h = std::thread::spawn(move || {
        let (mut buf, mut acc) = ([0u8; 4096], Vec::<u8>::new());
        while !st.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok(n) = std::io::Read::read(&mut r, &mut buf) {
                if n == 0 { break; }
                acc.extend(&buf[..n]); // the 115200 baud console splits the 4-byte query across reads
                if acc.windows(4).any(|x| x == b"\x1b[6n") {
                    let _ = ans.write_all(b"\x1b[24;1R");
                    acc.clear();
                }
                let keep = acc.len().saturating_sub(3);
                acc.drain(..keep);
            }
        }
    });
    for (l, ms) in lines {
        w.write_all(format!("{l}\r").as_bytes())?;
        sleep(Duration::from_millis(*ms));
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = h.join();
    Ok(())
}

/// An interactive ssh login as `user` with `pw` (askpass): `input` is typed into the session, whatever it prints comes back.
pub fn ssh_session(host: &str, port: u32, user: &str, pw: &str, input: &str) -> String {
    let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
    let mut c = Command::new("ssh");
    c.args(["-tt", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "PreferredAuthentications=keyboard-interactive,password", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-p", &port.to_string()])
        .arg(format!("{user}@{host}")).envs([("SSH_ASKPASS", me.as_str()), ("SSH_ASKPASS_REQUIRE", "force"), ("NOS_ASKPASS_PW", pw)])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let Ok(mut ch) = c.spawn() else { return String::new() };
    let mut si = ch.stdin.take().unwrap();
    let input = input.to_string();
    std::thread::spawn(move || {
        sleep(Duration::from_secs(4)); // the shell prints its prompt first
        for l in input.lines() {
            let _ = si.write_all(format!("{l}\r").as_bytes());
            sleep(Duration::from_millis(700));
        }
        sleep(Duration::from_secs(2));
    });
    let h = std::thread::spawn({ let mut o = ch.stdout.take().unwrap(); move || { let mut b = vec![]; let _ = std::io::Read::read_to_end(&mut o, &mut b); b } });
    let he = std::thread::spawn({ let mut o = ch.stderr.take().unwrap(); move || { let mut b = vec![]; let _ = std::io::Read::read_to_end(&mut o, &mut b); b } });
    for _ in 0..40 {
        if ch.try_wait().ok().flatten().is_some() { break; }
        sleep(Duration::from_millis(500));
    }
    let _ = ch.kill();
    let _ = ch.wait();
    let (o, e) = (h.join().unwrap_or_default(), he.join().unwrap_or_default());
    format!("{}{}", String::from_utf8_lossy(&o), if std::env::var_os("BOOT_TEST_ONLY_SSH").is_some() { format!("\n[ssh stderr] {}", String::from_utf8_lossy(&e)) } else { String::new() })
}

/// The commands typed into `nos` (login first) that configure a router whose eth1 is `addr`/24: ssh-server and rest-api in routing table
/// rt1, plus one object of each kind the watchdog starts a daemon for (the others always run): bgpd, ospfd, ospfv3d, isisd, fdbd.
pub fn nos_config(addr: &str) -> Vec<(String, u64)> {
    let mut cmds = vec![("admin".to_string(), 800), ("admin".to_string(), 3000)];
    let net = [
        "configure s1".to_string(), "edit interface eth1".into(), format!("set address {addr}/24"), "set routing-table rt1".into(), "top".into(),
        "edit routing-table rt1".into(), "set ssh-server port 22".into(), format!("set ssh-server address {addr}"), "set rest-api port 8080".into(),
        format!("set rest-api address {addr}"), "top".into(),
    ];
    let protos = ["set bgp instance b1 asn 65000", "set bgp instance b1 router-id 10.0.0.1", "set ospf instance o1 router-id 10.0.0.1", "set ospfv3 instance o2 router-id 10.0.0.1", "set isis instance i1 net 49.0001.0000.0000.0001.00", "set broadcast domain bd1 vni 100", "commit", "save"];
    cmds.extend(net.into_iter().chain(protos.map(String::from)).map(|c| (c, 1200)));
    cmds
}

/// `boot_dir` holds bzImage and grubx64.efi.
const SYSCTLS: usize = 19; // rows of the hardening table in init/init.c; NOS images add the manifest's

fn new_t(tag: &str, keys: &str) -> Res<T> {
    let dir = std::env::temp_dir().join(format!("nos-{tag}-{}", std::process::id()));
    fs::create_dir_all(dir.join("creds"))?;
    Ok(T {
        quiet: false,
        disk: PathBuf::new(),
        keys: keys.into(),
        stale_sig: false,
        base_cmd: String::new(),
        port: std::env::var("SSHPORT").unwrap_or_else(|_| "2222".into()),
        qemu: None,
        nos: true,
        ssh_port: 22,
        pristine: false,
        report: true,
        hostile: None,
        nic2: false,
        dir,
    })
}

/// The release check of `nos-build release`: boot a copy of a signed release disk as it is (no edit, release certificate enrolled), then
/// serial login, configure, ssh and REST as a NOS user, reboot. `keys`: the release creds dir.
pub fn release_smoke(img: &Path, work: &str, keys: &str) -> Res<()> {
    let m = manifest::reviewed(Path::new(work), false)?;
    let mut t = new_t("release-smoke", keys)?;
    (t.disk, t.pristine, t.report) = (img.to_path_buf(), true, false); // boot_vm works on a copy
    nos_boots(&mut t, &m)?;
    println!("release-smoke: OK");
    Ok(())
}

/// `dev` false: the prod NOS image (`--nos`), driven through `nos`. `dev` true: the dev image, through its root shell and root ssh.
/// `work`: the matching `nos-build nos [--dev]` result.
pub fn run_test(boot_dir: &str, work: &str, keys: &str, dev: bool) -> Res<()> {
    let mut t = new_t("boot-test", keys)?;
    if dev {
        (t.nos, t.ssh_port) = (false, 2022);
    }

    // Throwaway credentials and a test rootfs that trusts them (never touches image/ or git)
    ui::begin("test credentials and rootfs");
    let c = t.dir.join("creds");
    run(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(c.join("id")))?;
    fs::copy(c.join("id.pub"), c.join("authorized_keys"))?;
    let hash = Command::new("mkpasswd").args(["-m", "sha-512", "-S", "saltsalt12345678", "testpw"]).output()?;
    fs::write(c.join("root.hash"), hash.stdout)?;
    let o = t.dir.join("out");
    fs::create_dir_all(o.join("boot"))?;
    for f in ["bzImage", "grubx64.efi"] {
        fs::copy(Path::new(boot_dir).join(f), o.join("boot").join(f))?;
    }
    disk::build(&o.to_string_lossy(), &c.to_string_lossy(), work, keys, None, false, !dev, dev)?;
    t.disk = o.join(if dev { "disk-dev/nos.img" } else { "disk/nos.img" });

    let mut m = manifest::reviewed(Path::new(work), dev)?;
    if dev {
        let extra = m.dev_binaries.clone();
        m.binaries.extend(extra);
    }
    check_image(&t, &m, dev)?;
    let mut hostkey = String::new();
    if !dev {
        nos_boots(&mut t, &m)?;
    } else {
    println!("== boot 1: default cmdline (no network config)");
    t.boot_vm("")?;
    pass("GRUB -> kernel -> init -> login program on ttyS0");
    t.serial_send("echo SERIAL-$((6*7))\n")?;
    if !t.waitfor(|l| l.lines().any(|x| x.starts_with("SERIAL-42")), 10) {
        return Err(t.fail("serial command did not run"));
    }
    pass("serial login runs commands");
    if t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("true"), &[]).0 {
        return Err(t.fail("ssh reachable although no IP was configured"));
    }
    pass("ssh not reachable without nos.ip=");
    t.poweroff()?;
    pass("poweroff (SIGUSR2) stops the VM");

    println!("== boot 2: nos.ip=10.0.2.15/24");
    t.boot_vm("nos.ip=10.0.2.15/24")?;
    let mut ok = false;
    for _ in 0..60 {
        let (s, out) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("echo SSH-$((6*7))"), &[]);
        if s && out == "SSH-42" {
            ok = true;
            break;
        }
        sleep(Duration::from_secs(1));
    }
    if !ok {
        return Err(t.fail("ssh key login failed"));
    }
    pass("ssh public key login");
    {
        // root is the verity-protected read-only ext4; /var/lib/nos is the persistent data partition (noexec, nosuid)
        let (_, m) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("while read -r a b c d e; do case $b in /|/var/lib/nos) echo MNT-$b-$c-$d;; esac; done < /proc/mounts"), &[]);
        if !(m.contains("MNT-/-ext4-ro,") && m.contains("MNT-/var/lib/nos-ext4-rw,") && m.lines().any(|l| l.contains("/var/lib/nos") && l.contains("noexec") && l.contains("nosuid"))) {
            return Err(t.fail(&format!("unexpected mounts: {m}")));
        }
        pass("root is read-only ext4 (dm-verity); /var/lib/nos is a persistent ext4 mounted noexec,nosuid");
        let (ok, k) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("echo persisted > /var/lib/nos/marker && read -r h < /var/lib/nos/devssh/ssh_host_ed25519_key.pub && echo $h"), &[]);
        if !ok || k.is_empty() {
            return Err(t.fail("cannot write to /var/lib/nos or no ssh host key there"));
        }
        hostkey = k;
    }
    {
        // lockdown forced to confidentiality, Yama present, PROC_PAGE_MONITOR/KALLSYMS-style files gone
        let (_, h) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("read -r l < /sys/kernel/security/lockdown; echo LD-$l; [ -e /proc/sys/kernel/yama/ptrace_scope ] && echo YAMA-on; [ -e /proc/self/smaps ] && echo SMAPS-present; [ -e /proc/kcore ] && echo KCORE-present; [ -e /proc/kallsyms ] && echo KALLSYMS-present"), &[]);
        if !h.contains("[confidentiality]") || !h.contains("YAMA-on") || h.contains("-present") {
            return Err(t.fail(&format!("kernel hardening not as configured: {h}")));
        }
        pass("kernel lockdown is confidentiality, Yama is on, no /proc/self/smaps, /proc/kcore, /proc/kallsyms");
    }
    {
        // init's sysctl table (init/init.c), read back from the live kernel
        let want = [("kernel/kptr_restrict", "2"), ("kernel/perf_event_paranoid", "2"), ("kernel/yama/ptrace_scope", "3"), ("fs/protected_regular", "2"), ("vm/memfd_noexec", "2"), ("net/ipv4/conf/all/accept_redirects", "0")];
        let cmd: String = want.iter().map(|(k, _)| format!("read -r v < /proc/sys/{k}; echo SC-{k}-$v; ")).collect();
        let (_, o) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some(&cmd), &[]);
        for (k, v) in want {
            if !o.lines().any(|l| l.trim() == format!("SC-{k}-{v}")) {
                return Err(t.fail(&format!("sysctl {k} is not {v}: {o}")));
            }
        }
        pass("init's sysctls are in effect (kptr_restrict, perf_event_paranoid, ptrace_scope, protected_regular, memfd_noexec, accept_redirects)");
    }
    {
        // the dev tools the NOS e2e suite runs inside a router
        let cmd = "ip -br link show lo && ping -c 1 -i 0.2 127.0.0.1 >/dev/null && echo PING-ok; tcpdump --version 2>&1; getent passwd nos-wd; echo pamtester: $(command -v pamtester)";
        let (_, o) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some(cmd), &[]);
        for want in ["LOOPBACK", "PING-ok", "tcpdump version", "libpcap version", "nos-wd:x:990:991:", "pamtester: /usr/bin/pamtester"] {
            if !o.contains(want) {
                return Err(t.fail(&format!("dev tools: {want:?} missing from {o:?}")));
            }
        }
        pass("ip, ping (-i 0.2), tcpdump, getent and pamtester work");
    }
    if t.pw("testpw") != "PW-42" {
        return Err(t.fail("ssh password login failed"));
    }
    pass("ssh password login");
    if t.pw("wrong") == "PW-42" {
        return Err(t.fail("wrong password accepted"));
    }
    pass("wrong password rejected");
    if t.ssh(&["-o", "BatchMode=yes", "-i", &t.key(), "-W", "127.0.0.1:2022"], None, &[]).0 {
        return Err(t.fail("tcp forwarding allowed"));
    }
    pass("tcp forwarding refused by sshd config");
    t.poweroff()?;
    pass("poweroff stops the VM");
    }
    {
        if dev {
        println!("== boot 3: same disk, data must have persisted");
        t.boot_vm("nos.ip=10.0.2.15/24")?;
        let mut got = (false, String::new());
        for _ in 0..60 {
            got = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("read -r m < /var/lib/nos/marker; read -r h < /var/lib/nos/devssh/ssh_host_ed25519_key.pub; echo $m $h"), &[]);
            if got.0 {
                break;
            }
            sleep(Duration::from_secs(1));
        }
        if got.1 != format!("persisted {hostkey}") {
            return Err(t.fail(&format!("data did not persist across reboot: {:?}", got.1)));
        }
        pass("a file and the ssh host key persisted across a reboot");
        t.poweroff()?;
        pass("poweroff stops the VM");
        }
        data_boots(&mut t)?;
        epoch_boots(&mut t)?;
        // GRUB: a cmdline.cfg edit whose signature no longer matches (here: a different root hash would be the attack) must not boot
        println!("== boot 4: cmdline.cfg changed, signature stale");
        t.quiet = true;
        t.stale_sig = true;
        let booted = t.boot_vm("nos.ip=10.0.2.16/24").is_ok();
        t.stale_sig = false;
        t.quiet = false;
        if booted || t.serial().contains("Linux version") || !t.serial().contains("cmdline.cfg missing or refused") {
            return Err(t.fail("GRUB booted a cmdline.cfg with a bad signature (or did not report it)"));
        }
        pass("a modified, unsigned cmdline.cfg is refused by GRUB");
        if let Some(q) = t.qemu.as_mut() {
            let _ = q.kill();
            let _ = q.wait();
        }
        t.qemu = None;
        // dm-verity: flip one byte of the ext4 superblock's volume label (mount ignores it; only the hash tree can notice) -> no boot
        let img = t.dir.join("disk.img");
        let info = Command::new("sgdisk").args(["-i", "2"]).arg(&img).output()?;
        let first: u64 = String::from_utf8_lossy(&info.stdout).lines().find_map(|l| l.strip_prefix("First sector: ")?.split_whitespace().next()?.parse().ok()).ok_or("cannot read the system partition start")?;
        let off = first * 512 + 1024 + 0x78;
        let f = fs::OpenOptions::new().read(true).write(true).open(&img)?;
        let mut b = [0u8; 1];
        f.read_exact_at(&mut b, off)?;
        f.write_all_at(&[b[0] ^ 0xff], off)?;
        drop(f);
        println!("== boot 5: one byte of the root partition changed");
        t.quiet = true;
        let booted = t.boot_vm("nos.ip=10.0.2.15/24").is_ok();
        t.quiet = false;
        if booted || !t.serial().contains("verity") {
            return Err(t.fail("a tampered root partition still booted (or dm-verity did not report it)"));
        }
        pass("a modified root partition is refused (dm-verity)");
        if let Some(q) = t.qemu.as_mut() {
            let _ = q.kill();
            let _ = q.wait();
        }
        t.qemu = None;
        // Secure Boot: the unsigned GRUB straight from the build must be refused by the firmware
        println!("== boot 6: unsigned grubx64.efi on the ESP");
        let off = format!("{}@@1048576", t.dir.join("disk.img").display());
        run(Command::new("mcopy").args(["-o", "-i", &off]).arg(Path::new(boot_dir).join("grubx64.efi")).arg("::/EFI/BOOT/BOOTX64.EFI"))?;
        t.quiet = true;
        let booted = t.boot_vm("nos.ip=10.0.2.15/24").is_ok();
        t.quiet = false;
        if booted || t.serial().contains("Linux version") {
            return Err(t.fail("the firmware ran an unsigned GRUB with Secure Boot on"));
        }
        pass("an unsigned bootloader is refused by Secure Boot");
        if let Some(q) = t.qemu.as_mut() {
            let _ = q.kill();
            let _ = q.wait();
        }
        t.qemu = None;
        // IMA: a disk whose ssh-keygen lost its signature (still verity-valid, it is part of the image) must not run it
        println!("== boot 7: one executable without an IMA signature");
        let victim = if dev { "usr/bin/ssh-keygen" } else { "usr/local/bin/nos-watchdogd" }; // an executable init starts
        disk::build(&o.to_string_lossy(), &c.to_string_lossy(), work, keys, Some(victim), false, !dev, dev)?;
        let _ = fs::remove_file(t.dir.join("disk.img"));
        // without the watchdog `nos` never shows a login prompt, so only init's refusal is waited for (boot_vm's own result is not)
        t.quiet = !dev;
        let booted = t.boot_vm("");
        t.quiet = false;
        if dev {
            booted?;
        }
        if !t.waitfor(|l| l.contains(&format!("nos-init: exec /{victim}: Permission denied")), 20) {
            return Err(t.fail("an executable without a signature was not refused by IMA"));
        }
        pass("an executable without an IMA signature is refused (Permission denied)");
    }
    println!("boot-test: OK");
    Ok(())
}

/// `base_cmd` with the `key` token (e.g. "nos.epoch=") set to `val`, or removed when None.
fn cmd_tok(cmd: &str, key: &str, val: Option<&str>) -> String {
    let at = cmd.find(key).expect("token in cmdline.cfg");
    let end = at + cmd[at..].find(|c| c == ' ' || c == '\'').unwrap();
    match val {
        Some(v) => format!("{}{key}{v}{}", &cmd[..at], &cmd[end..]),
        None => format!("{}{}", &cmd[..at - 1], &cmd[end..]),
    }
}

/// Boot with the current base_cmd and expect init to refuse (power off before "ready"); the VM must stop by itself.
fn refused(t: &mut T, extra: &str) -> Res<()> {
    t.quiet = true;
    let booted = t.boot_vm(extra).is_ok();
    t.quiet = false;
    if booted {
        return Err(t.fail("init booted although it had to refuse"));
    }
    for _ in 0..50 {
        if t.qemu.as_mut().unwrap().try_wait()?.is_some() {
            t.qemu = None;
            return Ok(());
        }
        sleep(Duration::from_millis(200));
    }
    Err(t.fail("init did not power off"))
}

/// Anti-rollback (nos.epoch= on the signed cmdline vs /var/lib/nos/epoch). Run on the persisted disk, after the data boots.
fn epoch_boots(t: &mut T) -> Res<()> {
    let good = t.base_cmd.clone();
    let n: u64 = good.split("nos.epoch=").nth(1).and_then(|x| x.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()).ok_or("no nos.epoch= in cmdline.cfg")?;
    println!("== boot: epoch raised to {}", n + 1);
    t.base_cmd = cmd_tok(&good, "nos.epoch=", Some(&(n + 1).to_string()));
    t.boot_vm("")?;
    if !t.serial().contains(&format!("nos-init: epoch {} (stored {n})", n + 1)) {
        return Err(t.fail("init did not report the raised epoch"));
    }
    pass("a higher epoch boots (and is stored)");
    t.poweroff()?;
    println!("== boot: epoch back to {n}");
    t.base_cmd = good.clone();
    refused(t, "")?;
    if !t.serial().contains(&format!("nos-init: epoch {n} < {}, refusing", n + 1)) || t.serial().contains("nos-init: ready") {
        return Err(t.fail("an older epoch was not refused"));
    }
    pass("an older release (lower epoch) is refused: init powers off");
    println!("== boot: no nos.epoch= on the cmdline");
    t.base_cmd = cmd_tok(&good, "nos.epoch=", None);
    refused(t, "")?;
    if !t.serial().contains("nos-init: epoch: no valid nos.epoch=") {
        return Err(t.fail("a cmdline without nos.epoch= was not refused"));
    }
    pass("a missing nos.epoch= is refused");
    println!("== boot: no nos.data= on the cmdline");
    t.base_cmd = cmd_tok(&good, "nos.data=", None);
    t.boot_vm("")?;
    let s = t.serial();
    if !s.contains("nos-init: epoch not enforced") || s.contains("nos-init: data partition") {
        return Err(t.fail("a cmdline without nos.data= did not boot unchecked"));
    }
    pass("no nos.data=: boots without persistence, \"epoch not enforced\"");
    t.poweroff()?;
    t.base_cmd = good;
    Ok(())
}

/// A second disk carries a partition named nos-data (old init mounted the first such name it found). Boot with it attached: init must still take
/// ours (vda3, the PARTUUID of the signed cmdline); then point nos.data= at the hostile disk's PARTUUID (a signed edit): not on the root's disk, so
/// nothing may be mounted on /var/lib/nos.
fn data_boots(t: &mut T) -> Res<()> {
    const HOSTILE: &str = "deadbeef-0000-4000-8000-000000000001";
    let img = t.dir.join("hostile.img");
    fs::File::create(&img)?.set_len(64 << 20)?;
    run(Command::new("sgdisk").args(["-o", "-n", "1:2048:+32M", "-t", "1:8300", "-c", "1:nos-data", "-u", &format!("1:{HOSTILE}")]).arg(&img))?;
    run(Command::new("mke2fs").args(["-q", "-t", "ext4", "-E", "offset=1048576", "-L", "hostile"]).arg(&img).arg("32M"))?;
    t.hostile = Some(img);
    println!("== boot: a second disk with a partition named nos-data");
    t.boot_vm("")?;
    let s = t.serial();
    if !s.contains("nos-init: data partition vda3") || !s.contains("nos-init: mount /var/lib/nos ext4 rw,") {
        return Err(t.fail("init did not mount its own data partition (vda3) with a hostile nos-data present"));
    }
    pass("a second disk's partition named nos-data is ignored: the data partition is the signed cmdline's PARTUUID");
    t.poweroff()?;
    println!("== boot: nos.data= names a partition of the other disk");
    let good = t.base_cmd.clone();
    let at = good.find("nos.data=PARTUUID=").ok_or("no nos.data= in cmdline.cfg")? + 18;
    t.base_cmd = format!("{}{HOSTILE}{}", &good[..at], &good[at + 36..]); // a signed edit of the value itself
    refused(t, "")?;
    t.base_cmd = good;
    let s = t.serial();
    if !s.contains("nos-init: no data partition (PARTUUID=") || !s.contains("nos-init: epoch: the data partition named by nos.data= is not mounted, refusing") || s.contains("mount /var/lib/nos") || s.contains("data partition vd") {
        return Err(t.fail("init mounted a data partition that is not on the root's disk (or did not refuse to boot)"));
    }
    pass("a data partition on another disk than the root is refused: nothing mounted, and init powers off (the epoch cannot be checked)");
    t.hostile = None;
    Ok(())
}

/// The NOS image has no shell and no root ssh: everything is driven through the `nos` shell (serial, then ssh as a NOS user) and judged by what init and
/// the daemons print on the console. Two boots on the same disk: configure and save; then the saved configuration comes back by itself.
fn nos_boots(t: &mut T, m: &Manifest) -> Res<()> {
    t.nic2 = true; // eth1 (10.0.3.15) in a VRF carries nos-sshd and nos-restd
    println!("== boot 1: NOS image: serial login, configuration, ssh and REST as a NOS user");
    t.boot_vm("")?;
    pass("GRUB -> kernel -> init -> login program on ttyS0");
    if !t.waitfor(|l| l.contains("login:"), 10) {
        return Err(t.fail("nos did not present a login prompt on the serial console"));
    }
    pass("serial console runs `nos` as the login program (no shell)");
    if !t.serial().contains(&format!("nos-init: sysctl: {} set", SYSCTLS + m.sysctls.len())) {
        return Err(t.fail("init did not report its sysctls")); // init has no other output channel
    }
    pass("init set all its sysctls");
    let s = t.serial();
    if !(s.contains("nos-init: mount / ext4 ro,") && s.contains("nos-init: mount /var/lib/nos ext4 rw,") && s.lines().any(|l| l.contains("mount /var/lib/nos") && l.contains("noexec") && l.contains("nosuid"))) {
        return Err(t.fail("unexpected mounts"));
    }
    pass("root is read-only ext4 (dm-verity); /var/lib/nos is a persistent ext4 mounted noexec,nosuid");
    if !t.waitfor(|l| l.contains("config IPC server listening") && l.contains("nos_interface::reconcile") && l.contains("connected to nos-configd diff stream"), 60) {
        return Err(t.fail("NOS daemons did not come up"));
    }
    pass("nos-watchdogd runs under init and supervises the NOS daemons");
    // login (one connection, so the shell's cursor query gets answered) and configure: the listeners live in a VRF, so eth1 goes into routing table rt1
    let cmds = nos_config("10.0.3.15");
    t.serial_drive(&cmds)?;
    if !t.waitfor(|l| l.contains("transaction 's1' committed"), 20) {
        return Err(t.fail("could not commit the configuration over the serial console"));
    }
    pass("serial login as admin reaches the nos shell; interface, ssh-server and rest-api committed");
    if !t.waitfor(|l| l.contains("ssh listening") && l.contains("rest api listening"), 60) {
        return Err(t.fail("nos-sshd / nos-restd did not start listening"));
    }
    pass("nos-sshd and nos-restd listen in the VRF");
    // nos-sshd puts its host key in the running config only once it starts, which can be after the `save` of nos_config: save again
    t.serial_drive(&[("save".into(), 3000)])?;
    let want = expected_procs(m, !0)?;
    if t.report {
        if !t.waitfor(|l| snapshot_ok(l, &want).is_ok(), 90) {
            let why = snapshot_ok(&t.serial(), &want).unwrap_err();
            return Err(t.fail(&format!("daemons do not run as the manifest says: {why}")));
        }
        pass(&format!("all {} daemons and the shell run with the manifest's uid, gid and CapEff", want.len() - 1));
    }
    let id1 = if t.report { Some(machine_id(&t.serial()).ok_or_else(|| t.fail("/etc/machine-id is empty or absent"))?) } else { None };
    let out = t.ssh_shell("admin", "admin", "show hostname\nexit\n");
    if !out.contains("NOS interactive shell") {
        return Err(t.fail(&format!("ssh login as the NOS user admin did not reach the nos shell: {out:?}")));
    }
    pass("ssh login as the NOS user admin (password through PAM and the watchdog) lands in the nos shell");
    if t.ssh_shell("admin", "wrong", "exit\n").contains("NOS interactive shell") {
        return Err(t.fail("a wrong NOS password was accepted over ssh"));
    }
    pass("a wrong password is refused over ssh");
    let fp = |s: &str| s.lines().rev().find_map(|l| l.split("host key fingerprint=").nth(1).map(|x| x.split_whitespace().next().unwrap_or("").to_string()));
    let key1 = fp(&strip_ansi(&t.serial())).ok_or("no host key fingerprint on the console")?;
    t.poweroff()?;
    pass("VM stopped");

    println!("== boot 2: same disk: the saved configuration and the ssh host key come back");
    t.boot_vm("")?;
    if !t.waitfor(|l| l.contains("ssh listening") && l.contains("rest api listening"), 90) {
        return Err(t.fail("the saved ssh-server / rest-api configuration did not come back"));
    }
    if fp(&strip_ansi(&t.serial())).as_deref() != Some(key1.as_str()) {
        return Err(t.fail("the ssh host key changed across a reboot"));
    }
    pass("configuration saved on the data partition and the ssh host key persisted across a reboot");
    if let Some(id1) = id1 {
        if !t.waitfor(|l| machine_id(l).is_some(), 30) || machine_id(&t.serial()) != Some(id1) {
            return Err(t.fail("/etc/machine-id changed across a reboot"));
        }
        pass("/etc/machine-id is set and identical across the two boots");
    }
    if !t.ssh_shell("admin", "admin", "exit\n").contains("NOS interactive shell") {
        return Err(t.fail("ssh login failed after the reboot"));
    }
    pass("ssh login still works after the reboot");
    t.poweroff()?;
    t.nic2 = false;
    Ok(())
}

/// What `nos-nscd`'s and `nos-sshd`'s rows of init's report must say comes from NOS's own code, not from a file capability.
/// nos-sshd (uid 0) keeps CHOWN, KILL, SETGID, SETUID, NET_BIND_SERVICE, NET_RAW, SYS_CHROOT, AUDIT_WRITE (nos ssh/src/caps.rs).
const SSHD_CAPS: u64 = 0x2004_24e1;

/// (executable, the row's "uid= gid= capeff=") for every binary of the manifest that stays running.
/// `bounding`: the capabilities the host allows (all on the disk; a container's `--cap-add` set).
pub fn expected_procs(m: &Manifest, bounding: u64) -> Res<Vec<(String, String)>> {
    let mut v = vec![];
    for b in m.binaries.iter().filter(|b| !["nos-sandbox-exec", "nos-gnmid"].contains(&b.name.as_str())) { // the trampoline execs the daemon; nos-gnmid runs as nos-restd (uid 10011) only once `gnmi` is configured (ponytail: not covered by the boot test, add a `gnmi` object to its config to cover it)
        let (uid, caps) = match b.name.as_str() {
            "nos-watchdogd" => (m.entry_uid, u64::from(b.caps)),
            "nos-sshd" => (0, SSHD_CAPS),
            n => (m.uid(n)?, u64::from(b.caps)),
        };
        let gid = if m.own_group.contains(&b.name) { uid } else { m.gid };
        v.push((format!("/usr/local/bin/{}", b.name), format!("uid={uid} gid={gid} capeff={:016x}", caps & bounding)));
    }
    Ok(v)
}

/// The last complete report on the console has every expected process, and no daemon with other ids or capabilities (`nos` also
/// runs as the ssh users' own uids, so only its presence is checked).
pub fn snapshot_ok(serial: &str, want: &[(String, String)]) -> Result<(), String> {
    let whole = serial.rsplit_once("nos-init: proc end").ok_or("no process report")?.0;
    let block = whole.rsplit_once("nos-init: proc end").map_or(whole, |x| x.1);
    let rows: Vec<(&str, &str)> = block.lines().filter_map(|l| l.split_once("nos-init: proc ")?.1.trim().split_once(' ')).collect();
    let mut bad = vec![];
    for (exe, ids) in want {
        let got: Vec<&str> = rows.iter().filter(|r| r.0 == exe).map(|r| r.1).collect();
        let ok = if exe.ends_with("/nos") { got.contains(&ids.as_str()) } else { !got.is_empty() && got.iter().all(|g| g == ids) };
        if !ok {
            bad.push(format!("{exe}: want {ids}, got {got:?}"));
        }
    }
    if bad.is_empty() { Ok(()) } else { Err(bad.join("; ")) }
}

fn machine_id(serial: &str) -> Option<String> {
    let id = serial.rsplit_once("nos-init: machine-id [")?.1.split(']').next()?;
    (id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit())).then(|| id.to_string())
}

/// An entry of the image, as debugfs lists it.
struct Node {
    mode: u32,
    uid: u32,
    gid: u32,
}

/// Every entry below `/` of an ext4 image (path -> mode, uid, gid); "/." is the root itself.
fn ext4_tree(s: &Session, img: &str) -> Res<BTreeMap<String, Node>> {
    let mut all = BTreeMap::new();
    let mut dirs = vec![String::new()]; // "" is /
    while !dirs.is_empty() {
        let cmds: String = dirs.iter().map(|d| format!("ls -p {d}/\n")).collect();
        s.write_file("/tmp/ls.cmds", &cmds, "644")?;
        let out = s.out(&["/opt/nos-buildenv/sbin/debugfs", "-f", "/tmp/ls.cmds", img])?;
        let (mut next, mut cur) = (vec![], String::new());
        for line in out.lines() {
            if let Some(d) = line.strip_prefix("debugfs: ls -p ") {
                cur = d.trim_end_matches('/').to_string();
                continue;
            }
            // /inode/mode/uid/gid/name/size/
            let f: Vec<&str> = line.split('/').collect();
            if f.len() < 7 || f[5] == ".." || (f[5] == "." && !cur.is_empty()) {
                continue;
            }
            let path = format!("{cur}/{}", f[5]);
            let node = Node { mode: u32::from_str_radix(f[2], 8)?, uid: f[3].parse()?, gid: f[4].parse()? };
            if f[5] != "." && node.mode & 0o170000 == 0o040000 {
                next.push(path.clone());
            }
            all.insert(path, node);
        }
        dirs = next;
    }
    Ok(all)
}

/// The `security.capability` value of each path that has one.
fn ext4_caps(s: &Session, img: &str, paths: &[&String]) -> Res<BTreeMap<String, Vec<u8>>> {
    let cmds: String = paths.iter().map(|p| format!("ea_list {p}\n")).collect();
    s.write_file("/tmp/ea.cmds", &cmds, "644")?;
    let out = s.out(&["/opt/nos-buildenv/sbin/debugfs", "-f", "/tmp/ea.cmds", img])?;
    let (mut all, mut cur) = (BTreeMap::new(), String::new());
    for line in out.lines() {
        if let Some(p) = line.strip_prefix("debugfs: ea_list ") {
            cur = p.to_string();
        } else if let Some(v) = line.trim().strip_prefix("security.capability (") {
            let hex = v.split_once('=').ok_or("debugfs: unreadable capability")?.1;
            all.insert(cur.clone(), hex.split_whitespace().map(|b| u8::from_str_radix(b, 16)).collect::<Result<Vec<u8>, _>>()?);
        }
    }
    Ok(all)
}

/// Offline, in the built disk: every binary of the manifest has its mode, group and file capabilities, no other entry has a
/// capability, and the data partition's root is the watchdog's.
fn check_image(t: &T, m: &Manifest, dev: bool) -> Res<()> {
    ui::begin("image content against the manifest");
    for (n, name) in [(2, "system.ext4"), (3, "data.ext4")] {
        let info = Command::new("sgdisk").args(["-i", &n.to_string()]).arg(&t.disk).output()?;
        let info = String::from_utf8_lossy(&info.stdout);
        let field = |k: &str| -> Res<u64> { Ok(info.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse().ok()).ok_or(format!("sgdisk: no {k}"))?) };
        let (first, sectors) = (field("First sector: ")?, field("Partition size: ")?);
        let mut part = vec![0u8; sectors as usize * 512]; // the ext4 comes first; the system partition's verity tree follows it
        fs::File::open(&t.disk)?.read_exact_at(&mut part, first * 512)?;
        fs::write(t.dir.join(name), part)?;
    }
    let s = Session::start("nos-os-buildenv", &[(&t.dir.to_string_lossy(), "/img", true)])?;
    let tree = ext4_tree(&s, "/img/system.ext4")?;
    let real: Vec<&String> = tree.iter().filter(|(p, n)| n.mode & 0o170000 != 0o120000 && *p != "/.").map(|x| x.0).collect();
    let caps = ext4_caps(&s, "/img/system.ext4", &real)?;
    let mut bad = vec![];
    for b in &m.binaries {
        let p = format!("/usr/local/bin/{}", b.name);
        match tree.get(&p) {
            Some(n) if n.mode == 0o100000 | b.mode && n.uid == 0 && n.gid == b.gid => {}
            Some(n) => bad.push(format!("{p}: mode {:o} {}:{}, want {:04o} 0:{}", n.mode, n.uid, n.gid, b.mode, b.gid)),
            None => bad.push(format!("{p}: absent")),
        }
        let want = (b.caps != 0).then(|| disk::cap_blob(b.caps).to_vec());
        if caps.get(&p) != want.as_ref() {
            bad.push(format!("{p}: security.capability {:?}, want {want:?}", caps.get(&p)));
        }
    }
    let expected = crate::boot::cap_files(m, dev);
    for (p, c) in &expected {
        if caps.get(p) != Some(&disk::cap_blob(*c).to_vec()) {
            bad.push(format!("{p}: security.capability {:?}, want {c:#x}", caps.get(p)));
        }
    }
    for p in caps.keys() {
        if !expected.iter().any(|e| e.0 == *p) {
            bad.push(format!("{p}: a capability on a file that gets none"));
        }
    }
    let state = m.dir("/var/lib/nos")?;
    let data = ext4_tree(&s, "/img/data.ext4")?;
    let root = data.get("/.").ok_or("no root in the data partition")?;
    if (root.mode & 0o7777, root.uid, root.gid) != (state.mode, state.uid, state.gid) {
        bad.push(format!("data partition root: {:o} {}:{}", root.mode, root.uid, root.gid));
    }
    drop(s);
    for f in ["system.ext4", "data.ext4"] {
        fs::remove_file(t.dir.join(f))?;
    }
    if !bad.is_empty() {
        return Err(t.fail(&format!("the image differs from the manifest: {}", bad.join("; "))));
    }
    pass(&format!("modes, groups and file capabilities of {} binaries match the manifest; no other capability", m.binaries.len()));
    Ok(())
}

/// The daemons' tracing output colors its field names: drop the CSI sequences before matching `key=value`.
fn strip_ansi(s: &str) -> String {
    let (mut o, mut it) = (String::new(), s.chars().peekable());
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            for d in it.by_ref() {
                if d.is_ascii_alphabetic() { break; }
            }
        } else {
            o.push(c);
        }
    }
    o
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn last_snapshot_rules() {
        let want = vec![("/b/d".to_string(), "uid=1 gid=2 capeff=0".to_string()), ("/b/nos".to_string(), "uid=3 gid=2 capeff=0".to_string())];
        let good = "nos-init: proc /b/d uid=1 gid=2 capeff=0\r\nnos-init: proc /b/nos uid=3 gid=2 capeff=0\nnos-init: proc /b/nos uid=9 gid=2 capeff=0\nnos-init: proc end\n";
        assert_eq!(snapshot_ok(good, &want), Ok(()));
        assert!(snapshot_ok("nos-init: proc /b/d uid=1 gid=2 capeff=0\n", &want).is_err(), "no complete report");
        let bad = format!("{good}nos-init: proc /b/d uid=0 gid=2 capeff=0\nnos-init: proc /b/nos uid=3 gid=2 capeff=0\nnos-init: proc end\n");
        assert!(snapshot_ok(&bad, &want).is_err(), "only the last report counts");
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(machine_id(&format!("nos-init: machine-id [{id}]\n")).as_deref(), Some(id));
        assert_eq!(machine_id("nos-init: machine-id []"), None);
    }
}

/// Host test of init's GPT parser (`init/init.c`, `gpt_find`): the file is compiled with host gcc as `-DGPT_TEST -Dmain=init_main` (a test-only `main`
/// reads a crafted disk image) and fed valid and malformed tables. Run by `cargo test`; a missing gcc fails the test.
#[cfg(test)]
mod gpt_tests {
    use super::*;

    const UUID: &str = "6e6f7300-0000-4000-8000-000000000003";
    /// UUID in GPT on-disk form: the first three groups little-endian, the rest as written.
    const GUID: [u8; 16] = [0x00, 0x73, 0x6f, 0x6e, 0x00, 0x00, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];

    /// A disk image: header at LBA 1 (`sig`, entry array at `lba`, `n` entries of `sz` bytes), `guid` in entry index `at`.
    fn disk(ss: usize, sig: &[u8; 8], lba: u64, n: u32, sz: u32, at: usize, guid: [u8; 16]) -> Vec<u8> {
        let mut d = vec![0u8; 40 * ss.max(4096) + (n as usize).min(2048) * sz as usize];
        d[ss..ss + 8].copy_from_slice(sig);
        d[ss + 72..ss + 80].copy_from_slice(&lba.to_le_bytes());
        d[ss + 80..ss + 84].copy_from_slice(&n.to_le_bytes());
        d[ss + 84..ss + 88].copy_from_slice(&sz.to_le_bytes());
        let off = lba as usize * ss + at * sz as usize + 16;
        if lba > 0 && lba < 40 && off + 16 <= d.len() {
            d[off..off + 16].copy_from_slice(&guid);
        }
        d
    }

    #[test]
    fn init_gpt_parser() {
        let dir = std::env::temp_dir().join(format!("nos-gpt-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("gpt");
        let c = Command::new("gcc").args(["-std=gnu11", "-DGPT_TEST", "-Dmain=init_main", "-w", "-o"]).arg(&exe).arg("init/init.c").output()
            .expect("host gcc is required for this test (it compiles init/init.c with -DGPT_TEST)");
        assert!(c.status.success(), "gcc failed:\n{}", String::from_utf8_lossy(&c.stderr));
        let find = |img: Vec<u8>, ss: usize| -> String {
            let f = dir.join("img");
            fs::write(&f, img).unwrap();
            let o = Command::new(&exe).arg(&f).arg(ss.to_string()).arg(UUID).output().unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let efi = b"EFI PART";
        let other = [0xaau8; 16];
        for ss in [512, 4096] {
            // mixed-endian GUID found at entry index 2 -> partition 3; entry sizes 128 and a larger multiple of 8
            assert_eq!(find(disk(ss, efi, 2, 128, 128, 2, GUID), ss), "3", "valid, sector {ss}");
            assert_eq!(find(disk(ss, efi, 2, 4, 256, 2, GUID), ss), "3", "entry size 256, sector {ss}");
            assert_eq!(find(disk(ss, efi, 2, 128, 128, 2, other), ss), "0", "PARTUUID absent, sector {ss}");
            let mut be = GUID;
            be[..4].reverse(); // big-endian first group: not the on-disk form, must not match
            assert_eq!(find(disk(ss, efi, 2, 128, 128, 2, be), ss), "0", "unswapped GUID, sector {ss}");
            assert_eq!(find(disk(ss, b"EFI PARX", 2, 128, 128, 2, GUID), ss), "0", "bad signature, sector {ss}");
            assert_eq!(find(disk(ss, efi, 2, 4, 120, 2, GUID), ss), "0", "entry size < 128, sector {ss}");
            assert_eq!(find(disk(ss, efi, 2, 4, 130, 2, GUID), ss), "0", "entry size not a multiple of 8, sector {ss}");
            assert_eq!(find(disk(ss, efi, 2, 0, 128, 0, GUID), ss), "0", "zero entries, sector {ss}");
            assert_eq!(find(disk(ss, efi, 2, 1025, 128, 2, GUID), ss), "0", "entry array of 128 KiB + 128 bytes, sector {ss}");
            assert_eq!(find(disk(ss, efi, 0, 4, 128, 2, GUID), ss), "0", "entry LBA 0, sector {ss}");
            assert_eq!(find(disk(ss, efi, 1 << 40, 4, 128, 2, GUID), ss), "0", "entry LBA 2^40, sector {ss}");
        }
        // the header sits at LBA 1 of the stated sector size: a 512-byte table read as 4096-byte sectors is not found
        assert_eq!(find(disk(512, efi, 2, 128, 128, 2, GUID), 4096), "0", "sector size mismatch");
        let _ = fs::remove_dir_all(&dir);
    }
}
