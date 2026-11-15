//! Host-side boot test (was tools/boot-test.sh): throwaway ESP disk -> OVMF -> GRUB -> kernel -> init; serial login; ssh by key and password.
//! Two boots: (1) no network config: ssh must NOT be reachable; (2) nos.ip= on the cmdline: ssh works.
//! Needs gpg (the disk build signs), qemu-system-x86_64, OVMF, mtools, dosfstools, sgdisk, KVM, ssh, ssh-keygen, mkpasswd, docker (builds a test rootfs with throwaway credentials).
use crate::{sbom::Res, ui};
use std::{
    fs,
    io::Write,
    os::unix::{fs::FileExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::Duration,
};

const OVMF: &str = "/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd"; // Secure Boot capable build; the keys are enrolled per boot
const VARS: &str = "/usr/share/edk2/ovmf/OVMF_VARS.fd";
type E = Box<dyn std::error::Error>;

struct T {
    quiet: bool, // an expected failure: no report
    disk: PathBuf, // the GPT image (nos-build disk); copied once, it persists across the test's boots
    keys: String, // creds dir holding local/sign, the key GRUB trusts
    stale_sig: bool, // boot_vm leaves cmdline.cfg.sig as it is (invalid after the edit)
    base_cmd: String,
    nos: bool, // serial login is `nos`, not bash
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

    /// Type `lines` into the console over one connection, answering the shell's cursor-position query (ESC[6n) like a real terminal, one line per `ms[i]` ms.
    fn serial_drive(&self, lines: &[(&str, u64)]) -> Res<()> {
        let r = UnixStream::connect(self.dir.join("ser.sock"))?;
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
            w.write_all(format!("{l}\n").as_bytes())?;
            sleep(Duration::from_millis(*ms));
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = h.join();
        Ok(())
    }

    fn port2(&self) -> u32 {
        self.port.parse::<u32>().unwrap_or(2222) + 1
    }

    /// An interactive ssh login as `user` with `pw` (askpass) to the second NIC's forward: `input` is typed into the session, whatever it prints comes back.
    fn ssh_shell(&self, user: &str, pw: &str, input: &str) -> String {
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let mut c = Command::new("ssh");
        c.args(["-tt", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "PreferredAuthentications=keyboard-interactive,password", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-p", &self.port2().to_string()])
            .arg(format!("{user}@127.0.0.1")).envs([("SSH_ASKPASS", me.as_str()), ("SSH_ASKPASS_REQUIRE", "force"), ("NOS_ASKPASS_PW", pw)])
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
        let cfg = if extra.is_empty() { self.base_cmd.clone() } else { self.base_cmd.replacen("rootwait", &format!("rootwait {extra}"), 1) };
        fs::write(d.join("cmdline.cfg"), cfg + "\n")?;
        run(Command::new("mcopy").args(["-o", "-i", &off, &p("cmdline.cfg"), "::/cmdline.cfg"]))?;
        if !self.stale_sig {
            crate::sign::sign(&crate::sign::key(&self.keys)?, &d.join("cmdline.cfg"))?;
            run(Command::new("mcopy").args(["-o", "-i", &off, &p("cmdline.cfg.sig"), "::/cmdline.cfg.sig"]))?;
        }
        crate::sb::enroll(&crate::sb::keys(&crate::sign::keys(&self.keys)?)?, Path::new(VARS), &d.join("vars.fd"))?;
        let q = Command::new("qemu-system-x86_64")
            .args(["-machine", "q35,smm=on", "-global", "driver=cfi.pflash01,property=secure,value=on", "-enable-kvm", "-cpu", "host", "-m", "512", "-display", "none", "-no-reboot"])
            .args(["-drive", &format!("if=pflash,format=raw,readonly=on,file={OVMF}"), "-drive", &format!("if=pflash,format=raw,file={}", p("vars.fd"))])
            .args(["-drive", &format!("if=none,id=d0,format=raw,file={disk}"), "-device", "virtio-blk-pci,drive=d0"])
            .args(["-netdev", &format!("user,id=n0,hostfwd=tcp:127.0.0.1:{}-:22", self.port), "-device", "virtio-net-pci,netdev=n0", "-device", "virtio-rng-pci"])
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
            // no shell on the serial console: ask init over ssh when the network is up, else just kill qemu
            self.ssh(&["-o", "BatchMode=yes", "-i", &self.key()], Some("kill -USR2 1"), &[]); // the session dies with the shutdown: ignore its status
            for _ in 0..50 {
                if self.qemu.as_mut().unwrap().try_wait()?.is_some() {
                    self.qemu = None;
                    return Ok(());
                }
                sleep(Duration::from_millis(200));
            }
            self.qemu.as_mut().unwrap().kill()?; // never reached the network (boot 1): hard stop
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

/// `boot_dir` holds bzImage and grubx64.efi.
pub fn run_test(boot_dir: &str, nos: Option<&str>, keys: &str) -> Res<()> {
    let dir = std::env::temp_dir().join(format!("nos-boot-test-{}", std::process::id()));
    fs::create_dir_all(dir.join("creds"))?;
    let mut t = T {
        quiet: false,
        disk: PathBuf::new(),
        keys: keys.into(),
        stale_sig: false,
        base_cmd: String::new(),
        port: std::env::var("SSHPORT").unwrap_or_else(|_| "2222".into()),
        qemu: None,
        nos: nos.is_some(),
        nic2: false,
        dir,
    };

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
    crate::disk::build(&o.to_string_lossy(), &c.to_string_lossy(), nos, keys, None)?;
    t.disk = o.join("disk/nos.img");

    let only_ssh = std::env::var_os("BOOT_TEST_ONLY_SSH").is_some(); // development: skip boots 1-3 (needs --nos)
    let mut hostkey = String::new();
    if !only_ssh {
    println!("== boot 1: default cmdline (no network config)");
    t.boot_vm("")?;
    pass("GRUB -> kernel -> init -> login program on ttyS0");
    if nos.is_none() {
        t.serial_send("echo SERIAL-$((6*7))\n")?;
        if !t.waitfor(|l| l.lines().any(|x| x.starts_with("SERIAL-42")), 10) {
            return Err(t.fail("serial command did not run"));
        }
        pass("serial login runs commands");
    } else if !t.waitfor(|l| l.contains("login:"), 10) {
        return Err(t.fail("nos did not present a login prompt on the serial console"));
    } else {
        pass("serial console runs `nos` as the login program (no shell)");
        // first boot: nos-configd seeds admin/admin; the login goes through the watchdog (needs the daemons up)
        if !t.waitfor(|l| l.contains("config IPC server listening") && l.contains("connected to nos-configd diff stream"), 60) {
            return Err(t.fail("NOS daemons did not come up"));
        }
        t.serial_send("admin\n")?;
        sleep(Duration::from_millis(500));
        t.serial_send("admin\n")?;
        if !t.waitfor(|l| l.contains("login accepted") && l.contains("NOS interactive shell"), 20) {
            return Err(t.fail("admin/admin did not reach the nos shell"));
        }
        pass("serial login as admin reaches the nos shell (a real terminal answers its cursor query)");
    }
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
        let (ok, k) = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("echo persisted > /var/lib/nos/marker && read -r h < /var/lib/nos/ssh/ssh_host_ed25519_key.pub && echo $h"), &[]);
        if !ok || k.is_empty() {
            return Err(t.fail("cannot write to /var/lib/nos or no ssh host key there"));
        }
        hostkey = k;
    }
    if nos.is_some() {
        // the daemons log to the console: wait for nos-configd to listen and the other daemons to connect to its diff stream
        if !t.waitfor(|l| l.contains("config IPC server listening") && l.contains("nos_interface::reconcile") && l.contains("connected to nos-configd diff stream"), 60) {
            return Err(t.fail("NOS daemons did not come up (configd not listening / daemons not connected on the console)"));
        }
        pass("nos-watchdogd runs under init and supervises the NOS daemons (configd up, interfaced/lacpd/lldpd connected)");
        // per-role uids (watchdog --child-gid): interfaced 10007, lacpd 10008; file capabilities give interfaced NET_ADMIN|NET_RAW (0x3000), lacpd NET_RAW (0x2000), the watchdog (uid 100) setuid/setgid/chown/kill (0xe1)
        // bash builtins only: the image has no grep or ps
        let (_, procs) = { let mut o = (false, String::new()); for _ in 0..20 { o = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("for d in /proc/[0-9]*; do read -r n < $d/comm; case $n in nos-*) s=; while read -r k v; do case $k in Uid:|CapEff:) set -- $v; s=\"$s $k $*\";; esac; done < $d/status; echo PROC-$n-$s;; esac; done"), &[]); if o.0 { break; } sleep(Duration::from_secs(1)); } o };
        let ok = |l: &str, name: &str, uid: u32, caps: &str| l.lines().any(|x| x.contains(&format!("PROC-{name}-")) && x.contains(&format!("Uid: {uid} {uid} {uid} {uid}")) && x.contains(&format!("CapEff: {caps}")));
        let l = procs.as_str();
        if !(ok(l, "nos-interfaced", 10007, "0000000000003000") && ok(l, "nos-lacpd", 10008, "0000000000002000") && ok(l, "nos-watchdogd", 100, "00000000000000e1")) {
            return Err(t.fail("NOS daemons are not running as their role uids with the expected file capabilities"));
        }
        pass("NOS daemons run as their own role uids; interfaced has NET_ADMIN+NET_RAW, lacpd NET_RAW only; the watchdog (uid 100) only setuid/setgid/chown/kill");
    }
    if t.pw("testpw") != "PW-42" {
        return Err(t.fail("ssh password login failed"));
    }
    pass("ssh password login");
    if t.pw("wrong") == "PW-42" {
        return Err(t.fail("wrong password accepted"));
    }
    pass("wrong password rejected");
    if t.ssh(&["-o", "BatchMode=yes", "-i", &t.key(), "-W", "127.0.0.1:22"], None, &[]).0 {
        return Err(t.fail("tcp forwarding allowed"));
    }
    pass("tcp forwarding refused by sshd config");
    t.poweroff()?;
    pass("poweroff stops the VM");
    }
    {
        if !only_ssh {
        println!("== boot 3: same disk, data must have persisted");
        t.boot_vm("nos.ip=10.0.2.15/24")?;
        let mut got = (false, String::new());
        for _ in 0..60 {
            got = t.ssh(&["-o", "BatchMode=yes", "-i", &t.key()], Some("read -r m < /var/lib/nos/marker; read -r h < /var/lib/nos/ssh/ssh_host_ed25519_key.pub; echo $m $h"), &[]);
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
        if nos.is_some() {
            println!("== boot 3b: a NOS user logs in over ssh (nos-sshd, pam_nos.so, nscd): password checked by the watchdog, `nos` as the shell");
            t.nic2 = true;
            t.boot_vm("nos.ip=10.0.2.15/24")?;
            if !t.waitfor(|l| l.contains("config IPC server listening") && l.contains("connected to nos-configd diff stream"), 60) {
                return Err(t.fail("NOS daemons did not come up"));
            }
            // login (one connection, so the shell's cursor query gets answered) and configure: the ssh listener lives in a VRF, so eth1 goes into routing table rt1 and the server is pinned to its address
            let mut cmds = vec![("admin", 800), ("admin", 3000)];
            cmds.extend(["configure s1", "edit interface eth1", "set address 10.0.3.15/24", "set routing-table rt1", "top", "edit routing-table rt1", "set ssh-server port 22", "set ssh-server address 10.0.3.15", "top", "commit"].map(|c| (c, 1200)));
            t.serial_drive(&cmds)?;
            if !t.waitfor(|l| l.contains("transaction 's1' committed"), 20) {
                return Err(t.fail("could not commit the ssh-server configuration over the serial console"));
            }
            if !t.waitfor(|l| l.contains("ssh listening"), 60) {
                return Err(t.fail("nos-sshd did not start listening"));
            }
            let out = t.ssh_shell("admin", "admin", "show hostname\nexit\n");
            if !out.contains("NOS interactive shell") {
                return Err(t.fail(&format!("ssh login as the NOS user admin did not reach the nos shell: {out:?}")));
            }
            pass("ssh login as the NOS user admin (password through PAM and the watchdog) lands in the nos shell");
            if t.ssh_shell("admin", "wrong", "exit\n").contains("NOS interactive shell") {
                return Err(t.fail("a wrong NOS password was accepted over ssh"));
            }
            pass("a wrong password is refused over ssh");
            t.poweroff()?;
            pass("poweroff stops the VM");
            t.nic2 = false;
        }
        if only_ssh {
            return Ok(());
        }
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
        crate::disk::build(&o.to_string_lossy(), &c.to_string_lossy(), nos, keys, Some("usr/bin/ssh-keygen"))?;
        let _ = fs::remove_file(t.dir.join("disk.img"));
        t.boot_vm("")?;
        if !t.waitfor(|l| l.contains("nos-init: exec /usr/bin/ssh-keygen: Permission denied"), 20) {
            return Err(t.fail("an executable without a signature was not refused by IMA"));
        }
        pass("an executable without an IMA signature is refused (Permission denied)");
    }
    println!("boot-test: OK");
    Ok(())
}
