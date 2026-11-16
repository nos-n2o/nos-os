//! `nos-build disk`: the installable GPT disk image. Partitions: ESP (GRUB + kernel), a read-only ext4 root covered by a dm-verity hash tree
//! (root hash on the kernel command line: the kernel mounts it itself, no initramfs), and a persistent ext4 data partition (/var/lib/nos,
//! mounted noexec). GRUB only loads the kernel and cmdline.cfg (which carries the root hash) if they are signed with the embedded key,
//! so every executable and library in the root is covered by that one signature.
use crate::{boot, sbom::Res, ui};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, os::unix::fs::FileExt, path::Path, process::Command};

const BLK: usize = 4096;
const SBIN_MKE2FS: &str = "/opt/nos-buildenv/sbin/mke2fs";
const SBIN_DEBUGFS: &str = "/opt/nos-buildenv/sbin/debugfs";
const SBIN_E2FSCK: &str = "/opt/nos-buildenv/sbin/e2fsck";
// verity salt: fixed so the image is reproducible (a salt is not secret)
const SALT: &str = "6e6f732d6f732d7665726974792d73616c742d76310000000000000000000000";
const GUID: &str = "6e6f7300-0000-4000-8000-0000000000"; // + two hex digits: disk 00, ESP 01, system 02, data 03
const ESP_MB: u64 = 64;
const DATA_MB: u64 = 64;
const MB: u64 = 1 << 20;

/// File capabilities carried by the ext4 root (what the NOS Dockerfile's setcap lines grant); what the NOS Dockerfile's setcap lines grant.
const CHOWN: u32 = 1 << 0;
const KILL: u32 = 1 << 5;
const SETGID: u32 = 1 << 6;
const SETUID: u32 = 1 << 7;
const NET_BIND: u32 = 1 << 10;
const NET_ADMIN: u32 = 1 << 12;
const NET_RAW: u32 = 1 << 13;
const CAPS: &[(&str, u32)] = &[
    ("nos-ribd", NET_ADMIN | NET_RAW), ("nos-interfaced", NET_ADMIN | NET_RAW), ("nos-bgpd", NET_RAW | NET_BIND), ("nos-ospfd", NET_RAW),
    ("nos-ospfv3d", NET_RAW), ("nos-lacpd", NET_RAW), ("nos-lldpd", NET_RAW), ("nos-fdbd", NET_ADMIN), ("nos-restd", NET_RAW),
    ("nos-watchdogd", SETUID | SETGID | CHOWN | KILL), // per-role uids (--child-gid): what the NOS Dockerfile grants it
];

/// dm-verity hash tree (format v1, sha256, salt prepended, 4 KiB blocks), top level first as the kernel expects. Returns (tree, root hash).
fn verity(data: &[u8], salt: &[u8]) -> (Vec<u8>, [u8; 32]) {
    assert!(data.len() % BLK == 0);
    let hash = |b: &[u8]| -> [u8; 32] { Sha256::new().chain_update(salt).chain_update(b).finalize().into() };
    let mut levels: Vec<Vec<u8>> = vec![];
    let mut cur: Vec<u8> = data.to_vec();
    loop {
        let mut lvl: Vec<u8> = cur.chunks(BLK).flat_map(hash).collect(); // 32 bytes per block, 128 per hash block
        lvl.resize(lvl.len().div_ceil(BLK) * BLK, 0);
        let last = lvl.len() == BLK;
        levels.push(lvl.clone());
        if last {
            let root = hash(&lvl);
            levels.reverse();
            return (levels.concat(), root);
        }
        cur = lvl;
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn run(c: &mut Command) -> Res<()> {
    let o = c.env("SOURCE_DATE_EPOCH", "1700000000").output()?; // mtools and mkfs.fat stamp directories with the current time otherwise
    if o.status.success() { Ok(()) } else { Err(format!("{:?}: {}", c.get_program(), String::from_utf8_lossy(&o.stderr)).into()) }
}

/// out: where the kernel and GRUB are (<out>/boot) and the image goes (<out>/disk/nos.img).
/// `unsigned`: test hook, a path (relative, no leading /) left without an IMA signature.
/// `keys`: the creds dir whose local/sign key GRUB was built with (nos-build boot); `creds`: ssh keys and root hash for the rootfs.
pub fn build(out: &str, creds: &str, nos: Option<&str>, keys: &str, unsigned: Option<&str>, release: bool) -> Res<()> {
    let boot_dir = Path::new(out).join("boot");
    for f in ["bzImage", "grubx64.efi"] {
        if !boot_dir.join(f).exists() {
            return Err(format!("{}: run nos-build boot first", boot_dir.join(f).display()).into());
        }
    }
    let dir = Path::new(out).join("disk");
    fs::create_dir_all(&dir)?;
    let (s, epoch, l) = boot::stage(&dir.to_string_lossy(), creds, nos, keys, release)?;

    ui::begin("disk: root tree");
    let root = "/build/root";
    s.run(&["rm", "-rf", root])?;
    s.run(&["mkdir", "-p", root])?;
    for line in &l {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "dir" => s.run(&["install", "-d", "-m", f[2], "-o", f[3], "-g", f[4], &format!("{root}{}", f[1])])?,
            "file" => s.run(&["install", "-m", f[3], "-o", f[4], "-g", f[5], f[2], &format!("{root}{}", f[1])])?,
            "slink" => s.run(&["ln", "-s", f[2], &format!("{root}{}", f[1])])?,
            _ => {} // device nodes: devtmpfs provides them
        }
    }
    s.run(&["find", root, "-exec", "touch", "-h", "-d", &format!("@{epoch}"), "{}", "+"])?;

    ui::begin("disk: ext4 root + data");
    let used: u64 = s.out(&["du", "-sb", root])?.split_whitespace().next().unwrap_or("0").parse()?;
    let size = (used * 13 / 10 + 16 * MB).div_ceil(BLK as u64) * BLK as u64; // ext4 overhead and inodes
    let sys = "/build/system.ext4";
    let uuid = |n: u8| format!("{GUID}{n:02x}");
    let mk = |args: &[&str]| -> Res<()> { s.run_env(args, &[("E2FSPROGS_FAKE_TIME", &epoch)]) };
    s.run(&["truncate", "-s", &size.to_string(), sys])?;
    // read-only root: no journal; fixed uuid and hash seed so the bytes are reproducible
    mk(&[SBIN_MKE2FS, "-q", "-t", "ext4", "-b", "4096", "-L", "nos-system", "-U", &uuid(0x12), "-m", "0", "-O", "^has_journal,^resize_inode",
        "-E", &format!("root_owner=0:0,hash_seed={},lazy_itable_init=0", uuid(0x12)), "-d", root, sys])?;
    // xattrs, set offline with debugfs: file capabilities (NOS daemons) and, on every executable and shared object, the IMA signature
    let mut cmds = String::new();
    if nos.is_some() {
        for (i, (name, caps)) in CAPS.iter().enumerate() {
            let mut v = vec![0x01, 0, 0, 0x02]; // VFS_CAP_REVISION_2 | EFFECTIVE; permitted (low), inheritable, permitted/inheritable (high)
            v.extend(caps.to_le_bytes());
            v.extend([0u8; 12]);
            let blob = format!("/build/cap{i}");
            s.write_bytes(&blob, &v, "644")?;
            cmds += &format!("ea_set -f {blob} /usr/local/bin/{name} security.capability\n");
        }
    }
    ui::begin("disk: IMA signatures");
    let keyhome = crate::sign::keys(keys, release)?;
    let tmp = dir.join("ima-tmp");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let files = s.out(&["find", root, "-type", "f", "-perm", "/111", "-printf", "%P\\n"])?; // all executables and libraries (every .so ships 0755)
    let mut nsigned = 0;
    for (i, rel) in files.lines().enumerate() {
        if unsigned == Some(rel) {
            continue; // boot-test only: one binary left unsigned, IMA must refuse to run it
        }
        let local = tmp.join(i.to_string());
        s.fetch_file(&format!("{root}/{rel}"), &local)?;
        let blob = format!("/build/ima{i}");
        s.write_bytes(&blob, &crate::sign::ima_sig(&keyhome, &local)?, "644")?;
        cmds += &format!("ea_set -f {blob} /{rel} security.ima\n");
        nsigned += 1;
        fs::remove_file(&local)?;
    }
    let _ = fs::remove_dir_all(&tmp);
    ui::note(&format!("{nsigned} files signed"));
    s.write_file("/build/debugfs.cmds", &cmds, "644")?;
    mk(&[SBIN_DEBUGFS, "-w", "-f", "/build/debugfs.cmds", sys])?;
    let data = "/build/data.ext4";
    s.run(&["truncate", "-s", &(DATA_MB * MB).to_string(), data])?;
    let owner = if nos.is_some() { "100:100" } else { "0:0" }; // the nos user owns /var/lib/nos
    mk(&[SBIN_MKE2FS, "-q", "-t", "ext4", "-b", "4096", "-L", "nos-data", "-U", &uuid(0x13), "-m", "1",
        "-E", &format!("root_owner={owner},hash_seed={},lazy_itable_init=0,lazy_journal_init=0", uuid(0x13)), data])?;
    s.run(&[SBIN_E2FSCK, "-fn", sys])?;
    s.fetch_file(sys, &dir.join("system.ext4"))?;
    s.fetch_file(data, &dir.join("data.ext4"))?;

    ui::begin("disk: dm-verity");
    let sysimg = fs::read(dir.join("system.ext4"))?;
    let salt: Vec<u8> = (0..SALT.len() / 2).map(|i| u8::from_str_radix(&SALT[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>()?;
    let (tree, roothash) = verity(&sysimg, &salt);
    let nblocks = sysimg.len() / BLK;
    let sys_part = [sysimg.as_slice(), tree.as_slice()].concat();
    let rh = hex(&roothash);
    let (esp_u, sys_u) = (uuid(0x01), uuid(0x02));
    let table = format!("system,,,ro,0 {} verity 1 PARTUUID={sys_u} PARTUUID={sys_u} {BLK} {BLK} {nblocks} {nblocks} sha256 {rh} {SALT}", sysimg.len() / 512);
    let data_u = uuid(0x03); // the data partition's PARTUUID (sgdisk below): init mounts exactly this one, from the signed cmdline
    let epoch_n = resolve_epoch(Path::new("image/epoch"), release.then(|| Path::new(keys).join("local/epoch")).as_deref())?;
    let cmdline = format!("set extra='root=/dev/dm-0 ro rootfstype=ext4 rootwait ima_appraise=enforce dm-mod.waitfor=PARTUUID={sys_u} nos.data=PARTUUID={data_u} nos.epoch={epoch_n}'\nset dmarg='dm-mod.create={table}'\n");

    ui::begin("disk: ESP and GPT");
    let esp = dir.join("esp.img");
    let stage = dir.join("esp");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage)?;
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(epoch.parse()?);
    for (from, to) in [(boot_dir.join("bzImage"), "bzImage"), (boot_dir.join("grubx64.efi"), "BOOTX64.EFI")] {
        fs::copy(from, stage.join(to))?;
    }
    fs::write(stage.join("cmdline.cfg"), &cmdline)?;
    let key = keyhome.clone();
    let sbdir = crate::sb::keys(&keyhome, release)?;
    // Firmware checks GRUB, and (GRUB 2.12 starts the kernel stub with LoadImage) the kernel, against the enrolled db. GRUB has no shim
    // (mkimage --disable-shim-lock); its own gpg check on the kernel and cmdline.cfg (below) stays on top, and covers cmdline.cfg, which firmware does not.
    for f in ["bzImage", "BOOTX64.EFI"] {
        crate::sb::sign(&sbdir, &stage.join(f))?;
    }
    for f in ["bzImage", "cmdline.cfg"] {
        crate::sign::sign(&key, &stage.join(f))?; // GRUB enforces these (boot/grub.cfg); the root hash is only as trusted as cmdline.cfg
    }
    for f in ["bzImage", "bzImage.sig", "BOOTX64.EFI", "cmdline.cfg", "cmdline.cfg.sig"] {
        fs::File::options().write(true).open(stage.join(f))?.set_modified(t)?; // FAT timestamps from the files
    }
    let _ = fs::remove_file(&esp);
    fs::File::create(&esp)?.set_len(ESP_MB * MB)?;
    run(Command::new("mkfs.fat").args(["-F", "32", "-n", "NOSESP", "-i", "4e4f5301", "--invariant"]).arg(&esp))?;
    let p = |x: &Path| x.to_string_lossy().into_owned();
    run(Command::new("mmd").args(["-i", &p(&esp), "::/EFI", "::/EFI/BOOT"]))?;
    run(Command::new("mcopy").args(["-m", "-i", &p(&esp)]).arg(stage.join("BOOTX64.EFI")).arg("::/EFI/BOOT/BOOTX64.EFI"))?;
    run(Command::new("mcopy").args(["-m", "-i", &p(&esp)]).args(["bzImage", "bzImage.sig", "cmdline.cfg", "cmdline.cfg.sig"].map(|f| stage.join(f))).arg("::/"))?;

    // layout in 512-byte sectors, 1 MiB aligned
    let sec = |bytes: u64| bytes.div_ceil(MB) * MB / 512;
    let (esp_s, sys_s, data_s) = (2048u64, 2048 + sec(ESP_MB * MB), 0);
    let data_s = data_s + sys_s + sec(sys_part.len() as u64);
    let total = (data_s + sec(DATA_MB * MB)) * 512 + MB; // + backup GPT
    let img = dir.join("nos.img");
    let _ = fs::remove_file(&img);
    fs::File::create(&img)?.set_len(total)?;
    run(Command::new("sgdisk").args(["-o", "-a", "1", "-U", &uuid(0)])
        .args(["-n", &format!("1:{esp_s}:+{}M", ESP_MB), "-t", "1:ef00", "-c", "1:nos-esp", "-u", &format!("1:{esp_u}")])
        .args(["-n", &format!("2:{sys_s}:+{}", sec(sys_part.len() as u64) - 1), "-t", "2:8300", "-c", "2:nos-system", "-u", &format!("2:{sys_u}")])
        .args(["-n", &format!("3:{data_s}:+{}M", DATA_MB), "-t", "3:8300", "-c", "3:nos-data", "-u", &format!("3:{}", uuid(0x03))])
        .arg(&img))?;
    let f = fs::OpenOptions::new().write(true).open(&img)?;
    f.write_all_at(&fs::read(&esp)?, esp_s * 512)?;
    f.write_all_at(&sys_part, sys_s * 512)?;
    f.write_all_at(&fs::read(dir.join("data.ext4"))?, data_s * 512)?;
    f.sync_all()?;
    for tmp in ["esp.img", "system.ext4", "data.ext4"] {
        let _ = fs::remove_file(dir.join(tmp));
    }
    let _ = fs::remove_dir_all(&stage);
    let line = format!("{}  nos.img\n{rh}  verity-root-hash\n", sbom_sha(&img)?);
    fs::File::create(dir.join("SHA256SUMS"))?.write_all(line.as_bytes())?;
    ui::end();
    print!("{line}");
    Ok(())
}

/// The anti-rollback epoch (nos.epoch= on the signed cmdline; init refuses a lower one than it has stored). `file` is the committed `image/epoch`,
/// bumped by hand per security release. Dev (`record` None): the file as it is, never touched. Release: `record` (<creds>/local/epoch) holds the last
/// epoch released with these keys; lower than it is refused (a downgrade), equal is a rebuild (reproducible), higher is used and recorded.
fn resolve_epoch(file: &Path, record: Option<&Path>) -> Res<u64> {
    let n: u64 = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?.trim().parse().map_err(|_| format!("{}: not an integer", file.display()))?;
    let Some(rec) = record else { return Ok(n) };
    if let Ok(t) = fs::read_to_string(rec) {
        let last: u64 = t.trim().parse().map_err(|_| format!("{}: not an integer", rec.display()))?;
        if n < last {
            return Err(format!("--release: {} is {n}, below the last released epoch {last} ({}): a downgrade; bump it by hand", file.display(), rec.display()).into());
        }
        if n == last {
            ui::note(&format!("epoch unchanged since the last release ({n}): bump {} if this release is security-relevant", file.display()));
            return Ok(n);
        }
    }
    fs::write(rec, format!("{n}\n"))?;
    Ok(n)
}

fn sbom_sha(p: &Path) -> Res<String> {
    crate::sbom::sha256_file(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_rules() {
        let d = std::env::temp_dir().join(format!("nos-epoch-test-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let (f, r) = (d.join("epoch"), d.join("record"));
        let _ = fs::remove_file(&r);
        fs::write(&f, "5\n").unwrap();
        assert_eq!(resolve_epoch(&f, None).unwrap(), 5);
        assert!(!r.exists(), "dev never writes the record");
        assert_eq!(resolve_epoch(&f, Some(&r)).unwrap(), 5);
        assert_eq!(fs::read_to_string(&r).unwrap().trim(), "5", "first release records");
        assert_eq!(resolve_epoch(&f, Some(&r)).unwrap(), 5, "rebuild reuses");
        fs::write(&f, "6\n").unwrap();
        assert_eq!(resolve_epoch(&f, Some(&r)).unwrap(), 6);
        assert_eq!(fs::read_to_string(&r).unwrap().trim(), "6");
        fs::write(&f, "4\n").unwrap();
        assert!(resolve_epoch(&f, Some(&r)).is_err(), "downgrade refused");
        assert_eq!(resolve_epoch(&f, None).unwrap(), 4, "dev ignores the record");
        assert_eq!(fs::read_to_string(&f).unwrap().trim(), "4", "release never writes image/epoch");
        fs::write(&f, "x").unwrap();
        assert!(resolve_epoch(&f, None).is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
