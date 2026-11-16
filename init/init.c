/* nos-init: PID 1. Mounts, optional static IP from the kernel cmdline, a fixed service table, reaping,
 * power signals. No config file, no dependency graph: change the table below and rebuild. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/reboot.h>
#include <mntent.h>
#include <net/if.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LOGIN_PROG "/bin/bash" /* becomes /usr/bin/nos once NOS runs here: it authenticates itself */
#ifdef NOS
#define NOS_UID 100 /* the unprivileged `nos` user (nos-build generates /etc/passwd with it) */
#define NSCD_UID 101 /* runs /usr/sbin/nscd: NOS users for musl (see init/nscd.c) */
#endif
#define BACKOFF 1              /* seconds between respawns */

struct svc {
	const char *tty; /* give it this controlling tty (own session) */
	int oneshot;     /* run to completion before the rest */
	const char *unless; /* skip when this path exists (a persistent file the oneshot would create) */
	uid_t uid;       /* nonzero: drop to this uid/gid (no supplementary groups) before exec */
	gid_t gid;
	char *argv[8];
	pid_t pid;
	time_t exited;
};

static struct svc svcs[] = {
#ifndef NOS /* NOS images: no shell and no sshd of our own; nos-sshd (spawned by the watchdog) owns the host key and sshd */
	{ .oneshot = 1, .unless = "/var/lib/nos/ssh/ssh_host_ed25519_key", .argv = { "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-f", "/var/lib/nos/ssh/ssh_host_ed25519_key", "-N", "" } }, /* the host key is generated once, on the data partition */
	{ .argv = { "/usr/sbin/sshd", "-D", "-e" } }, /* bring-up root ssh (port 22) */
#endif
#ifdef NOS /* built with -DNOS when the image carries the NOS daemons (nos-build disk --nos) */
	{ .uid = NSCD_UID, .gid = NSCD_UID, .argv = { "/usr/sbin/nscd" } }, /* the NOS users (nos-configd writes /run/nos-users/passwd) resolvable by sshd */
	/* supervises configd, ribd, bgpd, ...; sockets in /run/nos. --child-gid: every daemon runs as its own role uid in group nos (file caps setuid/setgid/chown/kill) */
	{ .uid = NOS_UID, .gid = NOS_UID, .argv = { "/usr/local/bin/nos-watchdogd", "--child-gid", "100" } },
#endif
#ifdef NOS /* nos authenticates itself (watchdog, argon2id); unprivileged, the tty is opened before the drop */
	{ .tty = "/dev/ttyS0", .uid = NOS_UID, .gid = NOS_UID, .argv = { "/usr/local/bin/nos" } },
#else
	{ .tty = "/dev/ttyS0", .argv = { LOGIN_PROG, "-l" } },
#endif
};
#define NSVC (sizeof svcs / sizeof *svcs)

static char *envp[] = { "HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TERM=vt100",
#ifdef NOS
	"RUST_LOG=info", /* the daemons trace everything otherwise, on a 115200 baud console */
#endif
	NULL };
static sigset_t sigs, oldsigs;

static void say(const char *fmt, ...)
{
	va_list ap;
	fputs("nos-init: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static void mnt(const char *src, const char *dst, const char *fs, unsigned long fl, const char *data)
{
	mkdir(dst, 0755);
	if (mount(src, dst, fs, fl, data) && errno != EBUSY)
		say("mount %s: %s", dst, strerror(errno));
}

static int ifreq_sock(struct ifreq *r, const char *name)
{
	memset(r, 0, sizeof *r);
	strncpy(r->ifr_name, name, IFNAMSIZ - 1);
	return socket(AF_INET, SOCK_DGRAM, 0);
}

static void if_up(const char *name, const char *addr, int prefix)
{
	struct ifreq r;
	struct sockaddr_in sa = { .sin_family = AF_INET };
	int s = ifreq_sock(&r, name);
	if (s < 0)
		return;
	if (addr && inet_pton(AF_INET, addr, &sa.sin_addr) == 1 && prefix >= 0 && prefix <= 32) {
		memcpy(&r.ifr_addr, &sa, sizeof sa);
		if (ioctl(s, SIOCSIFADDR, &r))
			say("%s addr: %s", name, strerror(errno));
		sa.sin_addr.s_addr = prefix ? htonl(~0u << (32 - prefix)) : 0;
		memcpy(&r.ifr_netmask, &sa, sizeof sa);
		ioctl(s, SIOCSIFNETMASK, &r);
	}
	if (ioctl(s, SIOCGIFFLAGS, &r) == 0) {
		r.ifr_flags |= IFF_UP | IFF_RUNNING;
		if (ioctl(s, SIOCSIFFLAGS, &r))
			say("%s up: %s", name, strerror(errno));
	}
	close(s);
}

/* Value of `key` (e.g. "nos.ip=") on the kernel command line, into out; false when absent. */
static int cmdline_get(const char *key, char *out, size_t len)
{
	char buf[1024] = "";
	int fd = open("/proc/cmdline", O_RDONLY), n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1), found = 0;
	if (fd >= 0)
		close(fd);
	buf[n > 0 ? n : 0] = 0;
	for (char *t = strtok(buf, " \n"); t; t = strtok(NULL, " \n"))
		if (!strncmp(t, key, strlen(key))) {
			snprintf(out, len, "%s", t + strlen(key));
			found = 1;
		}
	return found;
}

/* nos.ip=A.B.C.D/N [nos.if=eth0] on the kernel command line; absent means no network at all. */
static void net_from_cmdline(void)
{
	char ifname[IFNAMSIZ] = "eth0", ip[32] = "";
	cmdline_get("nos.ip=", ip, sizeof ip);
	cmdline_get("nos.if=", ifname, sizeof ifname);
	char *slash = strchr(ip, '/');
	if (!ip[0] || !slash)
		return;
	*slash = 0;
	if_up(ifname, ip, atoi(slash + 1));
	say("%s %s/%s", ifname, ip, slash + 1);
}

/* Name of the whole disk holding partition `part` (sysfs: .../block/vda/vda2 -> "vda"); false if unknown. */
static int parent_disk(const char *part, char *out, size_t len)
{
	char path[320], link[512];
	snprintf(path, sizeof path, "/sys/class/block/%s", part);
	ssize_t n = readlink(path, link, sizeof link - 1);
	if (n < 0)
		return 0;
	link[n] = 0;
	char *last = strrchr(link, '/');
	if (!last)
		return 0;
	*last = 0;
	char *dir = strrchr(link, '/');
	snprintf(out, len, "%s", dir ? dir + 1 : link);
	return 1;
}

/* Logical sector size of /dev/<disk> from sysfs: 512 or 4096, else 0. */
static unsigned sector_size(const char *disk)
{
	char path[160], buf[16] = "";
	snprintf(path, sizeof path, "/sys/class/block/%s/queue/logical_block_size", disk);
	int fd = open(path, O_RDONLY), n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1);
	if (fd >= 0)
		close(fd);
	buf[n > 0 ? n : 0] = 0;
	unsigned v = atoi(buf);
	return v == 512 || v == 4096 ? v : 0;
}

/* Where the GPT bytes come from: the disk under init; the host test (GPT_TEST) swaps in a file. */
static int gpt_fd = -1;
static ssize_t disk_rd(off_t off, void *buf, size_t n)
{
	return pread(gpt_fd, buf, n, off);
}
static ssize_t (*rd)(off_t, void *, size_t) = disk_rd;

/* Partition number (1-based) of the GPT entry with this PARTUUID, for logical sector size ss, 0 if none or on any anomaly. The
 * kernel's sysfs does not expose PARTUUID (udev's blkid reads it from the table), so read the table: primary header at LBA 1,
 * entries at the header's LBA. The table is not covered by verity (an offline attacker can edit it), so everything read from it
 * is bounded: "EFI PART" signature, entry size >= 128 and a multiple of 8, entry array at most 128 KiB, header offsets
 * range-checked. Tested on the host with crafted tables (docs/init.md: `cargo test`). */
static int gpt_find(unsigned ss, const char *uuid)
{
	static unsigned char ent[128 * 1024];
	unsigned a, b, c;
	unsigned char d[8], g[16], hdr[96];
	if (sscanf(uuid, "%8x-%4x-%4x-%2hhx%2hhx-%2hhx%2hhx%2hhx%2hhx%2hhx%2hhx", &a, &b, &c, d, d + 1, d + 2, d + 3, d + 4, d + 5, d + 6, d + 7) != 11)
		return 0;
	for (int i = 0; i < 4; i++)
		g[i] = a >> 8 * i; /* the first three groups are stored little-endian */
	g[4] = b, g[5] = b >> 8, g[6] = c, g[7] = c >> 8;
	memcpy(g + 8, d, 8);
	uint64_t lba;
	uint32_t n, sz;
	if (rd(ss, hdr, sizeof hdr) != sizeof hdr || memcmp(hdr, "EFI PART", 8))
		return 0;
	memcpy(&lba, hdr + 72, 8), memcpy(&n, hdr + 80, 4), memcpy(&sz, hdr + 84, 4);
	if (!(sz >= 128 && sz % 8 == 0 && sz <= sizeof ent && n && n <= sizeof ent / sz && lba && lba < (1ull << 40)) ||
	    rd(lba * ss, ent, (size_t)n * sz) != (ssize_t)((size_t)n * sz))
		return 0;
	for (uint32_t i = 0; i < n; i++)
		if (!memcmp(ent + (size_t)i * sz + 16, g, 16))
			return i + 1;
	return 0;
}

static int gpt_partnum(const char *disk, const char *uuid)
{
	char path[80];
	unsigned ss = sector_size(disk);
	if (!ss) {
		say("data partition: %s has an unsupported logical sector size", disk);
		return 0;
	}
	snprintf(path, sizeof path, "/dev/%s", disk);
	if ((gpt_fd = open(path, O_RDONLY)) < 0)
		return 0;
	int r = gpt_find(ss, uuid);
	close(gpt_fd);
	return r;
}

/* The persistent partition, ext4, goes on /var/lib/nos, never executable. It is identified by the PARTUUID on the signed kernel
 * command line (nos.data=PARTUUID=...), never by its GPT name (anyone who can partition a disk picks a name), and only in the
 * GPT of the disk that holds the verity root. Not found: nothing is mounted and /var/lib/nos stays on the read-only root. */
static int mount_data(void)
{
	char val[64] = "", rootdisk[64] = "", dev[64] = "", path[320], buf[16];
	if (!cmdline_get("nos.data=PARTUUID=", val, sizeof val)) {
		say("no data partition (no nos.data= on the command line), running without persistence");
		return 0;
	}
	DIR *s = opendir("/sys/class/block/dm-0/slaves");
	struct dirent *e;
	while (s && (e = readdir(s)))
		if (e->d_name[0] != '.' && parent_disk(e->d_name, rootdisk, sizeof rootdisk))
			break;
	if (s)
		closedir(s);
	int num = rootdisk[0] ? gpt_partnum(rootdisk, val) : 0;
	snprintf(path, sizeof path, "/sys/class/block/%s", rootdisk);
	DIR *d = num ? opendir(path) : NULL;
	while (d && (e = readdir(d))) {
		int fd, n = 0;
		snprintf(path, sizeof path, "/sys/class/block/%s/%s/partition", rootdisk, e->d_name);
		fd = open(path, O_RDONLY);
		if (fd >= 0)
			n = read(fd, buf, sizeof buf - 1), close(fd);
		buf[n > 0 ? n : 0] = 0;
		if (n > 0 && atoi(buf) == num) {
			snprintf(dev, sizeof dev, "%s", e->d_name);
			break;
		}
	}
	if (d)
		closedir(d);
	if (!dev[0]) {
		say("no data partition (PARTUUID=%s not in the GPT of the root disk '%s'), running without persistence", val, rootdisk);
		return 0;
	}
	snprintf(path, sizeof path, "/dev/%s", dev);
	mkdir("/var/lib", 0755);
	mkdir("/var/lib/nos", 0755);
	if (mount(path, "/var/lib/nos", "ext4", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL)) {
		say("mount data %s: %s", path, strerror(errno));
		return 0;
	}
	say("data partition %s", dev);
	return 1;
}

/* Anti-rollback: the signed cmdline carries nos.epoch=N; the highest epoch ever booted is stored in /var/lib/nos/epoch. A lower N is an older
 * release put back on the ESP: power off. The stored value is raised just before "ready", so a boot that fails earlier never raises it.
 * No nos.epoch= refuses too. No nos.data= at all (a deliberate image without persistence) boots unchecked; a declared but missing data
 * partition refuses (an attacker who hides it must not switch the check off).
 * ponytail: a file on nos-data: whoever has disk access (or a compromised uid-100 NOS, which owns the directory) can reset it, and a full-disk
 * rollback restores it with the old image. Ceiling: a TPM NV counter is the upgrade (separate issue). Images built before this are not protected. */
#define EPOCH_FILE "/var/lib/nos/epoch"
static unsigned long epoch_want;
static int epoch_enforced;

static void epoch_refuse(void)
{
	sync();
	reboot(LINUX_REBOOT_CMD_POWER_OFF);
}

static void epoch_check(int data_mounted)
{
	char v[24] = "", *end, buf[24] = "";
	unsigned long have = 0;
	if (!cmdline_get("nos.epoch=", v, sizeof v) || !v[0] || (epoch_want = strtoul(v, &end, 10), *end) || epoch_want > 0xffffffffUL) {
		say("epoch: no valid nos.epoch= on the command line, refusing");
		epoch_refuse();
	}
	if (!cmdline_get("nos.data=PARTUUID=", v, sizeof v)) {
		say("epoch not enforced (no nos.data= on the command line)");
		return;
	}
	if (!data_mounted) {
		say("epoch: the data partition named by nos.data= is not mounted, refusing");
		epoch_refuse();
	}
	int fd = open(EPOCH_FILE, O_RDONLY | O_NOFOLLOW), n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1);
	if (fd >= 0)
		close(fd);
	if (fd < 0 && errno != ENOENT) {
		say("epoch: %s: %s, refusing", EPOCH_FILE, strerror(errno));
		epoch_refuse();
	}
	have = strtoul(buf, NULL, 10); /* missing or empty: 0 */
	(void)n;
	if (epoch_want < have) {
		say("epoch %lu < %lu, refusing", epoch_want, have);
		epoch_refuse();
	}
	epoch_enforced = 1;
	say("epoch %lu (stored %lu)", epoch_want, have);
}

/* Raise the stored epoch: tmp, fsync, rename, fsync the directory. Failing to persist it powers off rather than boot unprotected. */
static void epoch_raise(void)
{
	char b[24];
	int fd, ok = 0, dfd;
	if (!epoch_enforced)
		return;
	snprintf(b, sizeof b, "%lu\n", epoch_want);
	fd = open(EPOCH_FILE ".tmp", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
	if (fd >= 0) {
		ok = write(fd, b, strlen(b)) == (ssize_t)strlen(b) && !fsync(fd);
		ok = !close(fd) && ok && !rename(EPOCH_FILE ".tmp", EPOCH_FILE);
	}
	dfd = open("/var/lib/nos", O_RDONLY | O_DIRECTORY);
	ok = ok && dfd >= 0 && !fsync(dfd);
	if (dfd >= 0)
		close(dfd);
	if (!ok) {
		say("epoch: cannot store %lu: %s, refusing", epoch_want, strerror(errno));
		epoch_refuse();
	}
}

static pid_t spawn(struct svc *s)
{
	pid_t p = fork();
	if (p)
		return p;
	sigprocmask(SIG_SETMASK, &oldsigs, NULL);
	if (s->tty) {
		setsid();
		int fd = open(s->tty, O_RDWR);
		if (fd < 0)
			_exit(127);
		ioctl(fd, TIOCSCTTY, 1);
		dup2(fd, 0);
		dup2(fd, 1);
		dup2(fd, 2);
		if (fd > 2)
			close(fd);
	}
	if (s->uid && (setgroups(0, NULL) || setgid(s->gid) || setuid(s->uid)))
		_exit(127);
	execve(s->argv[0], s->argv, envp);
	dprintf(2, "nos-init: exec %s: %s\n", s->argv[0], strerror(errno));
	_exit(127);
}

static void reap(void)
{
	pid_t p;
	int st;
	while ((p = waitpid(-1, &st, WNOHANG)) > 0)
		for (size_t i = 0; i < NSVC; i++)
			if (svcs[i].pid == p) {
				svcs[i].pid = 0;
				svcs[i].exited = time(NULL);
				say("%s exited (%d)", svcs[i].argv[0], st);
			}
}

static void stop_all_and_reboot(int cmd)
{
	say("shutting down");
	kill(-1, SIGTERM);
	for (int i = 0; i < 30; i++) { /* up to ~3 s for children to exit */
		struct timespec t = { 0, 100000000 };
		nanosleep(&t, NULL);
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
	}
	kill(-1, SIGKILL);
	sync();
	reboot(cmd);
}

/* Kernel hardening knobs, written before anything else runs. Every key must exist in this kernel (kernel/fragments/): a failed
 * write powers off, like the IMA policy, rather than boot with the default. nos-build boot-test checks the count and some values. */
static const struct { const char *k, *v; } sysctls[] = {
	{ "kernel.kptr_restrict", "2" },
	{ "kernel.perf_event_paranoid", "2" }, /* upstream maximum (3 is a Debian patch); PERF_EVENTS cannot be built out on x86 */
	{ "kernel.yama.ptrace_scope", "3" }, /* no ptrace at all, until reboot */
	{ "fs.protected_symlinks", "1" },
	{ "fs.protected_hardlinks", "1" },
	{ "fs.protected_fifos", "2" },
	{ "fs.protected_regular", "2" },
	{ "vm.memfd_noexec", "2" }, /* no exec memfds: IMA cannot appraise them; needs PID_NS */
	{ "vm.mmap_min_addr", "65536" },
	{ "net.ipv4.conf.all.accept_redirects", "0" },
	{ "net.ipv4.conf.default.accept_redirects", "0" },
	{ "net.ipv4.conf.all.send_redirects", "0" },
	{ "net.ipv4.conf.default.send_redirects", "0" },
	{ "net.ipv4.conf.all.accept_source_route", "0" },
	{ "net.ipv4.conf.default.accept_source_route", "0" },
	{ "net.ipv6.conf.all.accept_redirects", "0" },
	{ "net.ipv6.conf.default.accept_redirects", "0" },
	{ "net.ipv6.conf.all.accept_source_route", "0" },
	{ "net.ipv6.conf.default.accept_source_route", "0" },
};

static void sysctls_set(void)
{
	for (size_t i = 0; i < sizeof sysctls / sizeof *sysctls; i++) {
		char path[128], val[32];
		snprintf(path, sizeof path, "/proc/sys/%s", sysctls[i].k);
		for (char *c = path + 10; *c; c++) /* skip "/proc/sys/"; dots are separators (no interface name here has one) */
			if (*c == '.')
				*c = '/';
		snprintf(val, sizeof val, "%s\n", sysctls[i].v); /* "\n" alone empties a string key: a zero-length write is a no-op */
		int fd = open(path, O_WRONLY), bad = fd < 0 || write(fd, val, strlen(val)) != (ssize_t)strlen(val);
		if (fd >= 0 && close(fd))
			bad = 1;
		if (bad) {
			say("sysctl %s: %s", sysctls[i].k, strerror(errno));
			sync();
			reboot(LINUX_REBOOT_CMD_POWER_OFF);
		}
	}
	struct rlimit nocore = { 0, 0 }; /* inherited by every service */
	if (setrlimit(RLIMIT_CORE, &nocore))
		say("RLIMIT_CORE: %s", strerror(errno));
	say("sysctl: %zu set", sizeof sysctls / sizeof *sysctls);
}

int main(void)
{
	if (getpid() != 1) {
		fputs("nos-init: must be PID 1\n", stderr);
		return 1;
	}
	umask(022);
	mnt("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	sysctls_set();
	mnt("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	mnt("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
	mnt("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "mode=0620,ptmxmode=0666");
	mnt("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0755"); /* nothing writable is executable */
	mnt("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777");
	/* IMA: from here on only executables and libraries with a valid signature (security.ima, by the key built into the kernel) run.
	 * The policy can be loaded once; failing to load it must not leave a running system without it. */
	mnt("securityfs", "/sys/kernel/security", "securityfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	{
		/* the kernel takes one rule per write and refuses a write at a nonzero offset */
		static const char *const pol[] = { "appraise func=BPRM_CHECK appraise_type=imasig\n", "appraise func=MMAP_CHECK appraise_type=imasig\n" };
		int fd = open("/sys/kernel/security/ima/policy", O_WRONLY), bad = fd < 0;
		for (size_t i = 0; !bad && i < sizeof pol / sizeof *pol; i++)
			bad = lseek(fd, 0, SEEK_SET) < 0 || write(fd, pol[i], strlen(pol[i])) != (ssize_t)strlen(pol[i]);
		if (bad || close(fd)) {
			say("IMA policy: %s", strerror(errno));
			sync();
			reboot(LINUX_REBOOT_CMD_POWER_OFF);
		}
	}
	epoch_check(mount_data());
#ifdef NOS
	if (chown("/var/lib/nos", NOS_UID, NOS_UID) || chmod("/var/lib/nos", 0750)) /* config.yaml and state: the nos user's, persistent on the data partition */
		say("chown /var/lib/nos: %s", strerror(errno));
#endif
	mkdir("/var/lib/nos/ssh", 0700);
#ifdef NOS
	mkdir("/run/nos", 0755);
	if (chown("/run/nos", NOS_UID, NOS_UID) || chmod("/run/nos", 01770)) /* group nos only: the role daemons and `nos` (setgid nos) */
		say("chown /run/nos: %s", strerror(errno));
	mkdir("/run/nos-users", 0755); /* nos-wd chowns it to the configd role (needs only the directory to exist: /run is ours) */
	mkdir("/run/nscd", 0755);
	if (chown("/run/nscd", NSCD_UID, NSCD_UID))
		say("chown /run/nscd: %s", strerror(errno));
#endif
	mkdir("/etc/ssh", 0755);
	reboot(LINUX_REBOOT_CMD_CAD_OFF); /* ctrl-alt-del becomes SIGINT */

	sigemptyset(&sigs);
	sigaddset(&sigs, SIGCHLD);
	sigaddset(&sigs, SIGTERM);
	sigaddset(&sigs, SIGINT);
	sigaddset(&sigs, SIGUSR1);
	sigaddset(&sigs, SIGUSR2);
	sigprocmask(SIG_BLOCK, &sigs, &oldsigs);

	if_up("lo", "127.0.0.1", 8);
	net_from_cmdline();

	for (size_t i = 0; i < NSVC; i++) {
		if (access(svcs[i].argv[0], X_OK)) {
			say("skip %s (not installed)", svcs[i].argv[0]);
			svcs[i].exited = -1; /* never respawn */
			continue;
		}
		if (svcs[i].unless && !access(svcs[i].unless, F_OK)) {
			svcs[i].exited = -1;
			continue;
		}
		if (svcs[i].oneshot) {
			pid_t p = spawn(&svcs[i]);
			waitpid(p, NULL, 0);
			svcs[i].exited = -1;
		} else {
			svcs[i].pid = spawn(&svcs[i]);
		}
	}
	{ /* what the boot test checks without a shell: the root is read-only, the data partition is persistent and never executable */
		FILE *m = setmntent("/proc/mounts", "r");
		struct mntent *e;
		while (m && (e = getmntent(m)))
			if (!strcmp(e->mnt_dir, "/") || !strcmp(e->mnt_dir, "/var/lib/nos"))
				say("mount %s %s %s", e->mnt_dir, e->mnt_type, e->mnt_opts);
		if (m)
			endmntent(m);
	}
	epoch_raise();
	say("ready");

	for (;;) {
		struct timespec ts = { BACKOFF, 0 };
		int sig = sigtimedwait(&sigs, NULL, &ts);
		switch (sig) {
		case SIGTERM:
		case SIGINT:
			stop_all_and_reboot(LINUX_REBOOT_CMD_RESTART);
			break;
		case SIGUSR1:
			stop_all_and_reboot(LINUX_REBOOT_CMD_HALT);
			break;
		case SIGUSR2:
			stop_all_and_reboot(LINUX_REBOOT_CMD_POWER_OFF);
			break;
		}
		reap();
		time_t now = time(NULL);
		for (size_t i = 0; i < NSVC; i++)
			if (!svcs[i].oneshot && !svcs[i].pid && svcs[i].exited != -1 && now - svcs[i].exited >= BACKOFF)
				svcs[i].pid = spawn(&svcs[i]);
	}
}

#ifdef GPT_TEST /* host test only (`cargo test`, src/bootest.rs): built with -Dmain=init_main; never part of the shipped init */
#undef main
int main(int argc, char **argv)
{
	if (argc != 4 || (gpt_fd = open(argv[1], O_RDONLY)) < 0)
		return 2;
	printf("%d\n", gpt_find(atoi(argv[2]), argv[3]));
	return 0;
}
#endif
