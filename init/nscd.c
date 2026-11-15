#define _GNU_SOURCE
/* Minimal nscd for musl, which has no NSS: musl asks /var/run/nscd/socket when a name is not in /etc/passwd. This answers
 * GETPWBYNAME/GETPWBYUID from /run/nos-users/passwd (name:uid:gid:dir:shell lines written by nos-configd: the NOS users, so sshd
 * can resolve them) and "not found" to everything else. Read-only, no state, unprivileged (init drops it to NSCD_UID). */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#define PASSWD "/run/nos-users/passwd"
#define SOCK "/run/nscd/socket"
enum { GETPWBYNAME = 0, GETPWBYUID = 1, GETGRBYNAME = 2, GETGRBYGID = 3, GETINITGR = 15 };
enum { PW_LEN = 9, GR_LEN = 6, INITGR_LEN = 3 }; /* int32 words in a reply header */

static int lookup(int32_t type, const char *key, char *line, size_t n, char **f)
{
	FILE *fp = fopen(PASSWD, "re");
	int found = 0;
	if (!fp)
		return 0;
	while (!found && fgets(line, n, fp)) {
		line[strcspn(line, "\n")] = 0;
		char *p = line;
		int i;
		for (i = 0; i < 5; i++) { /* name:uid:gid:dir:shell */
			f[i] = p;
			if (i < 4) {
				p = strchr(p, ':');
				if (!p)
					break;
				*p++ = 0;
			}
		}
		if (i < 5)
			continue;
		found = type == GETPWBYNAME ? !strcmp(f[0], key) : !strcmp(f[1], key);
	}
	fclose(fp);
	return found;
}

static void serve(int c)
{
	int32_t req[3];
	char key[66], line[512], *f[5];
	if (recv(c, req, sizeof req, MSG_WAITALL) != sizeof req || req[0] != 2 || req[2] < 1 || req[2] > 65)
		return;
	if (recv(c, key, req[2], MSG_WAITALL) != req[2] || key[req[2] - 1])
		return;
	int32_t pw[PW_LEN] = { 2 };
	if ((req[1] == GETPWBYNAME || req[1] == GETPWBYUID) && lookup(req[1], key, line, sizeof line, f)) {
		char *end;
		unsigned long uid = strtoul(f[1], &end, 10), gid = strtoul(f[2], &end, 10);
		size_t nl = strlen(f[0]) + 1, dl = strlen(f[3]) + 1, sl = strlen(f[4]) + 1;
		pw[1] = 1; pw[2] = nl; pw[3] = 2; pw[4] = uid; pw[5] = gid; pw[6] = 1; pw[7] = dl; pw[8] = sl;
		char body[512];
		size_t o = 0;
		memcpy(body + o, f[0], nl); o += nl;
		memcpy(body + o, "x", 2); o += 2;
		memcpy(body + o, "", 1); o += 1;
		memcpy(body + o, f[3], dl); o += dl;
		memcpy(body + o, f[4], sl); o += sl;
		if (send(c, pw, sizeof pw, MSG_NOSIGNAL) == sizeof pw)
			send(c, body, o, MSG_NOSIGNAL);
		return;
	}
	/* not found: the reply header of the asked kind, FOUND = 0 */
	int32_t nf[PW_LEN] = { 2 };
	send(c, nf, (req[1] == GETINITGR ? INITGR_LEN : req[1] == GETGRBYNAME || req[1] == GETGRBYGID ? GR_LEN : PW_LEN) * 4, MSG_NOSIGNAL);
}

int main(void)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX, .sun_path = SOCK };
	int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	umask(0); /* any uid may connect */
	unlink(SOCK);
	if (s < 0 || bind(s, (void *)&a, sizeof a) || listen(s, 16)) {
		perror("nscd");
		return 1;
	}
	for (;;) {
		int c = accept4(s, 0, 0, SOCK_CLOEXEC);
		if (c < 0)
			continue;
		struct timeval t = { 1, 0 }; /* a stalled client must not hold the loop */
		setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
		serve(c);
		close(c);
	}
}
