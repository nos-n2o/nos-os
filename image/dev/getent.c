/* Dev image only: `getent passwd [name|uid]...`. musl has no getent; its getpwnam/getpwuid ask nos-nscd for NOS users.
 * Exit status as glibc's: 1 bad usage, 2 a key was not found. Without a key, only /etc/passwd is listed (musl getpwent). */
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void show(const struct passwd *p)
{
	printf("%s:%s:%u:%u:%s:%s:%s\n", p->pw_name, p->pw_passwd, (unsigned)p->pw_uid, (unsigned)p->pw_gid, p->pw_gecos, p->pw_dir, p->pw_shell);
}

int main(int argc, char **argv)
{
	if (argc < 2 || strcmp(argv[1], "passwd")) {
		fputs("usage: getent passwd [name|uid]...\n", stderr);
		return 1;
	}
	struct passwd *p;
	if (argc == 2)
		while ((p = getpwent()))
			show(p);
	int rc = 0;
	for (int i = 2; i < argc; i++) {
		char *end;
		unsigned long uid = strtoul(argv[i], &end, 10);
		p = *argv[i] && !*end ? getpwuid(uid) : getpwnam(argv[i]);
		if (p)
			show(p);
		else
			rc = 2;
	}
	return rc;
}
