#!/usr/bin/env bash
# Usage: build/openssh.sh <dest>. Static sshd (+ sshd-session, sshd-auth) and ssh-keygen from sbom/rootfs.cdx.json,
# installed into <dest>/usr. No ssh client, scp, sftp, PAM, utmp, kerberos or security-key support.
set -euo pipefail
DEST=$1 SRC=/src CACHE=/cache
tarball=$(jq -r '.components[]|select(.name=="openssh")|.externalReferences[0].url|split("/")|last' $SRC/sbom/rootfs.cdx.json)
rm -rf /build/openssh && mkdir -p /build/openssh && tar -xf "$CACHE/$tarball" -C /build/openssh --strip-components=1
cd /build/openssh
export CC=gcc CFLAGS="-O2 -ffile-prefix-map=/build=." CPPFLAGS="-I/opt/nos-buildenv/include" LDFLAGS="--static -L/opt/nos-buildenv/lib"
./configure --prefix=/usr --sysconfdir=/etc/ssh --libexecdir=/usr/libexec --with-privsep-path=/var/empty \
  --without-pam --without-selinux --disable-strip --disable-security-key \
  --disable-utmp --disable-utmpx --disable-wtmp --disable-wtmpx --disable-lastlog --disable-pututline --disable-pututxline \
  --with-ssl-dir=/opt/nos-buildenv --with-zlib=/opt/nos-buildenv >/dev/null
make -j"$(nproc)" sshd sshd-session sshd-auth ssh-keygen >/dev/null
for f in sshd:usr/sbin sshd-session:usr/libexec sshd-auth:usr/libexec ssh-keygen:usr/bin; do
  install -D -m 0755 "${f%%:*}" "$DEST/${f##*:}/${f%%:*}"
  strip --strip-unneeded "$DEST/${f##*:}/${f%%:*}"
done
