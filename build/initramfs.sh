#!/usr/bin/env bash
# Runs in nos-os-buildenv, offline. Builds init, then a deterministic initramfs (kernel's gen_init_cpio, fixed mtime).
# Output: /out/boot/initramfs.cpio.zst and initramfs.cpio.sha256 (hash of the UNcompressed cpio: zstd output varies by version).
set -euo pipefail
SRC=/src OUT=/out/boot CACHE=/cache W=/build/rootfs
tarball=$(jq -r '.components[]|select(.name=="linux")|.externalReferences[0].url|split("/")|last' $SRC/sbom/toolchain.cdx.json)
rm -rf $W && mkdir -p $W $OUT

gcc -O2 -static -Wall -Wextra -std=gnu11 -ffile-prefix-map=$SRC=. -o $W/init $SRC/init/init.c
strip --strip-unneeded $W/init
tar -xf "$CACHE/$tarball" --wildcards '*/usr/gen_init_cpio.c' -O > $W/gic.c   # one file from the pinned kernel source
gcc -O2 -static -o $W/gic $W/gic.c

{
  echo "dir /dev 0755 0 0"
  echo "nod /dev/console 0600 0 0 c 5 1"   # the kernel needs it to give init stdio
  echo "nod /dev/null 0666 0 0 c 1 3"
  for d in proc sys run bin etc etc/ssh usr usr/bin usr/sbin usr/libexec var var/empty; do echo "dir /$d 0755 0 0"; done
  echo "dir /tmp 1777 0 0"
  echo "dir /root 0700 0 0"
  echo "file /init $W/init 0755 0 0"
  echo "file /bin/bash /opt/nos-buildenv/bin/bash 0755 0 0"
  echo "slink /bin/sh bash 0777 0 0"
  for f in passwd group shells; do echo "file /etc/$f $SRC/image/etc/$f 0644 0 0"; done
} > $W/list

$W/gic -t "$SOURCE_DATE_EPOCH" $W/list > $W/rootfs.cpio
sha256sum $W/rootfs.cpio | sed 's#  .*#  initramfs.cpio#' > $OUT/initramfs.cpio.sha256
zstd -19 -T1 -q -f -o $OUT/initramfs.cpio.zst $W/rootfs.cpio
cat $OUT/initramfs.cpio.sha256
