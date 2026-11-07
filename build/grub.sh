#!/usr/bin/env bash
# Runs in nos-os-buildenv, offline: GRUB 2.12 for x86_64-efi -> one self-contained grubx64.efi (config in a memdisk).
# Output: /out/boot/grubx64.efi
set -euo pipefail
SRC=/src OUT=/out/boot CACHE=/cache
tarball=$(jq -r '.components[]|select(.name=="grub")|.externalReferences[0].url|split("/")|last' $SRC/sbom/boot.cdx.json)
export CFLAGS="-O2 -ffile-prefix-map=/build=." LDFLAGS="--static"   # host tools (grub-mkimage) static, like everything else

rm -rf /build/grub && mkdir -p /build/grub /tmp/gr $OUT && cd /build/grub
tar -xf "$CACHE/$tarball" --strip-components=1
export MAKEINFO=true HELP2MAN=true
# configure demands a Python, but only gentpl.py (makefile regeneration, not needed for a release tarball) uses it.
# ponytail: PYTHON=true; if make ever tries to regenerate it fails loudly instead of silently building wrong.
export PYTHON=true
export BUILD_LDFLAGS=--static   # build-time helpers (gentrigtables) run during make; must be static like everything here
echo "depends bli part_gpt" > grub-core/extra_deps.lst   # normally written by upstream autogen.sh; release tarballs omit it
./configure --prefix=/opt/grub --with-platform=efi --target=x86_64 --disable-nls --disable-werror \
  --disable-grub-mkfont --disable-grub-themes --disable-device-mapper --disable-libzfs
make -j"$(nproc)"
make install DESTDIR=/tmp/gr

# Memdisk holds only boot/grub/grub.cfg; build the tar ourselves so its metadata is fixed (grub-mkstandalone uses mtimes).
mkdir -p /tmp/md/boot/grub && cp $SRC/boot/grub.cfg /tmp/md/boot/grub/grub.cfg
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf /tmp/memdisk.tar -C /tmp/md boot
/tmp/gr/opt/grub/bin/grub-mkimage -O x86_64-efi -d /tmp/gr/opt/grub/lib/grub/x86_64-efi -p '(memdisk)/boot/grub' \
  -m /tmp/memdisk.tar -o $OUT/grubx64.efi \
  part_gpt fat normal linux boot configfile echo test search search_fs_file serial terminal memdisk tar
(cd $OUT && sha256sum grubx64.efi)
