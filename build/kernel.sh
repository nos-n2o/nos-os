#!/usr/bin/env bash
# Runs in nos-os-buildenv, offline: tinyconfig + kernel/fragments -> audited .config -> bzImage (EFI stub).
# Output: /out/boot/{bzImage,System.map,config}
set -euo pipefail
SRC=/src OUT=/out/boot CACHE=/cache
tarball=$(jq -r '.components[]|select(.name=="linux")|.externalReferences[0].url|split("/")|last' $SRC/sbom/toolchain.cdx.json)

# Reproducibility: fixed path, user, host, time (no wall clock or builder name in the image).
export KBUILD_BUILD_TIMESTAMP="@$SOURCE_DATE_EPOCH" KBUILD_BUILD_USER=nos KBUILD_BUILD_HOST=nos-os KBUILD_BUILD_VERSION=1
export ARCH=x86_64 CC=gcc HOSTCC=gcc HOSTLDFLAGS="--static -L/opt/nos-buildenv/lib" HOSTCFLAGS="-I/opt/nos-buildenv/include"
export KCFLAGS="-ffile-prefix-map=/build/linux=." KAFLAGS="-ffile-prefix-map=/build/linux=."

rm -rf /build/linux && mkdir -p /build/linux $OUT
tar -xf "$CACHE/$tarball" -C /build/linux --strip-components=1
cd /build/linux

make -s tinyconfig
cat $SRC/kernel/fragments/*.config > /tmp/frags.config
scripts/kconfig/merge_config.sh -m -O . .config /tmp/frags.config >/dev/null
./scripts/config --set-str LOCALVERSION "-nos"
make -s olddefconfig

# Audit: every requested symbol must have survived kconfig dependency resolution; no forbidden one may be on.
fail=0
while read -r line; do
  case $line in
    CONFIG_*) grep -qx "$line" .config || { echo "AUDIT: requested $line not in final .config (unmet dependency?)"; fail=1; } ;;
    "# CONFIG_"*" is not set") sym=${line#\# }; sym=${sym%% *}
      grep -q "^$sym=[ym]" .config && { echo "AUDIT: $sym should be off but is on"; fail=1; } ;;
  esac
done < /tmp/frags.config
while read -r sym; do
  [[ -z $sym || $sym == \#* ]] && continue
  if grep -qE "^CONFIG_$sym=[ym]" .config; then echo "AUDIT: forbidden CONFIG_$sym is enabled"; fail=1; fi
done < $SRC/kernel/forbidden.txt
(( fail == 0 )) || exit 1

make -j"$(nproc)" bzImage
cp arch/x86/boot/bzImage System.map $OUT/
cp .config $OUT/config
(cd $OUT && sha256sum bzImage System.map config)
