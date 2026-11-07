#!/usr/bin/env bash
# Inside a container with the toolchain + buildenv: build the kernel's host tools (not a kernel).
# Proves flex, bison, bc, perl, openssl, libelf and the shell tools are enough for kbuild.
set -euo pipefail
# Run in the shipped image (nos-os-buildenv). In the Debian builder, unpack the tarballs from /out first.
if [[ ! -d /opt/nos-buildenv ]]; then zstd -dcq /out/toolchain.tar.zst | tar -x -C /; zstd -dcq /out/buildenv.tar.zst | tar -x -C /; fi
export PATH=/opt/nos-buildenv/bin:/opt/nos-toolchain/bin:$PATH
mkdir /k && cd /k && tar -xf /cache/$(jq -r '.components[]|select(.name=="linux")|.externalReferences[0].url|split("/")|last' /src/sbom/toolchain.cdx.json) --strip-components=1
export HOSTCC=gcc HOSTLDFLAGS="--static -L/opt/nos-buildenv/lib" HOSTCFLAGS="-I/opt/nos-buildenv/include" CC=gcc
make defconfig > /tmp/defconfig.log 2>&1 || { tail -20 /tmp/defconfig.log; exit 1; }
scripts/config -e MODULES -e MODULE_SIG -e SYSTEM_TRUSTED_KEYRING   # only so kbuild builds its openssl hostprogs
make olddefconfig > /dev/null
make -j$(nproc) prepare scripts > /tmp/prep.log 2>&1 || { tail -20 /tmp/prep.log; exit 1; }
for f in tools/objtool/objtool scripts/kconfig/conf scripts/sign-file; do [[ -x $f ]] || { echo "MISSING $f"; exit 1; }; done
echo "kernel-smoke: OK"
