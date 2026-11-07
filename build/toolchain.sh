#!/usr/bin/env bash
# Runs inside the builder container, no network. Builds binutils -> headers -> gcc stage1 -> musl -> gcc
# from the SBOM into /opt/nos-toolchain and packs it deterministically to /out/toolchain.tar.zst.
set -euo pipefail
SBOM=/src/sbom/toolchain.cdx.json CACHE=/cache OUT=/out
TARGET=x86_64-nos-linux-musl PREFIX=/opt/nos-toolchain SYSROOT=$PREFIX/$TARGET
export PATH=$PREFIX/bin:$PATH LC_ALL=C TZ=UTC
J=$(nproc)

# Same-path builds keep debug info and __FILE__ identical; remap anyway so the path is not baked in.
export CFLAGS="-O2 -ffile-prefix-map=/build=. -ffile-prefix-map=$PREFIX=/opt/nos-toolchain" CXXFLAGS="-O2 -ffile-prefix-map=/build=."
# Host tools are static: the tarball must run on any Linux, not only on this Debian.
export LDFLAGS="-static"

ver() { jq -r --arg n "$1" '.components[]|select(.name==$n)|.version' "$SBOM"; }
tarball() { jq -r --arg n "$1" '.components[]|select(.name==$n)|.externalReferences[0].url|split("/")|last' "$SBOM"; }
# unpack <name> <dest>: strip the top dir
unpack() { mkdir -p "$2"; tar -xf "$CACHE/$(tarball "$1")" -C "$2" --strip-components=1; }

rm -rf /build && mkdir -p /build "$OUT" && cd /build

echo '=== stage 1'
# 1. binutils
unpack binutils binutils-src; mkdir binutils-build; cd binutils-build
../binutils-src/configure --prefix=$PREFIX --target=$TARGET --with-sysroot=$SYSROOT \
  --disable-nls --disable-multilib --disable-werror --disable-gprofng --enable-deterministic-archives
make -j$J
make install
cd ..

echo '=== stage 2'
# 2. kernel headers
unpack linux linux-src
make -C linux-src ARCH=x86_64 INSTALL_HDR_PATH=$SYSROOT/usr headers_install

# gcc source with gmp/mpfr/mpc/isl built in-tree (no host libs)
unpack gcc gcc-src
for l in gmp mpfr mpc isl; do unpack $l gcc-src/$l; done
GCC_COMMON=(--prefix=$PREFIX --target=$TARGET --with-sysroot=$SYSROOT --with-build-sysroot=$SYSROOT --disable-nls --disable-multilib
  --disable-bootstrap --disable-werror --disable-plugin --disable-libsanitizer --with-pkgversion="nos-os")

echo '=== stage 3'
# 3. gcc stage1: compiler only, enough to build libc
mkdir gcc-stage1; cd gcc-stage1
../gcc-src/configure "${GCC_COMMON[@]}" --enable-languages=c --without-headers --with-newlib \
  --disable-shared --disable-threads --disable-libatomic --disable-libgomp --disable-libquadmath --disable-libssp
make -j$J all-gcc all-target-libgcc
make install-gcc install-target-libgcc
cd ..

echo '=== stage 4'
# 4. musl
unpack musl musl-src; cd musl-src
./configure --prefix=/usr --target=$TARGET CC=$TARGET-gcc CROSS_COMPILE=$TARGET- --enable-static
make -j$J
make install DESTDIR=$SYSROOT
cd ..

echo '=== stage 5'
# 5. final gcc against musl
mkdir gcc-final; cd gcc-final
../gcc-src/configure "${GCC_COMMON[@]}" --enable-languages=c,c++ --enable-shared --enable-threads=posix \
  --disable-libsanitizer
make -j$J
make install
cd ..

# Pack deterministically.
find $PREFIX -type f -perm -u+x -exec sh -c 'strip --strip-unneeded "$1" 2>/dev/null || true' _ {} \;
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - -C / opt/nos-toolchain |
  zstd -19 -T1 -q > $OUT/toolchain.tar.zst
(cd $OUT && sha256sum toolchain.tar.zst | tee toolchain.tar.zst.sha256)
