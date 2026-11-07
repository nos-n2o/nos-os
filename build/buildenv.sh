#!/usr/bin/env bash
# Runs in a container, no network. Builds every component of sbom/buildenv.cdx.json (in nos-os:order) with the
# musl toolchain into /opt/nos-buildenv and packs it to /out/buildenv.tar.zst. Needs /out/toolchain.tar.zst.
set -euo pipefail
SBOM=/src/sbom/buildenv.cdx.json CACHE=/cache OUT=/out
TARGET=x86_64-nos-linux-musl PREFIX=/opt/nos-buildenv
zstd -dcq $OUT/toolchain.tar.zst | tar -x -C /
export PATH=$PREFIX/bin:/opt/nos-toolchain/bin${BOOT:+:$BOOT/bin}:$PATH LC_ALL=C TZ=UTC   # BOOT: pass-B bootstrap tools
J=$(nproc)
# Pass B: the bootstrap tools live under $BOOT but were built for /opt/nos-buildenv; perl and bison read their data at runtime.
if [[ -n ${BOOT:-} ]]; then
  for d in $BOOT/lib/perl5/*/ $BOOT/lib/perl5/*/x86_64-linux; do PERL5LIB=${PERL5LIB:+$PERL5LIB:}$d; done
  export PERL5LIB BISON_PKGDATADIR=$BOOT/share/bison
fi

# Native build of musl-static programs: build == host == target, so configure runs its test programs.
export CC=gcc AR=ar RANLIB=ranlib STRIP=strip   # native musl toolchain: unprefixed, first on PATH
export CFLAGS="-O2 -ffile-prefix-map=/build=. -I$PREFIX/include" CPPFLAGS="-I$PREFIX/include" LDFLAGS="--static -L$PREFIX/lib"
export MAKEINFO=true HELP2MAN=true FORCE_UNSAFE_CONFIGURE=1   # no docs; configure may run as root in a container
GNU=(--prefix=$PREFIX --build=$TARGET --host=$TARGET --disable-nls)

jqc() { jq -r --arg n "$1" "$2" "$SBOM"; }
build() { ./configure "${GNU[@]}" "${FLAGS[@]}"; make -j$J; make install; }   # default recipe

rm -rf /build && mkdir /build && cd /build
# Dev loop: ONLY="perl elfutils" builds just those on top of the existing $OUT/buildenv.tar.zst.
[[ -n ${ONLY:-} ]] && zstd -dcq $OUT/buildenv.tar.zst | tar -x -C /
for n in $(jq -r '.components | sort_by(.properties[0].value|tonumber)[].name' "$SBOM"); do
  [[ -z ${ONLY:-} || " $ONLY " == *" $n "* ]] || continue
  echo "=== $n"
  mkdir "$n" && tar -xf "$CACHE/$(jqc $n '.components[]|select(.name==$n)|.externalReferences[0].url|split("/")|last')" -C "$n" --strip-components=1
  ( cd "$n"; FLAGS=(); [[ -f /src/build/recipes/$n.sh ]] && . /src/build/recipes/$n.sh; build )
done

# Drop docs, strip, pack deterministically (hash of the uncompressed tar: zstd output varies by version).
rm -rf $PREFIX/man $PREFIX/share/man $PREFIX/share/info $PREFIX/share/doc $PREFIX/lib/pkgconfig $PREFIX/lib/*.la
find $PREFIX -type f -perm -u+x -exec sh -c '$STRIP --strip-unneeded "$1" 2>/dev/null || true' _ {} \;
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - -C / opt/nos-buildenv |
  tee >(sha256sum | sed 's/-$/buildenv.tar/' > $OUT/buildenv.tar.sha256) | zstd -19 -T1 -q > $OUT/buildenv.tar.zst
wait; cat $OUT/buildenv.tar.sha256
