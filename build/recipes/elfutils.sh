# Only libelf is needed (kernel objtool). configure's __thread probe links with -shared, which clashes with the
# global --static; musl does support __thread, so answer it ourselves.
build() {
  ac_cv_tls=yes ./configure "${GNU[@]}" --disable-programs --disable-libdebuginfod --disable-debuginfod \
    --disable-demangler --without-zstd --without-bzlib --without-lzma
  make -j$J -C lib
  make -j$J -C libelf libelf.a
  make -C libelf install-includeHEADERS install-pkgincludeHEADERS 2>/dev/null || true
  # The kernel's objtool links a bare -lelf, but libelf.a needs zlib (mandatory in elfutils): fold libz.a into it.
  # ponytail: avoids shipping pkg-config; revisit if another consumer wants a separate libz.
  printf 'create %s/lib/libelf.a\naddlib libelf/libelf.a\naddlib %s/lib/libz.a\nsave\nend\n' $PREFIX $PREFIX | ar -M
  install -m 644 libelf/libelf.h libelf/gelf.h libelf/nlist.h $PREFIX/include/
}
