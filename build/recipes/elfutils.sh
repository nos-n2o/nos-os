# Only libelf is needed (kernel objtool). configure's __thread probe links with -shared, which clashes with the
# global --static; musl does support __thread, so answer it ourselves.
build() {
  ac_cv_tls=yes ./configure "${GNU[@]}" --disable-programs --disable-libdebuginfod --disable-debuginfod \
    --disable-demangler --without-zstd --without-bzlib --without-lzma
  make -j$J -C lib
  make -j$J -C libelf libelf.a
  make -C libelf install-includeHEADERS install-pkgincludeHEADERS 2>/dev/null || true
  install -D -m 644 libelf/libelf.a $PREFIX/lib/libelf.a
  install -m 644 libelf/libelf.h libelf/gelf.h libelf/nlist.h $PREFIX/include/
}
