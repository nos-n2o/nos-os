# musl has no argp; elfutils' configure insists on it. 1.3 needs -fgnu89-inline with modern gcc. Static lib + header only.
build() {
  CFLAGS="$CFLAGS -fgnu89-inline" ./configure "${GNU[@]}"
  make -j$J
  install -D -m 644 libargp.a $PREFIX/lib/libargp.a
  install -m 644 argp.h $PREFIX/include/
}
