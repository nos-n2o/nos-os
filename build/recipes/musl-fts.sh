# musl has no fts; one source file, so no autotools bootstrap. Static lib + header only.
build() {
  : > config.h
  gcc $CFLAGS -I. -c fts.c -o fts.o
  ar rc libfts.a fts.o && ranlib libfts.a
  install -D -m 644 libfts.a $PREFIX/lib/libfts.a
  install -m 644 fts.h $PREFIX/include/
}
