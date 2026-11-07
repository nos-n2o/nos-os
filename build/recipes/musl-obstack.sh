# musl has no obstack; two source files, so no autotools bootstrap. Static lib + header only.
build() {
  : > config.h
  gcc $CFLAGS -I. -DHAVE_CONFIG_H -c obstack.c -o obstack.o
  gcc $CFLAGS -I. -DHAVE_CONFIG_H -c obstack_printf.c -o obstack_printf.o
  ar rc libobstack.a obstack.o obstack_printf.o && ranlib libobstack.a
  install -D -m 644 libobstack.a $PREFIX/lib/libobstack.a
  install -m 644 obstack.h $PREFIX/include/
}
