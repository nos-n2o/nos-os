build() { HOSTCFLAGS="$CFLAGS --static" ./configure.sh --prefix=$PREFIX --disable-nls -G -H; make -j$J; make install; }
