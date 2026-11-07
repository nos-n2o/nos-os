# Plain Makefile; static lib + bzip2 only (tar needs the program to read .tar.bz2 such as elfutils).
build() { make -j$J CC=gcc AR=ar RANLIB=ranlib CFLAGS="$CFLAGS -D_FILE_OFFSET_BITS=64" LDFLAGS=--static PREFIX=$PREFIX install; }
