build() { ./configure --prefix=$PREFIX --static; make -j$J; make install; }
