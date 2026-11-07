build() { ./Configure linux-x86_64 no-shared no-tests no-docs no-module no-afalgeng --prefix=$PREFIX --libdir=lib; make -j$J build_sw; make install_sw; }
