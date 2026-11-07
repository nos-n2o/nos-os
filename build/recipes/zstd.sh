build() { make -j$J PREFIX=$PREFIX ZSTD_LEGACY_SUPPORT=0 -C lib install-static install-includes; make -j$J PREFIX=$PREFIX ZSTD_LEGACY_SUPPORT=0 -C programs install; }
