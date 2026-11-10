# Build context = a staged rootfs (nos-build `stage`, tools/nos-build/src/image.rs; it also creates /tmp 1777, /root, /build, /out): toolchain + one buildenv at /opt/$ROOT, /bin/sh, /usr/bin/env.
# FROM scratch: no distro, no package manager. ROOT=nos-bootstrap for pass B's builder, nos-buildenv for the shipped image.
FROM scratch
ARG ROOT=nos-buildenv
COPY . /
ENV PATH=/opt/${ROOT}/bin:/opt/rust/bin:/opt/nos-toolchain/bin:/bin:/usr/bin RUSTFLAGS="-C target-feature=-crt-static -C prefer-dynamic" LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000
WORKDIR /root
# Rust: dynamic by default (-crt-static: musl libc.so; prefer-dynamic: libstd and dylib crates as .so, found through /etc/ld-musl-x86_64.path).
