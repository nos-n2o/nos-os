# Bootstrap-only host for the Rust compiler chain (mrustc -> rustc 1.90.0), on top of the toolchain builder. Never shipped.
# Same apt snapshot as the builder (its sources.list is inherited); adds what mrustc and rustc's LLVM need.
FROM nos-os-builder
RUN apt-get update -o Acquire::Check-Valid-Until=false && \
    apt-get install -y --no-install-recommends cmake python3 patch ninja-build ccache pkg-config zlib1g-dev libssl-dev git libgit2-dev libcurl4-openssl-dev libssh2-1-dev && \
    rm -rf /var/lib/apt/lists/*
# the (now dynamic, for plugins) toolchain gcc mounted at /opt/nos-toolchain needs musl's loader
RUN ln -s /opt/nos-toolchain/x86_64-nos-linux-musl/usr/lib/libc.so /lib/ld-musl-x86_64.so.1
