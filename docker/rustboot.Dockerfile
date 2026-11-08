# Bootstrap-only host for the Rust compiler chain (mrustc -> rustc 1.90.0), on top of the toolchain builder. Never shipped.
# Same apt snapshot as the builder (its sources.list is inherited); adds what mrustc and rustc's LLVM need.
FROM nos-os-builder
RUN apt-get update -o Acquire::Check-Valid-Until=false && \
    apt-get install -y --no-install-recommends cmake python3 patch pkg-config zlib1g-dev libssl-dev git && \
    rm -rf /var/lib/apt/lists/*
