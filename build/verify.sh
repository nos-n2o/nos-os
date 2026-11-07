#!/usr/bin/env bash
# Runs inside the builder container: unpack the toolchain tarball and prove it produces a static musl binary.
set -euo pipefail
tar -xf /out/toolchain.tar.zst -C /
export PATH=/opt/nos-toolchain/bin:$PATH
t=$(mktemp -d); cd "$t"
printf '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n' > h.c
printf '#include <iostream>\nint main(){std::cout<<"hi\\n";}\n' > h.cc
x86_64-nos-linux-musl-gcc -static -O2 h.c -o h
x86_64-nos-linux-musl-g++ -static -O2 h.cc -o hpp
[[ $(./h) == hello && $(./hpp) == hi ]]
! readelf -d h | grep -q NEEDED
! strings h | grep -q -e /build -e /opt/nos-toolchain
# the compiler itself must not need the builder's libs
! ldd /opt/nos-toolchain/bin/x86_64-nos-linux-musl-gcc 2>&1 | grep -qv 'not a dynamic'
echo "verify: OK"
