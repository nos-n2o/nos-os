build() {
  local L=/opt/nos-toolchain/x86_64-nos-linux-musl/usr/lib   # Configure otherwise inspects the host's libc
  # -Ud_eaccess: musl has no declared eaccess. cf_*/my*: Config.pm would otherwise record the builder's host and date.
  # Configure stamps `date` into Config.pm/config.h and ignores -Dcf_time: give it a fixed date (Configure only).
  mkdir -p /tmp/datefix && printf '#!/bin/sh\necho "Tue Nov 14 22:13:20 UTC 2023"\n' > /tmp/datefix/date && chmod +x /tmp/datefix/date
  PATH=/tmp/datefix:$PATH sh ./Configure -des -Dprefix=$PREFIX -Uusedl -Dusethreads=undef -Dman1dir=none -Dman3dir=none -Dcc=gcc \
    -Dldflags=--static -Dlibpth=$L -Dloclibpth=$L -Dglibpth=$L -Dlibc=$L/libc.a -Dlibs=-lm \
    -Dlocincpth=' ' -Ud_eaccess -Dcf_by=nos -Dcf_email=nos@nos-os -Dcf_time=reproducible -Dmyhostname=nos -Dmydomain=.nos -Dmyuname=nos-os -Dperladmin=root
  make -j$J; make install
}
