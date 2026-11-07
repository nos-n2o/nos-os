# Bootstrap-only build host. Everything it provides is pinned: base by digest, packages by snapshot date.
ARG BASE=debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
FROM ${BASE}
ARG SNAPSHOT=20261104T212339Z
ARG SUITE=bookworm
RUN rm -f /etc/apt/sources.list.d/* && \
    { echo "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ ${SUITE} main"; \
      echo "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ ${SUITE}-updates main"; \
      echo "deb http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}/ ${SUITE}-security main"; } > /etc/apt/sources.list && \
    apt-get update -o Acquire::Check-Valid-Until=false && \
    apt-get install -y --no-install-recommends \
      build-essential make xz-utils zstd jq curl ca-certificates file texinfo bison flex m4 rsync && \
    rm -rf /var/lib/apt/lists/*
ENV LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000
WORKDIR /work
