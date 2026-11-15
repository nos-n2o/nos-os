# Host-side signing tools only (never part of an image): sbsign for Authenticode, virt-fw-vars to enroll keys into an OVMF variable store (boot-test).
# Base by digest, packages by snapshot date, like the builder.
FROM debian:trixie-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f
ARG SNAPSHOT=20261104T212339Z
RUN rm -f /etc/apt/sources.list.d/* && \
    { echo "deb http://snapshot.debian.org/archive/debian/${SNAPSHOT}/ trixie main"; } > /etc/apt/sources.list && \
    apt-get update -o Acquire::Check-Valid-Until=false && \
    apt-get install -y --no-install-recommends sbsigntool python3-virt-firmware faketime && \
    rm -rf /var/lib/apt/lists/*
