# Build context = a staged rootfs (see Makefile `image`): toolchain + one buildenv at /opt/$ROOT, /bin/sh, /usr/bin/env.
# FROM scratch: no distro, no package manager. ROOT=nos-bootstrap for pass B's builder, nos-buildenv for the shipped image.
FROM scratch
ARG ROOT=nos-buildenv
COPY . /
ENV PATH=/opt/${ROOT}/bin:/opt/nos-toolchain/bin:/bin:/usr/bin LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1700000000
RUN mkdir -m 1777 /tmp && mkdir /root /build /out
WORKDIR /root
