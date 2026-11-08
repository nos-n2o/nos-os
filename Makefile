BASE  ?= debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
SUITE ?= bookworm
OUT   ?= out
RUN    = docker run --rm $(if $(ONLY),-e ONLY="$(ONLY)") --network none --security-opt label=disable -v $(CURDIR):/src:ro -v $(CURDIR)/cache:/cache:ro -v $(CURDIR)/$(OUT):/out nos-os-builder

# Host-side driver: orchestrates from outside the containers, never copied into an image. Needs cargo on the host.
NB = tools/nos-build/target/release/nos-build
$(NB): $(wildcard tools/nos-build/src/*.rs) tools/nos-build/Cargo.toml tools/nos-build/Cargo.lock
	cargo build --release --offline --locked --manifest-path tools/nos-build/Cargo.toml

.NOTPARALLEL:

# Whole build, in order (stages are not independent). boot-test needs host QEMU/OVMF, so it stays separate.
all: toolchain buildenv buildenv-b image boot

.PHONY: sbom-update all kernel grub rootfs boot-test boot builder toolchain verify repro buildenv bootimage buildenv-b image kernel-smoke
builder:
	docker build -q -f docker/builder.Dockerfile --build-arg BASE=$(BASE) --build-arg SUITE=$(SUITE) -t nos-os-builder .

toolchain: builder $(NB)
	$(NB) fetch
	mkdir -p $(OUT) && rm -f $(OUT)/toolchain.tar*
	$(RUN) /src/build/toolchain.sh

verify:
	$(RUN) /src/build/verify.sh

# Same sources, different builder OS: the tarball hash must not change.
repro:
	$(MAKE) toolchain OUT=out/a && $(MAKE) toolchain OUT=out/b BASE=debian:trixie-slim SUITE=trixie
	diff out/a/toolchain.tar.sha256 out/b/toolchain.tar.sha256 && echo "repro: identical"

# Pass A: kernel build deps compiled by the toolchain in $(OUT)/toolchain.tar.zst (run `make toolchain` first).
buildenv: builder $(NB)
	$(NB) fetch sbom/buildenv.cdx.json
	$(if $(ONLY),,rm -f $(OUT)/buildenv.tar*)
	$(RUN) /src/build/buildenv.sh

# Stage a FROM scratch rootfs from a toolchain + buildenv tarball: $(call stage,<toolchain.tar.zst>,<buildenv.tar.zst>,<dir>,<name>)
define stage
	rm -rf $(3) && mkdir -p $(3)/bin $(3)/usr/bin $(3)/etc
	zstd -dcq $(1) | tar -xf - -C $(3)
	zstd -dcq $(2) | tar -xf - -C $(3) --transform 's,^opt/nos-buildenv,opt/$(4),'
	ln -s /opt/$(4)/bin/bash $(3)/bin/sh && ln -s /opt/$(4)/bin/env $(3)/usr/bin/env
	echo 'root:x:0:0:root:/root:/bin/sh' > $(3)/etc/passwd
endef

# Pass B: rebuild buildenv inside a FROM scratch image holding only the toolchain + pass-A buildenv, so no distro
# tool shaped the result. Needs pass A in $(OUT). Output: $(BOUT)/buildenv.tar.zst (the shipped one).
BOUT ?= $(OUT)/passB
bootimage:
	$(call stage,$(OUT)/toolchain.tar.zst,$(OUT)/buildenv.tar.zst,$(OUT)/fs,nos-bootstrap)
	docker build -q -f docker/buildenv.Dockerfile --build-arg ROOT=nos-bootstrap -t nos-os-boot $(OUT)/fs

buildenv-b: bootimage $(NB)
	$(NB) fetch sbom/buildenv.cdx.json
	rm -rf $(BOUT) && mkdir -p $(BOUT) && cp $(OUT)/toolchain.tar.zst $(BOUT)/
	docker run --rm --network none --security-opt label=disable -e BOOT=/opt/nos-bootstrap -v $(CURDIR):/src:ro -v $(CURDIR)/cache:/cache:ro -v $(CURDIR)/$(BOUT):/out nos-os-boot /src/build/buildenv.sh

# The shipped kernel build environment: toolchain + pass-B buildenv, nothing else.
image:
	$(call stage,$(OUT)/toolchain.tar.zst,$(BOUT)/buildenv.tar.zst,$(OUT)/imgfs,nos-buildenv)
	docker build -q -f docker/buildenv.Dockerfile -t nos-os-buildenv $(OUT)/imgfs

# Kernel host tools (kconfig, objtool, sign-file) build inside the shipped image, offline.
kernel-smoke:
	docker run --rm --network none --security-opt label=disable -v $(CURDIR):/src:ro -v $(CURDIR)/cache:/cache:ro nos-os-buildenv /src/build/kernel-smoke.sh

# Kernel + GRUB, built offline in the shipped image. Output: $(OUT)/boot/{bzImage,System.map,config,grubx64.efi,SHA256SUMS}
BOOTRUN = docker run --rm --network none --security-opt label=disable $(if $(CREDS),-v $(CREDS):/creds:ro -e CREDS=/creds) -v $(CURDIR):/src:ro -v $(CURDIR)/cache:/cache:ro -v $(CURDIR)/$(OUT)/boot:/out/boot nos-os-buildenv
kernel: $(NB)
	$(NB) fetch && mkdir -p $(OUT)/boot && $(BOOTRUN) /src/build/kernel.sh
grub: $(NB)
	$(NB) fetch sbom/boot.cdx.json && mkdir -p $(OUT)/boot && $(BOOTRUN) /src/build/grub.sh
rootfs: $(NB)
	$(NB) fetch sbom/rootfs.cdx.json && mkdir -p $(OUT)/boot && $(BOOTRUN) /src/build/initramfs.sh
boot: kernel grub rootfs
	cd $(OUT)/boot && sha256sum bzImage System.map config grubx64.efi initramfs.cpio.sha256 > SHA256SUMS && cat SHA256SUMS

# Boots the artifacts under OVMF/QEMU on the host (needs qemu, OVMF, mtools, sgdisk, KVM) and logs in.
boot-test:
	tools/boot-test.sh $(OUT)/boot

# List (and with APPLY=1 apply) upstream updates for the SBOM components, using the same renovate.json as CI. No token needed;
# export GITHUB_COM_TOKEN to avoid GitHub rate limits and to see GitHub-hosted updates. ONLY=<name> limits APPLY to one component.
RENOVATE = ghcr.io/renovatebot/renovate:44.222.2@sha256:227e723ed8c57f1b8b629066c7e0ad8d8f933d905f4a2f6fb4d597a74118637c
sbom-update: $(NB)
	mkdir -p $(OUT)
	git add -N renovate.json
	docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp -e GITHUB_COM_TOKEN --security-opt label=disable -v $(CURDIR):/repo -w /repo -e RENOVATE_REPORT_TYPE=file -e RENOVATE_REPORT_PATH=/repo/$(OUT)/renovate.json $(RENOVATE) renovate --platform=local >/dev/null
	jq -r '.repositories|to_entries[0].value.packageFiles.jsonata[]?.deps[]|select(.updates|length>0)|"\(.depName) \(.currentValue) \([.updates[].newValue]|join(" "))"' $(OUT)/renovate.json | tee $(OUT)/sbom-updates.txt
ifdef APPLY
	while read -r n _ new _; do [ -z "$(ONLY)" ] || [ "$$n" = "$(ONLY)" ] || continue; $(NB) sbom-bump $$n $$new; done < $(OUT)/sbom-updates.txt
endif
