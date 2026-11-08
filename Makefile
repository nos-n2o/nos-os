BASE  ?= debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
SUITE ?= bookworm
OUT   ?= out

# Host-side driver: orchestrates from outside the containers, never copied into an image. Needs cargo on the host.
# Every target is one nos-build call; the build logic lives in tools/nos-build (docs/rust.md). Terse output by default
# (full log in $(OUT)/nos-build-*.log); `make <target> V=1` streams it.
ifdef V
export NOS_BUILD_VERBOSE = 1
endif
NB = tools/nos-build/target/release/nos-build
$(NB): $(wildcard tools/nos-build/src/*.rs) tools/nos-build/Cargo.toml tools/nos-build/Cargo.lock
	cargo build --release --offline --locked --manifest-path tools/nos-build/Cargo.toml

.NOTPARALLEL:
.PHONY: all builder toolchain verify repro buildenv buildenv-b image kernel-smoke kernel grub rootfs boot boot-test sbom-update
BOUT ?= $(OUT)/passB
B = --base $(BASE) --suite $(SUITE)

# Whole build, in order (stages are not independent). boot-test needs host QEMU/OVMF, so it stays separate.
all: $(NB)
	$(NB) all --out $(OUT) $(B) --creds $(or $(CREDS),image)
builder: $(NB)
	$(NB) builder $(B)
toolchain: $(NB)
	$(NB) toolchain --out $(OUT) $(B)
verify: $(NB)
	$(NB) verify --out $(OUT)
# Same sources, different builder OS: the tarball hash must not change.
repro: $(NB)
	$(NB) repro $(B)
# Pass A: kernel build deps compiled by the toolchain in $(OUT) (run `make toolchain` first). ONLY="a b" rebuilds just those on top.
buildenv: $(NB)
	$(NB) buildenv --toolchain $(OUT)/toolchain.tar.zst --out $(OUT) $(B) $(if $(ONLY),--only "$(ONLY)")
# Pass B: rebuilt inside a FROM scratch image holding only toolchain + pass A; output $(BOUT)/buildenv.tar.zst (the shipped one).
buildenv-b: $(NB)
	$(NB) buildenv-b --out $(OUT) --bout $(BOUT)
# The shipped kernel build environment: toolchain + pass-B buildenv, nothing else.
image: $(NB)
	$(NB) image --out $(OUT) --bout $(BOUT)
kernel-smoke: $(NB)
	$(NB) kernel-smoke
kernel grub: $(NB)
	$(NB) $@ --out $(OUT)/boot
rootfs: $(NB)
	$(NB) initramfs --out $(OUT)/boot --creds $(or $(CREDS),image)
boot: kernel grub rootfs
	$(NB) boot-sums --out $(OUT)/boot
# Boots the artifacts under OVMF/QEMU on the host (needs qemu, OVMF, mtools, sgdisk, KVM) and logs in.
boot-test: $(NB)
	$(NB) boot-test --out $(OUT)/boot

# List (and with APPLY=1 apply) upstream updates for the SBOM components, using the same renovate.json as CI. No token needed;
# export GITHUB_COM_TOKEN to avoid GitHub rate limits and to see GitHub-hosted updates. ONLY=<name> limits APPLY to one component.
RENOVATE = ghcr.io/renovatebot/renovate:44.222.2@sha256:227e723ed8c57f1b8b629066c7e0ad8d8f933d905f4a2f6fb4d597a74118637c
sbom-update: $(NB)
	mkdir -p $(OUT)
	git add -N renovate.json
	docker run --rm --user $$(id -u):$$(id -g) -e HOME=/tmp -e GITHUB_COM_TOKEN --security-opt label=disable -v $(CURDIR):/repo -w /repo -e RENOVATE_REPORT_TYPE=file -e RENOVATE_REPORT_PATH=/repo/$(OUT)/renovate.json $(RENOVATE) renovate --platform=local >/dev/null
	$(NB) sbom-updates --report $(OUT)/renovate.json --out $(OUT) $(if $(APPLY),--apply) $(if $(ONLY),--only $(ONLY))
