BASE  ?= debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
SUITE ?= bookworm
OUT   ?= out
RUN    = docker run --rm --network none --security-opt label=disable -v $(CURDIR):/src:ro -v $(CURDIR)/cache:/cache:ro -v $(CURDIR)/$(OUT):/out nos-os-builder

.PHONY: toolchain verify repro
toolchain:
	build/fetch.sh
	docker build -q -f docker/builder.Dockerfile --build-arg BASE=$(BASE) --build-arg SUITE=$(SUITE) -t nos-os-builder .
	mkdir -p $(OUT) && rm -f $(OUT)/toolchain.tar.zst*
	$(RUN) /src/build/toolchain.sh

verify:
	$(RUN) /src/build/verify.sh

# Same sources, different builder OS: the tarball hash must not change.
repro:
	$(MAKE) toolchain OUT=out/a && $(MAKE) toolchain OUT=out/b BASE=debian:trixie-slim SUITE=trixie
	diff out/a/toolchain.tar.zst.sha256 out/b/toolchain.tar.zst.sha256 && echo "repro: identical"
