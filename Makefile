CFLAGS ?= -O2 -Wall -Wextra -Wno-format-truncation -pthread
# versão: arquivo VERSION, mais o commit quando o código não está exatamente numa tag v*; o release passa VERSION=x.y.z
VERSION ?= $(shell v=$$(cat VERSION 2>/dev/null || echo dev); d=$$(git describe --tags --exact-match --match 'v*' 2>/dev/null); \
	c=$$(git rev-parse --short HEAD 2>/dev/null); if [ -n "$$d" ] || [ -z "$$c" ]; then echo $$v; else echo $$v+$$c; fi)
VFLAG = -DHL_VERSION='"$(VERSION)"'
FUZZ_CC ?= clang
FUZZ_SECONDS ?= 60
FUZZ_FLAGS = -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -pthread -w
SAN_FLAGS = -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -pthread -w -DFUZZ_STANDALONE

HOSTING_SRC = $(filter-out hosting/main.c,$(wildcard hosting/*.c))

all: homelabos/homelabos hosting/hosting

homelabos/homelabos: homelabos/server.c
	$(CC) $(CFLAGS) $(LDFLAGS) $(VFLAG) -o $@ $<

hosting/hosting: hosting/main.c $(HOSTING_SRC) hosting/hosting.h
	$(CC) $(CFLAGS) $(LDFLAGS) $(VFLAG) -o $@ hosting/main.c $(HOSTING_SRC)

test: all fuzz-check
	cd homelabos && ./test.sh
	cd hosting && ./test.sh

# fuzzing com libFuzzer (precisa de clang + compiler-rt; Debian/Ubuntu: apt install clang libclang-rt-dev)
fuzz: fuzz/fuzz_homelabos fuzz/fuzz_hosting fuzz/print_unpacker
fuzz/fuzz_homelabos: fuzz/fuzz_homelabos.c homelabos/server.c
	$(FUZZ_CC) $(FUZZ_FLAGS) -o $@ $<
fuzz/fuzz_hosting: fuzz/fuzz_hosting.c $(HOSTING_SRC) hosting/hosting.h
	$(FUZZ_CC) $(FUZZ_FLAGS) -o $@ $< $(HOSTING_SRC)
fuzz/print_unpacker: fuzz/print_unpacker.c $(HOSTING_SRC) hosting/hosting.h
	$(CC) -pthread -w -o $@ $< $(HOSTING_SRC)
fuzz-run: fuzz
	./fuzz/run.sh $(FUZZ_SECONDS)

# regressão rápida sem clang: o corpus (com os achados antigos) em gcc + AddressSanitizer, e 10 s do fuzzer do extrator
fuzz-check: fuzz/print_unpacker
	$(CC) $(SAN_FLAGS) -o fuzz/check_homelabos fuzz/fuzz_homelabos.c
	$(CC) $(SAN_FLAGS) -o fuzz/check_hosting fuzz/fuzz_hosting.c $(HOSTING_SRC)
	./fuzz/check_homelabos fuzz/corpus/homelabos
	./fuzz/check_hosting fuzz/corpus/hosting
	./fuzz/print_unpacker > fuzz/unpack.py && python3 -I fuzz/fuzz_unpack.py fuzz/unpack.py 10 1; s=$$?; rm -f fuzz/unpack.py; exit $$s

clean:
	rm -f homelabos/homelabos hosting/hosting fuzz/fuzz_homelabos fuzz/fuzz_hosting fuzz/check_homelabos fuzz/check_hosting fuzz/print_unpacker
	rm -rf fuzz/out dist

# pacote de release: dist/homelabos-<versão>-linux-<arquitetura>.tar.gz com o mesmo layout do repositório
# (sudo bash deploy/install.sh roda direto dele, sem compilar).
# Ex.: make dist VERSION=0.1.0 ARCH=arm64 CC=aarch64-linux-gnu-gcc LDFLAGS=-static
ARCH ?= $(shell uname -m)
DIST = homelabos-$(VERSION)-linux-$(ARCH)
dist: clean all
	mkdir -p dist/$(DIST)/homelabos dist/$(DIST)/hosting
	cp homelabos/homelabos homelabos/homelab.conf.example dist/$(DIST)/homelabos/ && cp -r homelabos/web dist/$(DIST)/homelabos/
	cp hosting/hosting hosting/hosting.conf.example hosting/README.md dist/$(DIST)/hosting/ && cp -r hosting/web dist/$(DIST)/hosting/
	mkdir -p dist/$(DIST)/docs && cp docs/*.md dist/$(DIST)/docs/
	cp -r deploy LICENSE README.md SECURITY.md VERSION dist/$(DIST)/
	tar -C dist -czf dist/$(DIST).tar.gz --owner=0 --group=0 --sort=name $(DIST)
	@echo dist/$(DIST).tar.gz

.PHONY: all test fuzz fuzz-run fuzz-check clean dist
