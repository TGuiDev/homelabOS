CFLAGS ?= -O2 -Wall -Wextra -Wno-format-truncation -pthread
FUZZ_CC ?= clang
FUZZ_SECONDS ?= 60
FUZZ_FLAGS = -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -pthread -w
SAN_FLAGS = -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -pthread -w -DFUZZ_STANDALONE

HOSTING_SRC = $(filter-out hosting/main.c,$(wildcard hosting/*.c))

all: homelabos/homelabos hosting/hosting

homelabos/homelabos: homelabos/server.c
	$(CC) $(CFLAGS) -o $@ $<

hosting/hosting: hosting/main.c $(HOSTING_SRC) hosting/hosting.h
	$(CC) $(CFLAGS) -o $@ hosting/main.c $(HOSTING_SRC)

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
	rm -rf fuzz/out

.PHONY: all test fuzz fuzz-run fuzz-check clean
