# Goose build. Bounds checks are on in every Goose build; --debug adds
# overflow checks and range checks on `as` casts.

GOOSE  = goose
LLVM  ?= /opt/homebrew/opt/llvm
CLANG  = $(LLVM)/bin/clang
SAN    = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

SRCS   = src/ubiquiti.goose src/sample.goose

.PHONY: all run test sanitize fuzz audit clean

all: build/parser

build/parser: $(SRCS) src/main.goose
	$(GOOSE) build src/main.goose -o $@

run: build/parser
	./build/parser

# The tests, optimised and then with --debug's extra checks.
test: audit
	$(GOOSE) run tests/tests.goose
	$(GOOSE) run tests/tests.goose --debug

# The tests compiled to C and built with ASan and UBSan.
sanitize: build/tests-san
	./build/tests-san

build/tests-san: $(SRCS) tests/tests.goose
	@mkdir -p build
	$(GOOSE) tests/tests.goose --debug --standalone -o build/tests-san.c
	$(CLANG) -O1 -g $(SAN) -o $@ build/tests-san.c -lm -pthread

# libFuzzer, with ASan and UBSan. FUZZ_SECONDS=0 runs until stopped.
FUZZ_SECONDS ?= 60
fuzz: build/fuzz
	@mkdir -p build/corpus
	./build/fuzz -max_total_time=$(FUZZ_SECONDS) -max_len=1024 build/corpus

build/fuzz: $(SRCS) fuzz/fuzz.goose fuzz/fuzz_main.c
	@mkdir -p build
	$(GOOSE) fuzz/fuzz.goose --standalone --header build/fuzz.h -o build/fuzz.c
	$(CLANG) -O1 -g -fsanitize=fuzzer $(SAN) -Ibuild -o $@ build/fuzz.c fuzz/fuzz_main.c -lm -pthread

audit:
	./audit.sh

clean:
	rm -rf build
