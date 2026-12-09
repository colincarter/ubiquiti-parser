# C3 build. Every target compiles with --safe=yes, so slice and array
# indexes, null pointers and contracts are checked at run time, even in
# optimised builds. Warnings are errors.

SHELL   = /bin/bash
C3C     = c3c
LLVM   ?= /opt/homebrew/opt/llvm
CLANG   = $(LLVM)/bin/clang

C3FLAGS = --safe=yes --validation=strict \
          --warn-deadcode=error \
          --warn-deprecation=error --warn-builtin=error \
          --warn-methodsnotresolved=error --warn-methodvisibility=error \
          --warn-recursivecontracts=error

LIB     = src/ubiquiti.c3
SAMPLE  = src/sample.c3
TESTS   = $(LIB) $(SAMPLE) tests/tests.c3

# Hide a harmless macOS linker warning about Swift modules.
QUIET   = 2>&1 | grep -vE 'Swift module|malformed bitstream|while processing|debug map'; exit $${PIPESTATUS[0]}

.PHONY: all run test sanitize fuzz audit clean

all: build/parser

build/parser: $(LIB) $(SAMPLE) src/main.c3
	@mkdir -p build
	$(C3C) compile $(C3FLAGS) -O1 --build-dir build --output-dir build -o parser $^ $(QUIET)

run: build/parser
	./build/parser

# The test runner fails any test that leaks memory.
test: audit
	$(C3C) compile-test $(C3FLAGS) --build-dir build --output-dir build -o tests $(TESTS) $(QUIET)

# Sanitizer and fuzzer builds. c3c adds the address sanitizer's checks
# itself, but Homebrew's c3c lacks the runtime library to link them with,
# so c3c skips linking (--linker=custom true) and Homebrew clang links.
ASAN_C3FLAGS = $(C3FLAGS) --sanitize=address --linker=custom /usr/bin/true --keep-obj -q

# The tests again under the address sanitizer.
sanitize: $(TESTS)
	rm -rf build/asan
	$(C3C) compile-test $(ASAN_C3FLAGS) --suppress-run --build-dir build/asan --output-dir build/asan \
	    --obj-out build/asan/obj -o unused $(TESTS) $(QUIET)
	$(CLANG) -fsanitize=address -o build/tests-asan build/asan/obj/*.o $(QUIET)
	./build/tests-asan

# libFuzzer. FUZZ_SECONDS=0 runs until stopped.
FUZZ_SECONDS ?= 60
fuzz: build/fuzz
	@mkdir -p build/corpus
	./build/fuzz -max_total_time=$(FUZZ_SECONDS) -max_len=1024 build/corpus

# c3c can't add libFuzzer's coverage hooks either, so clang recompiles our
# two modules from c3c's LLVM IR (already sanitizer-checked) to add them.
build/fuzz: $(LIB) fuzz/fuzz.c3 Makefile
	rm -rf build/fz
	$(C3C) compile-only $(ASAN_C3FLAGS) --emit-llvm --build-dir build/fz --output-dir build/fz \
	    --obj-out build/fz/obj --llvm-out build/fz/ll $(LIB) fuzz/fuzz.c3 $(QUIET)
	for m in ubiquiti ubiquiti.fuzz; do \
	    $(CLANG) -c -O1 -fsanitize=fuzzer-no-link -Wno-override-module \
	        -o build/fz/obj/$$m.o build/fz/ll/$$m.ll || exit 1; \
	done
	$(CLANG) -fsanitize=fuzzer,address -o $@ build/fz/obj/*.o $(QUIET)

audit:
	./audit.sh

clean:
	rm -rf build out
