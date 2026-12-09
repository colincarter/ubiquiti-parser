# D (LDC) build for the parser.
#
# Memory safety comes from the compiler: every module starts with `@safe:`,
# which rejects pointer arithmetic, unsafe casts and other unchecked
# operations, and -preview=dip1000 checks that `scope` references never
# outlive what they point to. audit.sh (run by `make test`) checks that no
# code opts out with @trusted or @system.

DC     = ldc2
DFLAGS = -preview=dip1000 -w -de -boundscheck=on -g -I=source

SRCS = source/ubiquiti/parser.d source/ubiquiti/sample.d

# LDC's own sanitizer runtime is missing from Homebrew's LDC, so link
# Homebrew LLVM's: AddressSanitizer, and libFuzzer (which needs libc++).
LLVM_RT   = $(firstword $(wildcard /opt/homebrew/opt/llvm/lib/clang/*/lib/darwin))
ASAN_LIBS = -L$(LLVM_RT)/libclang_rt.asan_osx_dynamic.dylib -L-rpath -L$(LLVM_RT)
FUZZ_LIBS = -L$(LLVM_RT)/libclang_rt.fuzzer_osx.a $(ASAN_LIBS) -L-lc++
FUZZ_TIME ?= 60

.PHONY: all release test sanitize fuzz audit clean

all: ubiquiti-parser

ubiquiti-parser: source/app.d $(SRCS)
	$(DC) $(DFLAGS) -od=obj/debug -of=$@ source/app.d $(SRCS)

# Optimised build. -release does not turn off bounds checks in @safe code,
# and -boundscheck=on keeps them everywhere regardless.
release: source/app.d $(SRCS)
	$(DC) $(DFLAGS) -O3 -release -od=obj/release -of=ubiquiti-parser source/app.d $(SRCS)

parser-tests: tests/parser_test.d $(SRCS)
	$(DC) $(DFLAGS) -unittest -main -od=obj/tests -of=$@ tests/parser_test.d $(SRCS)

test: audit parser-tests
	./parser-tests

# Run the tests under AddressSanitizer.
sanitize: tests/parser_test.d $(SRCS)
	$(DC) $(DFLAGS) -unittest -main -fsanitize=address $(ASAN_LIBS) \
	    -od=obj/sanitize -of=parser-tests-sanitize tests/parser_test.d $(SRCS)
	./parser-tests-sanitize

# Fuzz the parser with libFuzzer and AddressSanitizer for FUZZ_TIME seconds.
fuzz: fuzz/fuzz.d $(SRCS)
	$(DC) $(DFLAGS) -O -fsanitize=fuzzer,address $(FUZZ_LIBS) \
	    -od=obj/fuzz -of=fuzz-parser fuzz/fuzz.d $(SRCS)
	mkdir -p fuzz-corpus
	./fuzz-parser -max_total_time=$(FUZZ_TIME) fuzz-corpus

audit:
	./audit.sh

clean:
	rm -rf obj *.dSYM ubiquiti-parser parser-tests parser-tests-sanitize fuzz-parser fuzz-corpus crash-* leak-* timeout-*
