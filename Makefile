# C++23 without the standard C++ library or exceptions.
#
# -nostdinc++ / -nostdlib++  any standard C++ header fails to compile, and
#                            any C++ runtime symbol fails to link
# -fno-exceptions -fno-rtti  throw, try and dynamic_cast are compile errors
# -Wunsafe-buffer-usage      raw pointer indexing and arithmetic are errors,
#                            except inside the audited regions in safe.hpp,
#                            io.cpp and fuzz.cpp (see `make audit`)

CXX      = clang++
CXXFLAGS = -std=c++23 -nostdinc++ -fno-exceptions -fno-rtti \
           -Wall -Wextra -Wpedantic -Werror \
           -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast \
           -Wcast-qual -Wimplicit-fallthrough -Wswitch-enum \
           -Wunsafe-buffer-usage \
           -ftrivial-auto-var-init=zero -g -O0
LDFLAGS  = -nostdlib++
SANITIZE = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

# libFuzzer ships with Homebrew LLVM, not Apple's clang. It is itself
# written in C++, so the fuzzer build links the C++ runtime for it; the
# parser is still compiled with -nostdinc++.
LLVM     = /opt/homebrew/opt/llvm
FUZZ_CXX = $(LLVM)/bin/clang++
FUZZ_LIB = -L$(LLVM)/lib/c++ -Wl,-rpath,$(LLVM)/lib/c++
FUZZ_TIME ?= 60

SRCS = parser.cpp io.cpp
HDRS = safe.hpp parser.hpp io.hpp sample_packet.hpp

.PHONY: all test sanitize fuzz audit clean

all: parser

parser: main.cpp $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ main.cpp $(SRCS)

tests: tests.cpp $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ tests.cpp $(SRCS)

test: audit tests
	./tests

# Build the tests with address and undefined-behaviour sanitizers and run them.
sanitize: tests.cpp $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) $(SANITIZE) $(LDFLAGS) -o tests-sanitize tests.cpp $(SRCS)
	./tests-sanitize

# Fuzz the parser with libFuzzer, ASan and UBSan for FUZZ_TIME seconds.
fuzz: fuzz.cpp $(SRCS) $(HDRS)
	$(FUZZ_CXX) $(CXXFLAGS) -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    $(FUZZ_LIB) -o fuzz-parser fuzz.cpp $(SRCS)
	mkdir -p fuzz-corpus
	./fuzz-parser -max_total_time=$(FUZZ_TIME) fuzz-corpus

# Check for what the compiler flags can't catch: unchecked regions outside
# the audited files, and manual memory management or unsafe casts anywhere.
audit:
	./audit.sh

clean:
	rm -rf *.dSYM parser tests tests-sanitize fuzz-parser fuzz-corpus crash-* leak-* timeout-*
