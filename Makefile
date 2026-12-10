# C++23 with the standard library, but no exceptions.
#
# -fno-exceptions -fno-rtti  throw, try and dynamic_cast are compile errors.
#                            Where libc++ would throw (such as running out
#                            of memory) the program aborts instead.
# _LIBCPP_HARDENING_MODE     libc++ checks every index into std::span,
#                            std::array, std::vector and std::string_view,
#                            and every std::expected access, and traps on a
#                            bad one, in every build
# -Wunsafe-buffer-usage      raw pointer indexing and arithmetic are errors,
#                            so memory is reached only through checked types
#                            (one audited exception in fuzz.cpp; see audit.sh)

CXX      = clang++
CXXFLAGS = -std=c++23 -fno-exceptions -fno-rtti \
           -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_EXTENSIVE \
           -Wall -Wextra -Wpedantic -Werror \
           -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast \
           -Wcast-qual -Wimplicit-fallthrough -Wswitch-enum \
           -Wunsafe-buffer-usage \
           -g -O1
SANITIZE = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

# libFuzzer ships with Homebrew LLVM, not Apple's clang. Its libc++ is
# used for the whole fuzzer build.
LLVM     = /opt/homebrew/opt/llvm
FUZZ_CXX = $(LLVM)/bin/clang++
FUZZ_LIB = -L$(LLVM)/lib/c++ -Wl,-rpath,$(LLVM)/lib/c++
FUZZ_TIME ?= 60

SRCS = parser.cpp
HDRS = parser.hpp sample_packet.hpp

.PHONY: all run test sanitize fuzz audit clean

all: parser

parser: main.cpp $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) -o $@ main.cpp $(SRCS)

run: parser
	./parser

tests: tests.cpp $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) -o $@ tests.cpp $(SRCS)

# The sanitizer build is part of the tests: libc++'s checks stop bad
# indexes, but only ASan catches a reference kept past a vector's growth.
test: audit tests sanitize
	./tests

# Build the tests with address and undefined-behaviour sanitizers and run them.
sanitize: tests.cpp $(SRCS) $(HDRS)
	$(CXX) $(CXXFLAGS) $(SANITIZE) -o tests-sanitize tests.cpp $(SRCS)
	./tests-sanitize

# Fuzz the parser with libFuzzer, ASan and UBSan for FUZZ_TIME seconds.
fuzz: fuzz.cpp $(SRCS) $(HDRS)
	$(FUZZ_CXX) $(CXXFLAGS) -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
	    $(FUZZ_LIB) -o fuzz-parser fuzz.cpp $(SRCS)
	mkdir -p fuzz-corpus
	./fuzz-parser -max_total_time=$(FUZZ_TIME) fuzz-corpus

# Check for what the compiler flags can't catch.
audit:
	./audit.sh

clean:
	rm -rf *.dSYM parser tests tests-sanitize fuzz-parser fuzz-corpus crash-* leak-* timeout-*
