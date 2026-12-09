# Dafny build. `make verify` proves the parser; the other targets also
# verify first, because Dafny never compiles code that fails to verify.
#
# Dafny installs as a .NET tool in ~/.dotnet/tools, which may not be on PATH.

DAFNY ?= $(or $(shell command -v dafny),$(HOME)/.dotnet/tools/dafny)
SRCS  = src/ubiquiti.dfy src/sample.dfy

.PHONY: all verify run test test-all audit clean

all: verify

verify:
	$(DAFNY) verify $(SRCS) src/main.dfy tests/tests.dfy

# Build output goes to build/ rather than next to the sources.
run:
	$(DAFNY) build --output:build/main src/main.dfy $(SRCS)
	dotnet build/main.dll

test: audit
	$(DAFNY) test --output:build/tests tests/tests.dfy $(SRCS)

# Run the tests compiled to C# (the default), Python and Java.
test-all: test
	$(DAFNY) test --target:py --output:build/tests-py tests/tests.dfy $(SRCS)
	$(DAFNY) test --target:java --output:build/tests-java tests/tests.dfy $(SRCS)

audit:
	./audit.sh

clean:
	rm -rf build
