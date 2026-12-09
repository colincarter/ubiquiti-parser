ODIN     = odin
# Strict checks. Bounds checking is always on: -no-bounds-check is never used.
CHECKS   = -vet -vet-nil-deref -vet-uninitialized -strict-style -warnings-as-errors
BIN      = ubiquiti-parser

# make TRACE=1 prints each field to stderr while parsing
ifdef TRACE
CHECKS += -define:TRACE=true
endif

# Code that must avoid raw pointers and unchecked memory access. The test file
# is left out: its failing allocator has to implement the allocator interface.
SAFE_SOURCES = main.odin parser/parser.odin parser/sample.odin
UNSAFE_PATTERN = rawptr|transmute|uintptr|raw_data|\#no_bounds_check|---|mem\.ptr_|intrinsics\.

.PHONY: all run release test sanitize audit check clean

# Debug build: tracks allocations and reports leaks and bad frees on exit.
all:
	$(ODIN) build . -debug $(CHECKS) -out:$(BIN)

run: all
	./$(BIN)

# Optimised build. Bounds checks stay on.
release:
	$(ODIN) build . -o:speed $(CHECKS) -out:$(BIN)

# Any leak or bad free fails the test that caused it.
test:
	$(ODIN) test parser -debug $(CHECKS) -define:ODIN_TEST_FAIL_ON_BAD_MEMORY=true -out:parser-tests

# Run the tests under AddressSanitizer as well.
sanitize:
	$(ODIN) test parser -debug -sanitize:address $(CHECKS) -out:parser-tests-sanitize

# Fail if the parser or main use raw pointers or turn off bounds checks.
audit:
	@if grep -nE '$(UNSAFE_PATTERN)' $(SAFE_SOURCES); then \
		echo "audit: unsafe construct found"; exit 1; \
	else \
		echo "audit: no raw pointers, transmutes or unchecked access"; \
	fi

check: audit test sanitize

clean:
	rm -rf $(BIN) parser-tests parser-tests-sanitize *.dSYM
