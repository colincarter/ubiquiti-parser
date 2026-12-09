# TinyGo build. The parser never allocates; `make noheap` proves it by
# building the program with -gc=none (no heap: any code that could
# allocate fails to link) and running it on an emulated Cortex-M
# microcontroller in QEMU.

TINYGO = tinygo
GO     = go
DEVICE = -target=cortex-m-qemu
NOHEAP = $(DEVICE) -gc=none -scheduler=none

.PHONY: all run noheap size test fuzz clean

all: build/ubiquiti-parser

build/ubiquiti-parser: parser/*.go cmd/ubiquiti-parser/*.go
	$(TINYGO) build -o $@ ./cmd/ubiquiti-parser

run: build/ubiquiti-parser
	./build/ubiquiti-parser

noheap:
	$(TINYGO) run $(NOHEAP) ./cmd/ubiquiti-parser

# Code and memory used by the no-heap microcontroller build.
size:
	$(TINYGO) build $(NOHEAP) -size short -o build/ubiquiti-parser.elf ./cmd/ubiquiti-parser

# The tests with Go (and its race detector), with TinyGo on this computer
# and on the emulated microcontroller, then the no-heap build.
test:
	$(GO) vet ./...
	$(GO) test -race ./...
	$(TINYGO) test ./parser
	$(TINYGO) test $(DEVICE) -short ./parser
	$(MAKE) noheap

# Go's built-in fuzzer. FUZZ_TIME=0 runs until stopped.
FUZZ_TIME ?= 60s
fuzz:
	$(GO) test -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZ_TIME) ./parser

clean:
	rm -rf build
