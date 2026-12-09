## libFuzzer entry point: `nimble fuzz`. Parses each input and checks what
## must hold for any input. AddressSanitizer watches every memory access.
##
## The one place that needs `ptr` and C interop: libFuzzer calls in from C
## with a raw pointer and length. Everything after `toOpenArray` is checked.

import ubiquiti

proc check(input: openArray[byte]) =
  let packet =
    try: parse(input)
    except ParseError: return # the only exception parse may raise

  doAssert int(packet.header.length) <= input.len - HeaderSize
  doAssert packet.protocol != v1 or packet.addresses.len == 0
  for i, a in packet.addresses:
    for b in packet.addresses[i + 1 .. ^1]:
      doAssert a != b, "duplicate address"
    doAssert len($a) <= 36

proc NimMain() {.importc.}

proc LLVMFuzzerInitialize(argc: ptr cint; argv: ptr ptr cstring): cint {.exportc.} =
  NimMain()
  0

proc LLVMFuzzerTestOneInput(data: ptr UncheckedArray[byte]; size: csize_t): cint {.exportc.} =
  if size > 0:
    check(data.toOpenArray(0, int(size) - 1))
  else:
    check([])
  0
