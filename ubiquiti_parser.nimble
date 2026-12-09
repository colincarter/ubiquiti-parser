# Package

version       = "0.1.0"
author        = "Colin Carter"
description   = "Parser for Ubiquiti device discovery packets"
license       = "MIT"
srcDir        = "src"
installExt    = @["nim"]
bin           = @["ubiquiti_parser"]

# Dependencies

requires "nim >= 2.4.0"

# Tasks. `nimble test` runs tests/test_*.nim with the checks in config.nims.

const
  llvm = "/opt/homebrew/opt/llvm/bin/clang"
  # Nim's own allocator hides allocations from AddressSanitizer, so use malloc.
  sanitize = "--cc:clang -d:useMalloc --debugger:native " &
             "--passC:-fsanitize=address,undefined --passC:-fno-sanitize-recover=all " &
             "--passL:-fsanitize=address,undefined"

task sanitize, "Run the tests under AddressSanitizer and UndefinedBehaviorSanitizer":
  exec "nim c -r " & sanitize & " -o:tests-sanitize tests/test_parser.nim"

task fuzz, "Fuzz the parser with libFuzzer for 60 seconds (Homebrew LLVM)":
  exec "nim c --noMain -d:useMalloc --debugger:native --cc:clang " &
       "--clang.exe:" & llvm & " --clang.linkerexe:" & llvm & " " &
       "--passC:-fsanitize=fuzzer,address --passL:-fsanitize=fuzzer,address " &
       "-o:fuzz/fuzz fuzz/fuzz.nim"
  exec "mkdir -p fuzz-corpus"
  exec "fuzz/fuzz -max_total_time=60 fuzz-corpus"
