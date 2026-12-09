## Parses the sample discovery packet and prints its addresses.

import ubiquiti
import ubiquiti/sample

proc main(): int =
  try:
    for address in parse(samplePacket).addresses:
      echo address
    result = 0
  except ParseError as e:
    try:
      stderr.writeLine "Failed to parse: ", e.msg
    except IOError:
      discard
    result = 1

when isMainModule:
  quit main()
