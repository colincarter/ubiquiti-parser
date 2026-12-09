// Parses the sample discovery packet and prints its addresses.

module Main {
  import opened Ubiquiti
  import Sample

  method Main() {
    match Parse(Sample.SamplePacket)
    case Ok(packet) =>
      for i := 0 to |packet.addresses| {
        print Image(packet.addresses[i]), "\n";
      }
    case Err(kind, detail) =>
      print "Failed to parse: ", Describe(kind, detail), "\n";
  }
}
