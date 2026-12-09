// Command ubiquiti-parser parses the sample discovery packet and prints its
// addresses. It never allocates, so it runs with TinyGo's -gc=none on a
// microcontroller (`make noheap`) as well as on a computer.
package main

import (
	"os"

	"github.com/colincarter/ubiquiti-parser/parser"
)

// A global rather than a local, so its size never depends on the device's
// stack.
var packet parser.Packet

func main() {
	data := parser.SamplePacket()
	if err := parser.Parse(&packet, data[:]); err != nil {
		var text parser.Text
		text.AddString("Failed to parse: ")
		message := packet.ErrorText(err)
		text.Add(message.Bytes())
		text.AddByte('\n')
		os.Stderr.Write(text.Bytes())
		os.Exit(1)
	}
	for _, address := range packet.Addresses() {
		text := address.Text()
		text.AddByte('\n')
		os.Stdout.Write(text.Bytes())
	}
}
