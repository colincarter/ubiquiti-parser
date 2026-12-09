// Command ubiquiti-parser parses the sample discovery packet and prints its
// addresses.
package main

import (
	"bufio"
	"fmt"
	"os"

	"github.com/colincarter/ubiquiti-parser/parser"
)

func main() {
	var packet parser.Packet
	if err := parser.ParseInto(&packet, parser.SamplePacket()); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to parse:", err)
		os.Exit(1)
	}

	// Format each line into one reused buffer instead of a new string.
	out := bufio.NewWriter(os.Stdout)
	var line []byte
	for _, address := range packet.Addresses {
		line, _ = address.AppendText(line[:0])
		line = append(line, '\n')
		out.Write(line)
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "Failed to write:", err)
		os.Exit(1)
	}
}
