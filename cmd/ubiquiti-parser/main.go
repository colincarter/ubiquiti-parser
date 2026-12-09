// Command ubiquiti-parser parses the sample discovery packet and prints its
// addresses.
package main

import (
	"fmt"
	"os"

	"github.com/colincarter/ubiquiti-parser/parser"
)

func main() {
	packet, err := parser.Parse(parser.SamplePacket())
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to parse:", err)
		os.Exit(1)
	}

	for _, address := range packet.Addresses {
		fmt.Println(address)
	}
}
