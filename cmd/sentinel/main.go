// Command sentinel encrypts evidence at rest to an owner's public key,
// and decrypts it once guardians have reconstructed the matching private
// key via Orizu's recovery ceremony.
//
// See internal/vault for why this exists and how it relates to Aegis and
// Orizu — Sentinel is deliberately the connective piece between the two,
// not a replacement for either.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "encrypt":
		err = runEncrypt()
	case "decrypt":
		err = runDecrypt()
	case "verify":
		err = runVerify()
	default:
		usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  sentinel encrypt <evidence-file> <pubkey-file> <output-file>")
	fmt.Fprintln(os.Stderr, "  sentinel decrypt <sealed-file> <private-key-base64> <output-file>")
	fmt.Fprintln(os.Stderr, "  sentinel verify <file> <aegis-evidence-dir> <aegis-anchor-dir>")
}

