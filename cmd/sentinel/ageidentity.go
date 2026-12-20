package main

import (
	"fmt"
	"os"

	"github.com/xbuyan/sentinel/internal/vault"
)

// runAgeIdentity converts the base64 private key printed by `orizu-guardian
// recover` into the "AGE-SECRET-KEY-1..." string the standard `age` tool
// expects, so guardians can open Sentinel's evidence files even if Sentinel
// itself is unavailable:
//
//	orizu-guardian recover p1.json p2.json p3.json | sentinel age-identity - > key.txt
//	age -d -i key.txt -o evidence.mp4 evidence.sealed
//
// The key is read from stdin ("-") or given as an argument, exactly like
// `sentinel decrypt`; the result goes to stdout only. Anyone who holds the
// output holds the private key, so treat it as one.
//
// Usage: sentinel age-identity <private-key-base64-or-dash>
func runAgeIdentity() error {
	if len(os.Args) != 3 {
		return fmt.Errorf("usage: sentinel age-identity <private-key-base64-or-dash>")
	}
	b64, err := resolvePrivateKeyArg(os.Args[2])
	if err != nil {
		return err
	}
	privKey, err := parsePrivateKey(b64)
	if err != nil {
		return err
	}
	identity, err := vault.AgeIdentity(&privKey)
	if err != nil {
		return err
	}
	fmt.Println(identity)
	return nil
}
