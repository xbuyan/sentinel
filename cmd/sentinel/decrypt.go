package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/xbuyan/sentinel/internal/vault"
)

// runDecrypt reads a sealed evidence file (produced by `sentinel encrypt`)
// and the private key reconstructed by guardians via `orizu-guardian
// recover`, and writes the decrypted evidence to outputPath.
//
// The public key needed to open the seal is read from the sealed file
// itself — see sealedFile's doc comment — so this command only needs the
// sealed file and the recovered private key.
//
// The private key argument can be either the base64 key itself, or "-"
// to read it from stdin instead. The "-" form is recommended and is what
// `orizu-guardian recover` documents in its own usage message: piping the
// key directly from one command to the other means it never appears as a
// command-line argument (which would otherwise be visible to any other
// user on the machine via `ps` while the command runs) and never sits in
// shell history.
//
// Usage:
//
//	sentinel decrypt <sealed-file> <private-key-base64> <output-file>
//	sentinel decrypt <sealed-file> - <output-file>   (reads key from stdin)
//
// Recommended piped form:
//
//	orizu-guardian recover p1.json p2.json p3.json | sentinel decrypt sealed.json - output.txt
func runDecrypt() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: sentinel decrypt <sealed-file> <private-key-base64-or-dash> <output-file>")
	}
	sealedPath, privKeyArg, outputPath := os.Args[2], os.Args[3], os.Args[4]

	privKeyB64, err := resolvePrivateKeyArg(privKeyArg)
	if err != nil {
		return err
	}

	sealedData, err := os.ReadFile(sealedPath)
	if err != nil {
		return fmt.Errorf("reading sealed file: %w", err)
	}
	var sf sealedFile
	if err := json.Unmarshal(sealedData, &sf); err != nil {
		return fmt.Errorf("parsing sealed file: %w", err)
	}

	pubKeyBytes, err := base64.StdEncoding.DecodeString(sf.PubKey)
	if err != nil || len(pubKeyBytes) != 32 {
		return fmt.Errorf("sealed file has an invalid public key")
	}
	var pubKey [32]byte
	copy(pubKey[:], pubKeyBytes)

	privKeyBytes, err := base64.StdEncoding.DecodeString(privKeyB64)
	if err != nil || len(privKeyBytes) != 32 {
		return fmt.Errorf("private key must be 32 bytes, base64-encoded (this is what orizu-guardian recover prints)")
	}
	var privKey [32]byte
	copy(privKey[:], privKeyBytes)

	ciphertext, err := base64.StdEncoding.DecodeString(sf.Ciphertext)
	if err != nil {
		return fmt.Errorf("sealed file has invalid ciphertext encoding: %w", err)
	}

	plaintext, err := vault.Decrypt(ciphertext, &pubKey, &privKey)
	if err != nil {
		return fmt.Errorf("decrypting evidence: %w", err)
	}

	if err := os.WriteFile(outputPath, plaintext, 0o600); err != nil {
		return fmt.Errorf("writing decrypted evidence: %w", err)
	}

	fmt.Println("Evidence decrypted:", outputPath)
	fmt.Println("Run `sentinel verify` to confirm this matches what Aegis anchored, including")
	fmt.Println("its Bitcoin anchor status:")
	fmt.Println("  sentinel verify", outputPath, "<aegis-evidence-dir> <aegis-anchor-dir>")
	return nil
}

// resolvePrivateKeyArg returns arg unchanged unless it is exactly "-", in
// which case it reads and returns a single trimmed line from stdin
// instead — the mechanism that makes piping from `orizu-guardian recover`
// possible without the key ever becoming a literal command-line argument.
func resolvePrivateKeyArg(arg string) (string, error) {
	if arg != "-" {
		return arg, nil
	}
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("reading private key from stdin: %w", err)
	}
	return strings.TrimSpace(line), nil
}

