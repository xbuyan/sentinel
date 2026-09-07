package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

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
// Usage: sentinel decrypt <sealed-file> <private-key-base64> <output-file>
func runDecrypt() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: sentinel decrypt <sealed-file> <private-key-base64> <output-file>")
	}
	sealedPath, privKeyB64, outputPath := os.Args[2], os.Args[3], os.Args[4]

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
	fmt.Println("Recommended: re-hash this file and compare it against Aegis's anchored")
	fmt.Println("hash for this evidence, to confirm it matches exactly what was anchored.")
	fmt.Println("(Automated cross-check against Aegis's log is not yet built — see THREAT_MODEL.md.)")
	return nil
}

