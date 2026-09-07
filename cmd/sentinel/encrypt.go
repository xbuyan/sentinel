package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	"github.com/xbuyan/sentinel/internal/vault"
)

// sealedFile is the on-disk shape of encrypted evidence. It deliberately
// embeds the public key used to encrypt it — that key is not secret, and
// embedding it means `sentinel decrypt` only needs the sealed file plus a
// private key, rather than requiring the caller to separately track and
// re-supply which public key was used for which file.
type sealedFile struct {
	PubKey     string `json:"pub_key"`    // base64
	Ciphertext string `json:"ciphertext"` // base64
}

// pubKeyFile mirrors Orizu's cmd/orizu/evidence-pubkey.json shape, so
// Sentinel can read the public key Orizu's distribute step already wrote,
// without duplicating that file elsewhere.
type pubKeyFile struct {
	PubKey string `json:"pub_key"`
}

// runEncrypt reads a plaintext evidence file and the owner's public key
// (as written by Orizu's `orizu distribute`), encrypts it, and writes a
// self-contained sealed file. This needs no secret material and is safe
// to run any time new evidence is captured — see internal/vault's
// package doc for the intended relationship with Aegis's capture step.
//
// Usage: sentinel encrypt <evidence-file> <pubkey-file> <output-file>
func runEncrypt() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: sentinel encrypt <evidence-file> <pubkey-file> <output-file>")
	}
	evidencePath, pubKeyPath, outputPath := os.Args[2], os.Args[3], os.Args[4]

	plaintext, err := os.ReadFile(evidencePath)
	if err != nil {
		return fmt.Errorf("reading evidence file: %w", err)
	}

	pubKeyData, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return fmt.Errorf("reading public key file: %w", err)
	}
	var pkf pubKeyFile
	if err := json.Unmarshal(pubKeyData, &pkf); err != nil {
		return fmt.Errorf("parsing public key file: %w", err)
	}
	pubKeyBytes, err := base64.StdEncoding.DecodeString(pkf.PubKey)
	if err != nil || len(pubKeyBytes) != 32 {
		return fmt.Errorf("public key file has an invalid key (expected 32 bytes base64)")
	}
	var pubKey [32]byte
	copy(pubKey[:], pubKeyBytes)

	sealed, err := vault.Encrypt(plaintext, &pubKey)
	if err != nil {
		return fmt.Errorf("encrypting evidence: %w", err)
	}

	out := sealedFile{
		PubKey:     pkf.PubKey,
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	}
	outData, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding sealed file: %w", err)
	}
	if err := os.WriteFile(outputPath, outData, 0o644); err != nil {
		// 0644: the output contains only ciphertext and a public key,
		// neither of which is secret on its own.
		return fmt.Errorf("writing sealed file: %w", err)
	}

	fmt.Println("Evidence encrypted:", outputPath)
	return nil
}

