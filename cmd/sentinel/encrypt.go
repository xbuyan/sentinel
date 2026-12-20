package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/xbuyan/sentinel/internal/vault"
)

// pubKeyFile mirrors Orizu's evidence-pubkey.json shape, so Sentinel can
// read the public key Orizu's distribute step already wrote, without
// duplicating that file elsewhere.
type pubKeyFile struct {
	PubKey string `json:"pub_key"`
}

// sealedFile is the LEGACY on-disk shape of encrypted evidence (a JSON
// file holding one NaCl sealed box, base64 encoded, with the owner's public
// key in the clear). Sentinel no longer writes it, because it needed the
// whole file in memory, but `sentinel decrypt` still reads it so evidence
// encrypted by earlier versions stays recoverable.
type sealedFile struct {
	PubKey     string `json:"pub_key"`    // base64
	Ciphertext string `json:"ciphertext"` // base64
}

// runEncrypt reads a plaintext evidence file and the owner's public key
// (as written by Orizu's `orizu distribute`), and writes the evidence
// encrypted in the age format, streaming, so file size is limited by disk
// rather than memory (video evidence works). This needs no secret
// material and is safe to run any time new evidence is captured — see
// internal/vault's package doc for the intended relationship with Aegis's
// capture step.
//
// Usage: sentinel encrypt <evidence-file> <pubkey-file> <output-file>
func runEncrypt() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: sentinel encrypt <evidence-file> <pubkey-file> <output-file>")
	}
	return encryptFile(os.Args[2], os.Args[3], os.Args[4])
}

func encryptFile(evidencePath, pubKeyPath, outputPath string) error {
	pubKey, err := readPubKeyFile(pubKeyPath)
	if err != nil {
		return err
	}

	in, err := os.Open(evidencePath)
	if err != nil {
		return fmt.Errorf("reading evidence file: %w", err)
	}
	defer in.Close()

	if inInfo, err := in.Stat(); err == nil {
		if outInfo, err := os.Stat(outputPath); err == nil && os.SameFile(inInfo, outInfo) {
			return fmt.Errorf("output file is the same file as the evidence file — refusing to overwrite the evidence")
		}
	}

	// 0644: the output is ciphertext only, which is not secret on its own.
	err = writeAtomic(outputPath, 0o644, func(w io.Writer) error {
		return vault.EncryptStream(w, in, &pubKey)
	})
	if err != nil {
		return fmt.Errorf("encrypting evidence: %w", err)
	}

	fmt.Println("Evidence encrypted:", outputPath)
	return nil
}

func readPubKeyFile(path string) ([32]byte, error) {
	var pubKey [32]byte
	data, err := os.ReadFile(path)
	if err != nil {
		return pubKey, fmt.Errorf("reading public key file: %w", err)
	}
	var pkf pubKeyFile
	if err := json.Unmarshal(data, &pkf); err != nil {
		return pubKey, fmt.Errorf("parsing public key file: %w", err)
	}
	b, err := base64.StdEncoding.DecodeString(pkf.PubKey)
	if err != nil || len(b) != 32 {
		return pubKey, fmt.Errorf("public key file has an invalid key (expected 32 bytes base64)")
	}
	copy(pubKey[:], b)
	return pubKey, nil
}
