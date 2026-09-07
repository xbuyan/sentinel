package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// aegisEvidenceRecord mirrors the on-disk JSON shape of Aegis's own
// evidence.Evidence type (see github.com/xbuyan/aegis/internal/evidence).
// It is NOT imported from Aegis directly — Go's internal/ package
// visibility rules mean code under internal/ can only be imported from
// within that same module's tree, so a separate module like Sentinel
// cannot import github.com/xbuyan/aegis/internal/evidence at all. This is
// a small, independent struct that reads the same stable JSON file
// format Aegis already writes, field-for-field. If Aegis's evidence.go
// ever changes its JSON tags, this struct needs to be updated to match.
type aegisEvidenceRecord struct {
	ContentHash string    `json:"content_hash"`
	Filename    string    `json:"filename"`
	SizeBytes   int64     `json:"size_bytes"`
	CapturedAt  time.Time `json:"captured_at"`
}

// runVerify recomputes the SHA-256 content hash of a file and checks
// whether Aegis has a matching evidence record for that exact hash —
// mirroring the file-integrity check in Aegis's own `aegis verify`
// command (step 1 of cmd/aegis/verify.go), independently reimplemented
// here since Sentinel cannot import Aegis's internal packages.
//
// This is the automated cross-check named as a placeholder in earlier
// versions of `sentinel decrypt` — intended to run on a file just
// decrypted by `sentinel decrypt`, confirming it is bit-for-bit identical
// to what Aegis anchored, not just that decryption succeeded.
//
// Usage: sentinel verify <file> <aegis-evidence-dir>
func runVerify() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("usage: sentinel verify <file> <aegis-evidence-dir>")
	}
	filePath, evidenceDir := os.Args[2], os.Args[3]

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("opening file: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hashing file: %w", err)
	}
	contentHash := hex.EncodeToString(h.Sum(nil))
	fmt.Println("Content hash:", contentHash)

	recordPath := filepath.Join(evidenceDir, contentHash+".json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("FAIL: no Aegis evidence record found for this content hash —")
			fmt.Println("      this file does not match anything Aegis anchored, or has")
			fmt.Println("      been altered since capture.")
			return nil
		}
		return fmt.Errorf("reading evidence record: %w", err)
	}

	var rec aegisEvidenceRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return fmt.Errorf("parsing evidence record: %w", err)
	}

	fmt.Printf("OK: content matches the Aegis evidence record captured %s (original filename: %q)\n",
		rec.CapturedAt.Format(time.RFC3339), rec.Filename)
	fmt.Println("This confirms the decrypted content is exactly what Aegis anchored —")
	fmt.Println("for the Bitcoin-anchoring confirmation itself, run `aegis verify` separately.")
	return nil
}

