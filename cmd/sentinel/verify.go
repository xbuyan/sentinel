package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	aegisverify "github.com/xbuyan/aegis/verify"
)

// runVerify recomputes the SHA-256 content hash of a file and checks it
// against BOTH Aegis's evidence record AND its Bitcoin anchor status,
// via Aegis's own public verify package — not a reimplementation.
//
// This used to independently re-parse Aegis's evidence-record JSON
// format by hand, checking only file integrity, not anchor status at
// all. That was a real, named gap: passing this check never proved the
// evidence was actually confirmed on Bitcoin, only that a record existed
// for it. Re-parsing the OTS proof format and doing independent Bitcoin
// verification a second time here was considered and rejected — Aegis's
// hand-rolled OTS parser and block verification logic are exactly the
// kind of complex, security-critical code that must not exist as two
// independently-drifting copies. Aegis now exposes a small public
// package (github.com/xbuyan/aegis/verify) specifically so external
// consumers like this one can call the real logic directly instead.
//
// Usage: sentinel verify <file> <aegis-evidence-dir> <aegis-anchor-dir>
func runVerify() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: sentinel verify <file> <aegis-evidence-dir> <aegis-anchor-dir>")
	}
	filePath, evidenceDir, anchorDir := os.Args[2], os.Args[3], os.Args[4]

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

	status, err := aegisverify.Check(context.Background(), evidenceDir, anchorDir, contentHash, aegisverify.NewMempoolSource())
	if err != nil {
		return fmt.Errorf("checking against Aegis records: %w", err)
	}

	if !status.ContentFound {
		fmt.Println("FAIL: no Aegis evidence record found for this content hash —")
		fmt.Println("      this file does not match anything Aegis anchored, or has")
		fmt.Println("      been altered since capture.")
		return nil
	}

	fmt.Printf("OK: content matches the Aegis evidence record (original filename: %q)\n", status.Filename)

	switch status.AnchorStatus {
	case aegisverify.AnchorConfirmed:
		fmt.Printf("OK: Bitcoin anchor CONFIRMED at block %d (%s) — this evidence is proven\n",
			status.ConfirmedBlockHeight, status.ConfirmedAt.Format("2006-01-02 15:04:05 MST"))
		fmt.Println("    to have existed no later than that block, independent of Aegis or Sentinel.")
	case aegisverify.AnchorPending:
		fmt.Println("PENDING: an anchor was submitted but has not yet confirmed on Bitcoin.")
		fmt.Println("         This does not mean anything is wrong — Bitcoin confirmation takes")
		fmt.Println("         real time. Run `aegis upgrade` and try again later.")
	case aegisverify.AnchorInvalid:
		fmt.Println("*** FAIL: the Bitcoin anchor is INVALID — its claimed merkle root does not ***")
		fmt.Println("*** match the real block. This is a serious finding: either the stored    ***")
		fmt.Println("*** proof was corrupted, or the calendar server lied. Do not trust this    ***")
		fmt.Println("*** evidence's timestamp claim without further investigation.              ***")
	case aegisverify.AnchorNotFound:
		fmt.Println("NOTE: no anchor was ever submitted for this evidence — content integrity is")
		fmt.Println("      confirmed, but there is no Bitcoin timestamp proof at all.")
	}

	return nil
}

