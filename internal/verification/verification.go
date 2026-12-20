// Package verification checks a file against Aegis's evidence record and
// Bitcoin anchor, prints a human-readable report, and reports the result
// as an exit code that scripts can rely on.
//
// The logic lives here, rather than in cmd/sentinel, so it can be tested
// with a fake Aegis checker: no network, no Bitcoin, no real evidence
// store. The real checker (cmd/sentinel/verify.go) is Aegis's own public
// verify package, not a reimplementation.
package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	aegisverify "github.com/xbuyan/aegis/verify"
)

// Exit codes returned by Run. A script that releases or trusts evidence
// should treat only ExitProven as success.
const (
	// ExitProven: the content matches an Aegis evidence record AND its
	// Bitcoin anchor is confirmed against a real block.
	ExitProven = 0
	// ExitFail: the check failed. Either no Aegis record matches this
	// content (never anchored, or altered since capture), or the anchor is
	// provably invalid. Run also returns 1 with an error for failures to
	// run the check at all (unreadable file, unreadable store, network).
	ExitFail = 1
	// ExitUnproven: the content matches an Aegis record, but there is no
	// confirmed Bitcoin proof yet (the anchor is pending, or was never
	// submitted). Nothing is wrong, but the timestamp is not proven.
	// Exit code 2 is deliberately skipped: it is conventionally a usage
	// error.
	ExitUnproven = 3
)

// CheckFunc looks up one content hash in Aegis's stores. The real
// implementation calls aegisverify.Check.
type CheckFunc func(ctx context.Context, evidenceDir, anchorDir, contentHash string) (aegisverify.Status, error)

// Run hashes the file at filePath, checks it with check, writes the report
// to w, and returns the exit code. A non-nil error means the check could
// not be run at all; the code is then ExitFail.
func Run(ctx context.Context, w io.Writer, filePath, evidenceDir, anchorDir string, check CheckFunc) (int, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return ExitFail, fmt.Errorf("opening file: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ExitFail, fmt.Errorf("hashing file: %w", err)
	}
	contentHash := hex.EncodeToString(h.Sum(nil))
	fmt.Fprintln(w, "Content hash:", contentHash)

	status, err := check(ctx, evidenceDir, anchorDir, contentHash)
	if err != nil {
		return ExitFail, fmt.Errorf("checking against Aegis records: %w", err)
	}

	if !status.ContentFound {
		fmt.Fprintln(w, "FAIL: no Aegis evidence record found for this content hash —")
		fmt.Fprintln(w, "      this file does not match anything Aegis anchored, or has")
		fmt.Fprintln(w, "      been altered since capture.")
		return ExitFail, nil
	}

	fmt.Fprintf(w, "OK: content matches the Aegis evidence record (original filename: %q)\n", status.Filename)

	switch status.AnchorStatus {
	case aegisverify.AnchorConfirmed:
		fmt.Fprintf(w, "OK: Bitcoin anchor CONFIRMED at block %d (%s) — this evidence is proven\n",
			status.ConfirmedBlockHeight, status.ConfirmedAt.Format("2006-01-02 15:04:05 MST"))
		fmt.Fprintln(w, "    to have existed no later than that block, independent of Aegis or Sentinel.")
		return ExitProven, nil
	case aegisverify.AnchorPending:
		fmt.Fprintln(w, "PENDING: an anchor was submitted but has not yet confirmed on Bitcoin.")
		fmt.Fprintln(w, "         This does not mean anything is wrong — Bitcoin confirmation takes")
		fmt.Fprintln(w, "         real time. Run `aegis upgrade` and try again later.")
		return ExitUnproven, nil
	case aegisverify.AnchorInvalid:
		fmt.Fprintln(w, "*** FAIL: the Bitcoin anchor is INVALID — its claimed merkle root does not ***")
		fmt.Fprintln(w, "*** match the real block. This is a serious finding: either the stored    ***")
		fmt.Fprintln(w, "*** proof was corrupted, or the calendar server lied. Do not trust this    ***")
		fmt.Fprintln(w, "*** evidence's timestamp claim without further investigation.              ***")
		return ExitFail, nil
	case aegisverify.AnchorNotFound:
		fmt.Fprintln(w, "NOTE: no anchor was ever submitted for this evidence — content integrity is")
		fmt.Fprintln(w, "      confirmed, but there is no Bitcoin timestamp proof at all.")
		return ExitUnproven, nil
	default:
		// Never report success for a status this code does not know.
		fmt.Fprintf(w, "FAIL: unrecognised anchor status %q — refusing to treat it as proven.\n", string(status.AnchorStatus))
		return ExitFail, nil
	}
}
