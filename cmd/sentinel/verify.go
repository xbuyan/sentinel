package main

import (
	"context"
	"fmt"
	"os"

	"github.com/xbuyan/sentinel/internal/verification"

	aegisverify "github.com/xbuyan/aegis/verify"
)

// runVerify recomputes the SHA-256 content hash of a file and checks it
// against BOTH Aegis's evidence record AND its Bitcoin anchor status,
// via Aegis's own public verify package — not a reimplementation.
//
// Re-parsing the OTS proof format and doing independent Bitcoin
// verification a second time here was considered and rejected — Aegis's
// hand-rolled OTS parser and block verification logic are exactly the
// kind of complex, security-critical code that must not exist as two
// independently-drifting copies. Aegis exposes a small public package
// (github.com/xbuyan/aegis/verify) specifically so external consumers
// like this one can call the real logic directly.
//
// The report and exit-code logic live in internal/verification so they
// can be tested without the network. Exit codes: 0 proven (content
// matches and the Bitcoin anchor is confirmed), 1 failed, 3 content
// matches but the anchor is pending or absent.
//
// Usage: sentinel verify <file> <aegis-evidence-dir> <aegis-anchor-dir>
func runVerify() (int, error) {
	if len(os.Args) != 5 {
		return verification.ExitFail, fmt.Errorf("usage: sentinel verify <file> <aegis-evidence-dir> <aegis-anchor-dir>")
	}
	filePath, evidenceDir, anchorDir := os.Args[2], os.Args[3], os.Args[4]

	return verification.Run(context.Background(), os.Stdout, filePath, evidenceDir, anchorDir,
		func(ctx context.Context, evidenceDir, anchorDir, contentHash string) (aegisverify.Status, error) {
			return aegisverify.Check(ctx, evidenceDir, anchorDir, contentHash, aegisverify.NewMempoolSource())
		})
}
