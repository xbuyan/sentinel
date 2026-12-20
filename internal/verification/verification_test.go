package verification

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	aegisverify "github.com/xbuyan/aegis/verify"
)

func writeFile(t *testing.T, content string) (path, hash string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "evidence.bin")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing test file: %v", err)
	}
	sum := sha256.Sum256([]byte(content))
	return path, hex.EncodeToString(sum[:])
}

func fakeCheck(status aegisverify.Status, err error, gotHash *string) CheckFunc {
	return func(_ context.Context, _, _, contentHash string) (aegisverify.Status, error) {
		if gotHash != nil {
			*gotHash = contentHash
		}
		return status, err
	}
}

func TestRun_ExitCodes(t *testing.T) {
	path, _ := writeFile(t, "some evidence")
	found := aegisverify.Status{ContentFound: true, Filename: "photo.jpg"}

	cases := []struct {
		name     string
		status   aegisverify.Status
		wantCode int
		wantText string
	}{
		{"no record", aegisverify.Status{ContentFound: false, AnchorStatus: aegisverify.AnchorNotFound}, ExitFail, "FAIL: no Aegis evidence record"},
		{"confirmed", withAnchor(found, aegisverify.AnchorConfirmed), ExitProven, "Bitcoin anchor CONFIRMED at block 840000"},
		{"pending", withAnchor(found, aegisverify.AnchorPending), ExitUnproven, "PENDING"},
		{"invalid", withAnchor(found, aegisverify.AnchorInvalid), ExitFail, "the Bitcoin anchor is INVALID"},
		{"never anchored", withAnchor(found, aegisverify.AnchorNotFound), ExitUnproven, "no anchor was ever submitted"},
		{"unknown status", withAnchor(found, aegisverify.AnchorStatus("weird")), ExitFail, "unrecognised anchor status"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			code, err := Run(context.Background(), &out, path, "ev", "an", fakeCheck(c.status, nil, nil))
			if err != nil {
				t.Fatalf("Run returned error: %v", err)
			}
			if code != c.wantCode {
				t.Errorf("exit code = %d, want %d\n%s", code, c.wantCode, out.String())
			}
			if !strings.Contains(out.String(), c.wantText) {
				t.Errorf("output missing %q:\n%s", c.wantText, out.String())
			}
		})
	}
}

func withAnchor(s aegisverify.Status, a aegisverify.AnchorStatus) aegisverify.Status {
	s.AnchorStatus = a
	s.ConfirmedBlockHeight = 840000
	s.ConfirmedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return s
}

func TestRun_OnlyConfirmedIsProven(t *testing.T) {
	path, _ := writeFile(t, "x")
	for _, a := range []aegisverify.AnchorStatus{aegisverify.AnchorPending, aegisverify.AnchorInvalid, aegisverify.AnchorNotFound, "", "anything"} {
		var out bytes.Buffer
		code, _ := Run(context.Background(), &out, path, "ev", "an", fakeCheck(aegisverify.Status{ContentFound: true, AnchorStatus: a}, nil, nil))
		if code == ExitProven {
			t.Errorf("anchor status %q produced exit 0, which must mean proven", a)
		}
	}
}

func TestRun_PassesTheFilesSHA256ToTheChecker(t *testing.T) {
	path, wantHash := writeFile(t, "hash me")
	var got string
	var out bytes.Buffer
	if _, err := Run(context.Background(), &out, path, "ev", "an", fakeCheck(aegisverify.Status{}, nil, &got)); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got != wantHash {
		t.Errorf("checker got hash %s, want %s", got, wantHash)
	}
	if !strings.Contains(out.String(), "Content hash: "+wantHash) {
		t.Errorf("output should print the content hash:\n%s", out.String())
	}
}

func TestRun_MissingFileIsAnErrorWithExitFail(t *testing.T) {
	var out bytes.Buffer
	code, err := Run(context.Background(), &out, filepath.Join(t.TempDir(), "nope"), "ev", "an", fakeCheck(aegisverify.Status{}, nil, nil))
	if err == nil || code != ExitFail {
		t.Fatalf("code=%d err=%v, want ExitFail and an error", code, err)
	}
}

func TestRun_CheckerFailureIsAnErrorWithExitFail(t *testing.T) {
	path, _ := writeFile(t, "x")
	var out bytes.Buffer
	code, err := Run(context.Background(), &out, path, "ev", "an", fakeCheck(aegisverify.Status{}, errors.New("network down"), nil))
	if err == nil || code != ExitFail {
		t.Fatalf("code=%d err=%v, want ExitFail and an error", code, err)
	}
	if !strings.Contains(err.Error(), "network down") {
		t.Errorf("error should wrap the cause: %v", err)
	}
}
