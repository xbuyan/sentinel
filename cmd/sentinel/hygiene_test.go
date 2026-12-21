package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTemp(t *testing.T, dir, name string, age time.Duration) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("plaintext decrypted so far"), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(p, when, when); err != nil {
		t.Fatal(err)
	}
	return p
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func TestRemoveStaleTemps_RemovesOnlyOldMatchingFiles(t *testing.T) {
	dir := t.TempDir()
	oldTemp := makeTemp(t, dir, ".sentinel-123456.tmp", 3*time.Hour)
	freshTemp := makeTemp(t, dir, ".sentinel-654321.tmp", time.Minute)
	oldOtherExt := makeTemp(t, dir, ".sentinel-123456.txt", 3*time.Hour)
	oldNoPrefix := makeTemp(t, dir, "sentinel-123456.tmp", 3*time.Hour)
	oldBare := makeTemp(t, dir, ".sentinel-.tmp", 3*time.Hour)
	userFile := makeTemp(t, dir, "evidence.mp4", 3*time.Hour)
	oldDir := filepath.Join(dir, ".sentinel-dir.tmp")
	if err := os.Mkdir(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}

	removed := removeStaleTemps(dir, time.Now(), staleTempAge)
	if len(removed) != 1 || removed[0] != ".sentinel-123456.tmp" {
		t.Fatalf("removed %v, want only .sentinel-123456.tmp", removed)
	}
	if exists(oldTemp) {
		t.Fatal("the stale temporary file should be gone")
	}
	for _, p := range []string{freshTemp, oldOtherExt, oldNoPrefix, oldBare, userFile, oldDir} {
		if !exists(p) {
			t.Fatalf("%s must not be removed", filepath.Base(p))
		}
	}
}

func TestRemoveStaleTemps_LeavesSymlinksAlone(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.dat")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".sentinel-link.tmp")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if removed := removeStaleTemps(dir, time.Now().Add(24*time.Hour), time.Hour); len(removed) != 0 {
		t.Fatalf("removed %v, want nothing", removed)
	}
	if !exists(link) || !exists(target) {
		t.Fatal("the link and its target must both survive")
	}
}

func TestRemoveStaleTemps_MissingDirectoryIsFine(t *testing.T) {
	if removed := removeStaleTemps(filepath.Join(t.TempDir(), "nope"), time.Now(), time.Hour); len(removed) != 0 {
		t.Fatalf("removed %v from a missing directory", removed)
	}
}

func TestWriteAtomic_ClearsAbandonedTempsButNotLiveOnes(t *testing.T) {
	dir := t.TempDir()
	abandoned := makeTemp(t, dir, ".sentinel-aaaa.tmp", 2*time.Hour)
	live := makeTemp(t, dir, ".sentinel-bbbb.tmp", time.Second)

	out := filepath.Join(dir, "out.dat")
	err := writeAtomic(out, 0o600, func(w io.Writer) error {
		_, err := w.Write([]byte("hello"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if exists(abandoned) {
		t.Fatal("the abandoned temporary file should have been removed")
	}
	if !exists(live) {
		t.Fatal("a recently written temporary file may belong to a running process and must stay")
	}
	if got, _ := os.ReadFile(out); string(got) != "hello" {
		t.Fatalf("output = %q", got)
	}
}

func TestDecrypt_RemovesATempLeftByAnInterruptedRun(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	evidence := filepath.Join(dir, "evidence.bin")
	writeRandomFile(t, evidence, 1000)
	sealed := filepath.Join(dir, "evidence.sealed")
	if err := encryptFile(evidence, keys.pubFile, sealed); err != nil {
		t.Fatal(err)
	}
	leftover := makeTemp(t, dir, ".sentinel-killed.tmp", 5*time.Hour)

	if err := decryptFile(sealed, keys.privB64, filepath.Join(dir, "out.bin")); err != nil {
		t.Fatal(err)
	}
	if exists(leftover) {
		t.Fatal("decrypt should have cleared the leftover temporary file")
	}
}

func TestResolveKey_WarnsWhenTheKeyIsOnTheCommandLine(t *testing.T) {
	var warn bytes.Buffer
	got, err := resolveKey("c29tZWtleQ==", strings.NewReader("ignored"), &warn)
	if err != nil || got != "c29tZWtleQ==" {
		t.Fatalf("resolveKey = %q, %v", got, err)
	}
	for _, want := range []string{"command line", "history", `"-"`} {
		if !strings.Contains(warn.String(), want) {
			t.Fatalf("warning missing %q:\n%s", want, warn.String())
		}
	}
}

func TestResolveKey_PipedKeyGivesNoWarning(t *testing.T) {
	var warn bytes.Buffer
	got, err := resolveKey("-", strings.NewReader("  c29tZWtleQ==  \n"), &warn)
	if err != nil || got != "c29tZWtleQ==" {
		t.Fatalf("resolveKey = %q, %v", got, err)
	}
	if warn.Len() != 0 {
		t.Fatalf("no warning expected for the piped form, got %q", warn.String())
	}
}
