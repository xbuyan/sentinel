package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/nacl/box"

	"github.com/xbuyan/sentinel/internal/vault"
)

type testKeys struct {
	pub, priv *[32]byte
	pubFile   string
	privB64   string
}

func newTestKeys(t *testing.T, dir string) testKeys {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(pubKeyFile{PubKey: base64.StdEncoding.EncodeToString(pub[:])})
	pubFile := filepath.Join(dir, "evidence-pubkey.json")
	if err := os.WriteFile(pubFile, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return testKeys{pub: pub, priv: priv, pubFile: pubFile, privB64: base64.StdEncoding.EncodeToString(priv[:])}
}

func writeRandomFile(t *testing.T, path string, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

func noTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sentinel-") {
			t.Errorf("leftover temporary file %s", e.Name())
		}
	}
}

func TestEncryptDecrypt_RoundTripOfALargeFile(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	evidence := filepath.Join(dir, "video.bin")
	want := writeRandomFile(t, evidence, 5<<20+17)

	sealed := filepath.Join(dir, "video.sealed")
	if err := encryptFile(evidence, keys.pubFile, sealed); err != nil {
		t.Fatalf("encryptFile: %v", err)
	}
	raw, _ := os.ReadFile(sealed)
	if !vault.IsAgeFile(raw[:vault.AgeMagicLen()]) {
		t.Fatal("encrypted output is not an age file")
	}
	if bytes.Contains(raw, keys.pub[:]) || strings.Contains(string(raw), base64.StdEncoding.EncodeToString(keys.pub[:])) {
		t.Error("the owner's public key must not appear in the sealed file")
	}

	out := filepath.Join(dir, "video.out")
	if err := decryptFile(sealed, keys.privB64, out); err != nil {
		t.Fatalf("decryptFile: %v", err)
	}
	got, _ := os.ReadFile(out)
	if !bytes.Equal(got, want) {
		t.Fatal("decrypted data differs from the original")
	}
	noTempFiles(t, dir)
}

func TestDecrypt_ReadsLegacyJSONFiles(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	plaintext := []byte("evidence sealed by an earlier Sentinel version")

	ct, err := vault.Encrypt(plaintext, keys.pub)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.MarshalIndent(sealedFile{
		PubKey:     base64.StdEncoding.EncodeToString(keys.pub[:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, "", "  ")
	sealed := filepath.Join(dir, "old.json")
	if err := os.WriteFile(sealed, legacy, 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "old.out")
	if err := decryptFile(sealed, keys.privB64, out); err != nil {
		t.Fatalf("legacy decrypt: %v", err)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, plaintext) {
		t.Fatalf("legacy decrypt = %q", got)
	}
	noTempFiles(t, dir)
}

func TestDecrypt_WrongKeyLeavesNoOutput(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	other := newTestKeys(t, t.TempDir())
	evidence := filepath.Join(dir, "e.bin")
	writeRandomFile(t, evidence, 100000)
	sealed := filepath.Join(dir, "e.sealed")
	if err := encryptFile(evidence, keys.pubFile, sealed); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "e.out")
	if err := decryptFile(sealed, other.privB64, out); err == nil {
		t.Fatal("decrypting with the wrong key succeeded")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("a failed decryption left an output file")
	}
	noTempFiles(t, dir)
}

func TestDecrypt_TamperedFileLeavesNoPlaintextAndKeepsExistingOutput(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	evidence := filepath.Join(dir, "e.bin")
	writeRandomFile(t, evidence, 1<<20)
	sealed := filepath.Join(dir, "e.sealed")
	if err := encryptFile(evidence, keys.pubFile, sealed); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(sealed)
	raw[len(raw)-200] ^= 0x01 // damage a late chunk, after earlier chunks were already decrypted
	if err := os.WriteFile(sealed, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "e.out")
	if err := os.WriteFile(out, []byte("precious earlier output"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := decryptFile(sealed, keys.privB64, out); err == nil {
		t.Fatal("a tampered file decrypted without error")
	}
	if got, _ := os.ReadFile(out); string(got) != "precious earlier output" {
		t.Errorf("a failed decryption changed the existing output file: %q", got)
	}
	noTempFiles(t, dir)
}

func TestDecrypt_TruncatedFileIsRejected(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	evidence := filepath.Join(dir, "e.bin")
	writeRandomFile(t, evidence, 1<<20)
	sealed := filepath.Join(dir, "e.sealed")
	if err := encryptFile(evidence, keys.pubFile, sealed); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(sealed)
	if err := os.WriteFile(sealed, raw[:len(raw)-70000], 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "e.out")
	if err := decryptFile(sealed, keys.privB64, out); err == nil {
		t.Fatal("a truncated file decrypted without error")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("a failed decryption left an output file")
	}
}

func TestDecrypt_GarbageInputGivesAClearError(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	sealed := filepath.Join(dir, "junk")
	if err := os.WriteFile(sealed, []byte("this is not a sealed file"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := decryptFile(sealed, keys.privB64, filepath.Join(dir, "out"))
	if err == nil || !strings.Contains(err.Error(), "neither an age file nor a legacy Sentinel file") {
		t.Fatalf("err = %v", err)
	}
}

func TestEncrypt_RefusesToOverwriteTheEvidenceFile(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	evidence := filepath.Join(dir, "e.bin")
	want := writeRandomFile(t, evidence, 1000)
	if err := encryptFile(evidence, keys.pubFile, evidence); err == nil {
		t.Fatal("encrypting a file onto itself succeeded")
	}
	if got, _ := os.ReadFile(evidence); !bytes.Equal(got, want) {
		t.Fatal("the evidence file was modified")
	}
}

func TestEncrypt_BadPublicKeyLeavesNoOutput(t *testing.T) {
	dir := t.TempDir()
	evidence := filepath.Join(dir, "e.bin")
	writeRandomFile(t, evidence, 1000)
	badKey := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badKey, []byte(`{"pub_key":"aGVsbG8="}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := encryptFile(evidence, badKey, out); err == nil {
		t.Fatal("a 5-byte public key was accepted")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("a failed encryption left an output file")
	}
	noTempFiles(t, dir)
}

// The continuity promise: files Sentinel writes must open with a plain age
// implementation using the key string `sentinel age-identity` prints.
func TestSealedFilesOpenWithAPlainAgeImplementation(t *testing.T) {
	dir := t.TempDir()
	keys := newTestKeys(t, dir)
	evidence := filepath.Join(dir, "e.bin")
	want := writeRandomFile(t, evidence, 300000)
	sealed := filepath.Join(dir, "e.sealed")
	if err := encryptFile(evidence, keys.pubFile, sealed); err != nil {
		t.Fatal(err)
	}

	identStr, err := vault.AgeIdentity(keys.priv)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := age.ParseX25519Identity(identStr)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(sealed)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := age.Decrypt(f, identity)
	if err != nil {
		t.Fatalf("plain age could not open the file: %v", err)
	}
	var got bytes.Buffer
	if _, err := got.ReadFrom(r); err != nil {
		t.Fatalf("reading: %v", err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("plain age produced different data")
	}
}

func TestReadKeyLine(t *testing.T) {
	got, err := readKeyLine(strings.NewReader("  c29tZWtleQ==  \nsecond line\n"))
	if err != nil || got != "c29tZWtleQ==" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := readKeyLine(strings.NewReader("")); err == nil {
		t.Fatal("empty stdin should be an error")
	}
}
