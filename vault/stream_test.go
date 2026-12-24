package vault

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/nacl/box"
)

func newKeys(t *testing.T) (pub, priv *[32]byte) {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

// The whole design rests on Orizu's NaCl key pair being usable as an age
// key pair. These tests pin that against age's own parsers.
func TestAgeKeyConversion_MatchesAgesOwnDerivation(t *testing.T) {
	for i := 0; i < 50; i++ {
		pub, priv := newKeys(t)

		identStr, err := AgeIdentity(priv)
		if err != nil {
			t.Fatalf("AgeIdentity: %v", err)
		}
		if !strings.HasPrefix(identStr, "AGE-SECRET-KEY-1") {
			t.Fatalf("identity %q lacks the age secret-key prefix", identStr)
		}
		identity, err := age.ParseX25519Identity(identStr)
		if err != nil {
			t.Fatalf("age rejected our identity: %v", err)
		}

		recStr, err := AgeRecipient(pub)
		if err != nil {
			t.Fatalf("AgeRecipient: %v", err)
		}
		if !strings.HasPrefix(recStr, "age1") {
			t.Fatalf("recipient %q lacks the age prefix", recStr)
		}
		// age derives the public key from the private key itself; it must
		// equal the NaCl public key we encode independently.
		if got := identity.Recipient().String(); got != recStr {
			t.Fatalf("age derives recipient %s from the private key, but the NaCl public key converts to %s", got, recStr)
		}
	}
}

func TestStream_RoundTripAcrossManyChunks(t *testing.T) {
	pub, priv := newKeys(t)
	// 3 MiB + 123 bytes: many 64 KiB chunks and a short final chunk.
	plaintext := make([]byte, 3<<20+123)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	var sealed bytes.Buffer
	if err := EncryptStream(&sealed, bytes.NewReader(plaintext), pub); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	if !IsAgeFile(sealed.Bytes()[:AgeMagicLen()]) {
		t.Fatal("output does not start with the age header")
	}
	if bytes.Contains(sealed.Bytes()[:512], pub[:]) {
		t.Error("the owner's public key must not appear in the file header")
	}

	var got bytes.Buffer
	if err := DecryptStream(&got, bytes.NewReader(sealed.Bytes()), priv); err != nil {
		t.Fatalf("DecryptStream: %v", err)
	}
	if !bytes.Equal(got.Bytes(), plaintext) {
		t.Fatal("round trip changed the data")
	}
}

func TestStream_EmptyAndTinyInputs(t *testing.T) {
	pub, priv := newKeys(t)
	for _, n := range []int{0, 1, 65535, 65536, 65537} {
		plaintext := bytes.Repeat([]byte{0xAB}, n)
		var sealed, got bytes.Buffer
		if err := EncryptStream(&sealed, bytes.NewReader(plaintext), pub); err != nil {
			t.Fatalf("n=%d encrypt: %v", n, err)
		}
		if err := DecryptStream(&got, &sealed, priv); err != nil {
			t.Fatalf("n=%d decrypt: %v", n, err)
		}
		if !bytes.Equal(got.Bytes(), plaintext) {
			t.Fatalf("n=%d: round trip changed the data", n)
		}
	}
}

func TestStream_WrongKeyFails(t *testing.T) {
	pub, _ := newKeys(t)
	_, otherPriv := newKeys(t)
	var sealed bytes.Buffer
	if err := EncryptStream(&sealed, strings.NewReader("evidence"), pub); err != nil {
		t.Fatal(err)
	}
	err := DecryptStream(io.Discard, &sealed, otherPriv)
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("err = %v, want ErrDecryptionFailed", err)
	}
}

func TestStream_TamperedPayloadIsDetected(t *testing.T) {
	pub, priv := newKeys(t)
	plaintext := bytes.Repeat([]byte("evidence "), 50000) // several chunks
	var sealed bytes.Buffer
	if err := EncryptStream(&sealed, bytes.NewReader(plaintext), pub); err != nil {
		t.Fatal(err)
	}
	data := sealed.Bytes()
	data[len(data)-100] ^= 0x01 // flip one bit near the end

	err := DecryptStream(io.Discard, bytes.NewReader(data), priv)
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("err = %v, want ErrDecryptionFailed", err)
	}
}

func TestStream_TruncationIsDetected(t *testing.T) {
	pub, priv := newKeys(t)
	plaintext := bytes.Repeat([]byte("evidence "), 50000)
	var sealed bytes.Buffer
	if err := EncryptStream(&sealed, bytes.NewReader(plaintext), pub); err != nil {
		t.Fatal(err)
	}
	data := sealed.Bytes()
	// Cut exactly at a chunk boundary after the header: the classic
	// truncation attack a naive chunked format would accept.
	cut := bytes.Index(data, []byte("\n---")) // end of header line start
	if cut < 0 {
		t.Fatal("could not locate the header end")
	}
	for _, n := range []int{len(data) - 1, len(data) - 16, len(data) / 2, cut + 80} {
		err := DecryptStream(io.Discard, bytes.NewReader(data[:n]), priv)
		if err == nil {
			t.Fatalf("a file cut to %d of %d bytes decrypted without error", n, len(data))
		}
	}
}

func TestStream_SameInputGivesDifferentCiphertext(t *testing.T) {
	pub, _ := newKeys(t)
	var a, b bytes.Buffer
	_ = EncryptStream(&a, strings.NewReader("same"), pub)
	_ = EncryptStream(&b, strings.NewReader("same"), pub)
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("two encryptions of the same data were identical")
	}
}

func TestIsAgeFile_RejectsLegacyJSON(t *testing.T) {
	if IsAgeFile([]byte("{\n  \"pub_key\": \"...\"")) {
		t.Fatal("legacy JSON sealed files must not be detected as age files")
	}
}
