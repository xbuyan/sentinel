package vault

import (
	"bytes"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	pubKey, privKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	plaintext := []byte("this is sensitive evidence content")
	sealed, err := Encrypt(plaintext, pubKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	got, err := Decrypt(sealed, pubKey, privKey)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", got, plaintext)
	}
}

func TestEncrypt_NoPrivateKeyNeeded(t *testing.T) {
	// This test documents the core property Sentinel relies on: Encrypt
	// only ever takes a public key. There is no code path in this
	// function that could accept or require a private key — the owner
	// genuinely cannot decrypt using anything Encrypt touches.
	pubKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	if _, err := Encrypt([]byte("evidence"), pubKey); err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
}

func TestDecrypt_FailsWithWrongPrivateKey(t *testing.T) {
	pubKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}
	_, wrongPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	sealed, err := Encrypt([]byte("evidence"), pubKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	_, err = Decrypt(sealed, pubKey, wrongPriv)
	if err != ErrDecryptionFailed {
		t.Fatalf("expected ErrDecryptionFailed, got %v", err)
	}
}

func TestDecrypt_FailsOnCorruptedCiphertext(t *testing.T) {
	pubKey, privKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	sealed, err := Encrypt([]byte("evidence"), pubKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	corrupted := append([]byte(nil), sealed...)
	corrupted[len(corrupted)/2] ^= 0xFF

	_, err = Decrypt(corrupted, pubKey, privKey)
	if err != ErrDecryptionFailed {
		t.Fatalf("expected ErrDecryptionFailed for corrupted ciphertext, got %v", err)
	}
}

func TestEncrypt_HandlesLargeEvidence(t *testing.T) {
	pubKey, privKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	// 5MB, to confirm this isn't limited to small payloads like Orizu's
	// tiny Alert structs — real evidence files can be substantially
	// larger.
	large := make([]byte, 5*1024*1024)
	if _, err := rand.Read(large); err != nil {
		t.Fatalf("generating test data failed: %v", err)
	}

	sealed, err := Encrypt(large, pubKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	got, err := Decrypt(sealed, pubKey, privKey)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !bytes.Equal(got, large) {
		t.Fatal("decrypted large evidence did not match original")
	}
}

func TestEncrypt_ProducesDifferentCiphertextEachTime(t *testing.T) {
	pubKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key generation failed: %v", err)
	}

	plaintext := []byte("identical evidence content")
	sealed1, err := Encrypt(plaintext, pubKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	sealed2, err := Encrypt(plaintext, pubKey)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	if bytes.Equal(sealed1, sealed2) {
		t.Fatal("expected different ciphertext for repeated encryption of identical plaintext")
	}
}

