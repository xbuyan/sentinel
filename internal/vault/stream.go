package vault

import (
	"bytes"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
)

// Streaming encryption uses the age file format (https://age-encryption.org)
// rather than anything built here. Orizu's keypair is a plain Curve25519
// (X25519) key pair, which is exactly what age's X25519 recipients are, so
// the same 32 bytes serve both: the owner encrypts to the public key with no
// secret, and the guardians' reconstructed private key decrypts.
//
// Why age and not a format of our own:
//   - it is audited and has several independent implementations, so a file
//     can still be opened with the standard `age` tool if Sentinel is ever
//     unavailable (see AgeIdentity for the key string that tool wants);
//   - the payload is encrypted in authenticated 64 KiB chunks, so memory use
//     is constant and truncation, reordering and tampering are detected;
//   - the header carries only an ephemeral key, not the owner's public key,
//     so encrypted files are not linkable to one owner key.
//
// The format does not authenticate who encrypted a file: anyone holding the
// public key can produce a valid file. That is the same property the earlier
// sealed-box format had.

// ageMagic begins every age file.
var ageMagic = []byte("age-encryption.org/v1\n")

// IsAgeFile reports whether header (the first bytes of a file) starts like
// an age file. Callers must pass at least len(AgeMagic) bytes.
func IsAgeFile(header []byte) bool { return bytes.HasPrefix(header, ageMagic) }

// AgeMagicLen is how many leading bytes IsAgeFile needs.
func AgeMagicLen() int { return len(ageMagic) }

// AgeRecipient returns the age recipient string ("age1...") for an Orizu
// public key.
func AgeRecipient(pubKey *[32]byte) (string, error) {
	s, err := bech32Encode("age", pubKey[:])
	if err != nil {
		return "", err
	}
	// age's own parser verifies the checksum and the key.
	r, err := age.ParseX25519Recipient(s)
	if err != nil {
		return "", fmt.Errorf("vault: converting public key to an age recipient: %w", err)
	}
	return r.String(), nil
}

// AgeIdentity returns the age secret key string ("AGE-SECRET-KEY-1...") for
// an Orizu private key. This is what the standard `age -d -i` command wants,
// so guardians who have recovered the key can open evidence without Sentinel.
func AgeIdentity(privKey *[32]byte) (string, error) {
	s, err := bech32Encode("age-secret-key-", privKey[:])
	if err != nil {
		return "", err
	}
	s = strings.ToUpper(s)
	if _, err := age.ParseX25519Identity(s); err != nil {
		return "", fmt.Errorf("vault: converting private key to an age identity: %w", err)
	}
	return s, nil
}

// EncryptStream encrypts everything read from src to pubKey in the age
// format and writes it to dst, holding only one chunk in memory at a time.
// No secret material is needed.
func EncryptStream(dst io.Writer, src io.Reader, pubKey *[32]byte) error {
	rs, err := AgeRecipient(pubKey)
	if err != nil {
		return err
	}
	recipient, err := age.ParseX25519Recipient(rs)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	w, err := age.Encrypt(dst, recipient)
	if err != nil {
		return fmt.Errorf("vault: starting encryption: %w", err)
	}
	if _, err := io.Copy(w, src); err != nil {
		return fmt.Errorf("vault: encrypting: %w", err)
	}
	// Close writes the final authenticated chunk; without it the file is
	// truncated and will not decrypt.
	if err := w.Close(); err != nil {
		return fmt.Errorf("vault: finishing encryption: %w", err)
	}
	return nil
}

// DecryptStream decrypts an age file read from src with privKey and writes
// the plaintext to dst. Plaintext is written chunk by chunk, so if the data
// was tampered with or truncated the error only surfaces AFTER earlier
// chunks reached dst: the caller must write dst to a temporary location and
// discard it on any error (cmd/sentinel does this).
func DecryptStream(dst io.Writer, src io.Reader, privKey *[32]byte) error {
	is, err := AgeIdentity(privKey)
	if err != nil {
		return err
	}
	identity, err := age.ParseX25519Identity(is)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	r, err := age.Decrypt(src, identity)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	if _, err := io.Copy(dst, r); err != nil {
		return fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	return nil
}
