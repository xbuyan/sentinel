// Package vault implements Sentinel's core operation: encrypting evidence
// at rest to an owner's public key, and decrypting it once guardians have
// reconstructed the matching private key via Orizu.
//
// This closes a gap Aegis has documented as a deliberate deferral since
// its own THREAT_MODEL.md: Aegis proves evidence is real (hash + Bitcoin
// timestamp) but never encrypts it at rest. Sentinel doesn't replace that
// — it wraps around it. The intended flow is: capture evidence, let Aegis
// hash/log/anchor the original file first (so its existence and integrity
// are provable independently of anything Sentinel does), then encrypt
// that same file with Encrypt. Later, after Decrypt, re-hashing the
// output and comparing it to Aegis's anchored hash confirms the decrypted
// content is exactly what was anchored — Aegis's integrity chain survives
// fully intact, with Sentinel only adding confidentiality on top.
//
// The cryptography here is the same NaCl anonymous sealed box already
// used throughout Orizu's alert package — chosen again deliberately for
// consistency and because it's audited, not hand-rolled. See
// internal/alert in the Orizu repo for the sibling implementation this
// mirrors.
package vault

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/nacl/box"
)

// Sentinel errors returned by this package.
var (
	// ErrDecryptionFailed is returned when Decrypt cannot open the sealed
	// evidence — wrong key pair, or corrupted/tampered ciphertext.
	ErrDecryptionFailed = errors.New("vault: failed to decrypt evidence (wrong key or corrupted data)")
)

// Encrypt seals plaintext to pubKey using an anonymous sealed box. No
// secret material is needed to call this — it's safe for the owner to run
// routinely, any time new evidence is captured, using only the public key
// persisted by Orizu's distribute step.
func Encrypt(plaintext []byte, pubKey *[32]byte) ([]byte, error) {
	return box.SealAnonymous(nil, plaintext, pubKey, rand.Reader)
}

// Decrypt opens a sealed evidence blob using the matching key pair. This
// only becomes possible once guardians have reconstructed privKey via
// Orizu's recovery ceremony (cmd/orizu-guardian recover) — it is never
// something the owner alone can do, by design.
func Decrypt(sealed []byte, pubKey, privKey *[32]byte) ([]byte, error) {
	plaintext, ok := box.OpenAnonymous(nil, sealed, pubKey, privKey)
	if !ok {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

