package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/xbuyan/sentinel/internal/vault"
)

// runDecrypt reads a sealed evidence file (produced by `sentinel encrypt`)
// and the private key reconstructed by guardians via `orizu-guardian
// recover`, and writes the decrypted evidence to outputPath.
//
// Two formats are read: the current age format (detected by its header)
// and the legacy JSON sealed-box format written by earlier versions. The
// output is written to a temporary file and moved into place only after
// everything has been verified, so a wrong key or tampered file never
// leaves partial plaintext behind.
//
// The private key argument can be either the base64 key itself, or "-"
// to read it from stdin instead. The "-" form is recommended and is what
// `orizu-guardian recover` documents in its own usage message: piping the
// key directly from one command to the other means it never appears as a
// command-line argument (which would otherwise be visible to any other
// user on the machine via `ps` while the command runs) and never sits in
// shell history.
//
// Usage:
//
//	sentinel decrypt <sealed-file> <private-key-base64> <output-file>
//	sentinel decrypt <sealed-file> - <output-file>   (reads key from stdin)
//
// Recommended piped form:
//
//	orizu-guardian recover p1.json p2.json p3.json | sentinel decrypt sealed.dat - output.mp4
func runDecrypt() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: sentinel decrypt <sealed-file> <private-key-base64-or-dash> <output-file>")
	}
	sealedPath, privKeyArg, outputPath := os.Args[2], os.Args[3], os.Args[4]

	privKeyB64, err := resolvePrivateKeyArg(privKeyArg)
	if err != nil {
		return err
	}
	if err := decryptFile(sealedPath, privKeyB64, outputPath); err != nil {
		return err
	}

	fmt.Println("Evidence decrypted:", outputPath)
	fmt.Println("Run `sentinel verify` to confirm this matches what Aegis anchored, including")
	fmt.Println("its Bitcoin anchor status:")
	fmt.Println("  sentinel verify", outputPath, "<aegis-evidence-dir> <aegis-anchor-dir>")
	return nil
}

func parsePrivateKey(b64 string) ([32]byte, error) {
	var privKey [32]byte
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return privKey, fmt.Errorf("private key must be 32 bytes, base64-encoded (this is what orizu-guardian recover prints)")
	}
	copy(privKey[:], b)
	return privKey, nil
}

func decryptFile(sealedPath, privKeyB64, outputPath string) error {
	privKey, err := parsePrivateKey(privKeyB64)
	if err != nil {
		return err
	}

	in, err := os.Open(sealedPath)
	if err != nil {
		return fmt.Errorf("reading sealed file: %w", err)
	}
	defer in.Close()

	r := bufio.NewReader(in)
	header, _ := r.Peek(vault.AgeMagicLen())

	if vault.IsAgeFile(header) {
		err = writeAtomic(outputPath, 0o600, func(w io.Writer) error {
			return vault.DecryptStream(w, r, &privKey)
		})
		if err != nil {
			return fmt.Errorf("decrypting evidence: %w", err)
		}
		return nil
	}
	return decryptLegacy(r, &privKey, outputPath)
}

// decryptLegacy opens the JSON sealed-box format written by earlier
// versions. Those files were always small enough to hold in memory.
func decryptLegacy(r io.Reader, privKey *[32]byte, outputPath string) error {
	sealedData, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("reading sealed file: %w", err)
	}
	var sf sealedFile
	if err := json.Unmarshal(sealedData, &sf); err != nil {
		return fmt.Errorf("parsing sealed file (it is neither an age file nor a legacy Sentinel file): %w", err)
	}

	pubKeyBytes, err := base64.StdEncoding.DecodeString(sf.PubKey)
	if err != nil || len(pubKeyBytes) != 32 {
		return fmt.Errorf("sealed file has an invalid public key")
	}
	var pubKey [32]byte
	copy(pubKey[:], pubKeyBytes)

	ciphertext, err := base64.StdEncoding.DecodeString(sf.Ciphertext)
	if err != nil {
		return fmt.Errorf("sealed file has invalid ciphertext encoding: %w", err)
	}

	plaintext, err := vault.Decrypt(ciphertext, &pubKey, privKey)
	if err != nil {
		return fmt.Errorf("decrypting evidence: %w", err)
	}

	err = writeAtomic(outputPath, 0o600, func(w io.Writer) error {
		_, err := w.Write(plaintext)
		return err
	})
	if err != nil {
		return fmt.Errorf("writing decrypted evidence: %w", err)
	}
	return nil
}

// resolvePrivateKeyArg returns arg unchanged unless it is exactly "-", in
// which case it reads and returns a single trimmed line from stdin
// instead — the mechanism that makes piping from `orizu-guardian recover`
// possible without the key ever becoming a literal command-line argument.
func resolvePrivateKeyArg(arg string) (string, error) {
	return resolveKey(arg, os.Stdin, os.Stderr)
}

// keyOnCommandLineWarning is printed when the key is given as an argument
// instead of "-". The key still works; the warning is about where it ends up.
const keyOnCommandLineWarning = "sentinel: warning: the private key was given on the command line, where other users of this machine can see it while the command runs and where your shell keeps it in its history.\n" +
	"Pass \"-\" in its place and pipe the key in instead, for example:\n" +
	"  orizu-guardian recover <share files> | sentinel decrypt <sealed-file> - <output-file>"

// resolveKey is resolvePrivateKeyArg with its input and warning output
// passed in, so tests can drive it.
func resolveKey(arg string, stdin io.Reader, warn io.Writer) (string, error) {
	if arg != "-" {
		fmt.Fprintln(warn, keyOnCommandLineWarning)
		return arg, nil
	}
	return readKeyLine(stdin)
}

func readKeyLine(in io.Reader) (string, error) {
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("reading private key from stdin: %w", err)
	}
	return strings.TrimSpace(line), nil
}
