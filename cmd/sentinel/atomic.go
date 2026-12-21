package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// staleTempAge is how long a leftover temporary file must have gone
// unwritten before it is treated as abandoned. A running encrypt or decrypt
// writes to its temporary file continuously, so an hour without a write
// means the process that made it was killed or lost power.
const staleTempAge = time.Hour

// removeStaleTemps deletes abandoned ".sentinel-*.tmp" files in dir: plain
// files with that name pattern whose last write is more than maxAge before
// now. A killed decrypt can leave one behind holding the plaintext it had
// already decrypted, and nothing else would ever remove it. Anything that
// does not match exactly (other names, directories, links) is left alone,
// and a file that cannot be removed (for instance because another running
// process still has it open) is skipped. It returns the names it removed.
func removeStaleTemps(dir string, now time.Time, maxAge time.Duration) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var removed []string
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() {
			continue
		}
		if !strings.HasPrefix(name, ".sentinel-") || !strings.HasSuffix(name, ".tmp") || len(name) <= len(".sentinel-.tmp") {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) <= maxAge {
			continue
		}
		if os.Remove(filepath.Join(dir, name)) == nil {
			removed = append(removed, name)
		}
	}
	return removed
}

// writeAtomic writes a file by streaming into a temporary file in the same
// directory, syncing it, and renaming it over path only if write returned
// no error. On any failure the temporary file is removed, so a failed or
// tampered decryption never leaves partial plaintext (or a half-written
// ciphertext) at the destination. A process that is killed outright cannot
// clean up after itself, so each call first removes abandoned temporary
// files from the same directory (see removeStaleTemps).
func writeAtomic(path string, perm os.FileMode, write func(w io.Writer) error) (err error) {
	dir := filepath.Dir(path)
	if removed := removeStaleTemps(dir, time.Now(), staleTempAge); len(removed) > 0 {
		fmt.Fprintf(os.Stderr, "sentinel: removed %d leftover temporary file(s) from an interrupted earlier run in %s\n", len(removed), dir)
	}
	tmp, err := os.CreateTemp(dir, ".sentinel-*.tmp")
	if err != nil {
		return fmt.Errorf("creating temporary file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	// Best effort: some platforms have no Unix permission bits.
	_ = tmp.Chmod(perm)

	if err = write(tmp); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("syncing %s: %w", tmpName, err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("closing %s: %w", tmpName, err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("moving finished file into place: %w", err)
	}
	return nil
}
