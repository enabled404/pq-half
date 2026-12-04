// Package transparency implements the pq-half transparency log: an
// append-only, hash-chained JSONL log of proof bundles.
//
// Each line is one Entry: the bundle fingerprint, grade and host, a
// timestamp, the previous entry's hash, and the entry hash. The entry
// hash is SHA-256 over the canonical JSON of the entry with the
// entry_hash field removed, so it covers every other field including
// the previous hash. Tampering with any byte of any entry breaks that
// entry's hash, and tampering with a hash breaks the link to the next
// entry, so any change anywhere in the file is caught by Verify.
//
// The genesis entry has prev_hash "". The log lives at
// ~/.config/pq-half/log.jsonl by default (the same config directory as
// the signing key) and can be overridden per command with --log.
//
// Append verifies the bundle with the existing bundle.Verify logic
// first and refuses invalid bundles. Verify recomputes the whole
// chain. A missing or empty log verifies as 0 entries, not an error:
// there is simply nothing logged yet.
//
// The log is single-writer: concurrent appends from two processes are
// not coordinated.
package transparency

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/enabled404/pq-half/internal/bundle"
)

// Entry is one line of the log.
type Entry struct {
	Index       int    `json:"index"`
	Timestamp   string `json:"timestamp"` // RFC 3339
	Host        string `json:"host"`
	Grade       string `json:"grade"`
	Fingerprint string `json:"fingerprint"`
	PrevHash    string `json:"prev_hash"`  // "" on the genesis entry
	EntryHash   string `json:"entry_hash"` // hex SHA-256, see HashEntry
}

// HashEntry returns the entry hash: hex SHA-256 over the canonical JSON
// of e with EntryHash removed. Canonical JSON is encoding/json of the
// struct (declaration field order; no maps), so the hash is stable.
func HashEntry(e Entry) string {
	c := e
	c.EntryHash = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// DefaultLogPath is ~/.config/pq-half/log.jsonl.
func DefaultLogPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("transparency: cannot locate home directory for log: %w", err)
	}
	return filepath.Join(home, ".config", "pq-half", "log.jsonl"), nil
}

// ResolveLogPath returns path when given, otherwise the default log path.
func ResolveLogPath(path string) (string, error) {
	if path != "" {
		return path, nil
	}
	return DefaultLogPath()
}

// Report is the result of Verify.
type Report struct {
	Entries int  // number of entries in the chain
	Exists  bool // false when the log file does not exist yet
}

// Append verifies the bundle at bundlePath and appends one entry for it
// to the log at logPath (default when ""). It returns the new entry.
// An invalid bundle is rejected and nothing is appended. Appending onto
// a log whose existing chain does not verify is also refused, so a
// broken log cannot be papered over with a new entry.
func Append(logPath, bundlePath string) (*Entry, error) {
	r, err := bundle.Verify(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("transparency: refusing to log invalid bundle %s: %w", bundlePath, err)
	}
	logPath, err = ResolveLogPath(logPath)
	if err != nil {
		return nil, err
	}
	entries, err := readEntries(logPath)
	if err != nil {
		return nil, err
	}
	if len(entries) > 0 {
		if _, err := verifyEntries(entries); err != nil {
			return nil, fmt.Errorf("transparency: refusing to append to a broken log %s: %w", logPath, err)
		}
	}
	prev := ""
	if len(entries) > 0 {
		prev = entries[len(entries)-1].EntryHash
	}
	e := Entry{
		Index:       len(entries),
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Host:        r.Host,
		Grade:       string(r.OverallGrade),
		Fingerprint: r.Fingerprint,
		PrevHash:    prev,
	}
	e.EntryHash = HashEntry(e)
	line, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("transparency: marshal entry: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil, fmt.Errorf("transparency: create log directory: %w", err)
	}
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("transparency: open log %s: %w", logPath, err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return nil, fmt.Errorf("transparency: append to log %s: %w", logPath, err)
	}
	return &e, nil
}

// Verify recomputes the whole chain in the log at logPath (default when
// ""). It returns the entry count. A missing or empty log verifies as 0
// entries. On any break it returns an error naming the exact entry
// index and what mismatched.
func Verify(logPath string) (Report, error) {
	logPath, err := ResolveLogPath(logPath)
	if err != nil {
		return Report{}, err
	}
	entries, err := readEntries(logPath)
	if err != nil {
		return Report{}, err
	}
	exists := true
	if _, err := os.Stat(logPath); errors.Is(err, os.ErrNotExist) {
		exists = false
	}
	n, err := verifyEntries(entries)
	if err != nil {
		return Report{}, err
	}
	return Report{Entries: n, Exists: exists}, nil
}

// verifyEntries checks index sequence, per-entry hashes and prev-hash
// links. It returns the entry count.
func verifyEntries(entries []Entry) (int, error) {
	prev := ""
	for i, e := range entries {
		if e.Index != i {
			return 0, fmt.Errorf("transparency: entry %d: index mismatch: stored %d, want %d", i, e.Index, i)
		}
		if e.PrevHash != prev {
			if i == 0 {
				return 0, fmt.Errorf("transparency: entry 0: previous hash mismatch: stored %q, want %q (genesis entry has no previous hash)", e.PrevHash, prev)
			}
			return 0, fmt.Errorf("transparency: entry %d: previous hash mismatch: stored %q, want %q (hash of entry %d)", i, e.PrevHash, prev, i-1)
		}
		computed := HashEntry(e)
		if computed != e.EntryHash {
			return 0, fmt.Errorf("transparency: entry %d: entry hash mismatch: stored %s, computed %s", i, e.EntryHash, computed)
		}
		prev = e.EntryHash
	}
	return len(entries), nil
}

// readEntries reads the JSONL log. A missing file reads as zero entries.
// A blank line anywhere except the trailing newline is a parse error
// naming its entry index, so a tampered file cannot hide behind
// whitespace.
func readEntries(logPath string) ([]Entry, error) {
	raw, err := os.ReadFile(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("transparency: read log %s: %w", logPath, err)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	text := strings.TrimSuffix(string(raw), "\n")
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	entries := make([]Entry, 0, len(lines))
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			return nil, fmt.Errorf("transparency: entry %d: blank line in log", i)
		}
		var e Entry
		dec := json.NewDecoder(strings.NewReader(line))
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("transparency: entry %d: cannot parse: %v", i, err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}
