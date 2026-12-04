package transparency

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/enabled404/pq-half/internal/bundle"
	"github.com/enabled404/pq-half/internal/probe"
)

// makeTestBundle builds a minimal signed proof bundle for host with the
// given grade in a temp directory and returns the directory path.
func makeTestBundle(t *testing.T, host string, grade probe.Grade) string {
	t.Helper()
	r := &probe.ScanResult{
		Tool:        "pq-half",
		ToolVersion: "v1.0.0",
		Target:      host,
		Host:        host,
		Port:        443,
		StartedAt:   "2026-12-05T00:00:00Z",
		TLSProbes: []probe.TLSProbe{
			{ID: "P1", Name: "hybrid-only", Outcome: "negotiated",
				OfferedGroupNames:   []string{"X25519MLKEM768"},
				NegotiatedGroupName: "X25519MLKEM768", ClientHelloSHA256: "aa"},
		},
		TLSGrade:     grade,
		OverallGrade: grade,
	}
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := bundle.Sign(r, keyPath); err != nil {
		t.Fatalf("bundle.Sign: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "bundle-"+host)
	if err := bundle.Write(dir, r); err != nil {
		t.Fatalf("bundle.Write: %v", err)
	}
	return dir
}

func TestAppendThreeThenVerify(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.jsonl")
	bundles := []struct {
		host  string
		grade probe.Grade
	}{
		{"alpha.example", probe.GradeFullPQ},
		{"beta.example", probe.GradeHybridKEXOnly},
		{"gamma.example", probe.GradeClassicalOnly},
	}
	for i, b := range bundles {
		e, err := Append(logPath, makeTestBundle(t, b.host, b.grade))
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		if e.Index != i {
			t.Errorf("entry %d: Index = %d", i, e.Index)
		}
		if e.Host != b.host || e.Grade != string(b.grade) {
			t.Errorf("entry %d = host %q grade %q, want %q %q", i, e.Host, e.Grade, b.host, b.grade)
		}
		if e.Fingerprint == "" || e.EntryHash == "" {
			t.Errorf("entry %d: missing fingerprint or entry hash", i)
		}
		if i == 0 && e.PrevHash != "" {
			t.Errorf("entry 0: PrevHash = %q, want empty (genesis)", e.PrevHash)
		}
	}
	rep, err := Verify(logPath)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.Entries != 3 || !rep.Exists {
		t.Errorf("Verify report = %+v, want {Entries:3 Exists:true}", rep)
	}
	// The chain links: each entry's PrevHash is the previous entry hash.
	entries, err := readEntries(logPath)
	if err != nil {
		t.Fatalf("readEntries: %v", err)
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].PrevHash != entries[i-1].EntryHash {
			t.Errorf("entry %d: PrevHash does not match entry %d hash", i, i-1)
		}
	}
}

func TestTamperMiddleEntryFailsAndNamesIt(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.jsonl")
	for _, h := range []string{"one.example", "two.example", "three.example"} {
		if _, err := Append(logPath, makeTestBundle(t, h, probe.GradeHybridKEXOnly)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("log has %d lines, want 3", len(lines))
	}
	// Flip one byte inside the middle entry's host value.
	mid := []byte(lines[1])
	idx := strings.Index(string(mid), "two.example")
	if idx < 0 {
		t.Fatalf("middle entry does not contain host: %s", lines[1])
	}
	mid[idx] = 'X'
	lines[1] = string(mid)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatalf("rewrite log: %v", err)
	}
	_, err = Verify(logPath)
	if err == nil {
		t.Fatal("Verify after tampering: want error, got nil")
	}
	if !strings.Contains(err.Error(), "entry 1") {
		t.Errorf("Verify error = %v, want it to name entry 1", err)
	}
}

func TestTamperPrevHashFailsAndNamesIt(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.jsonl")
	for _, h := range []string{"one.example", "two.example"} {
		if _, err := Append(logPath, makeTestBundle(t, h, probe.GradeHybridKEXOnly)); err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	entries, err := readEntries(logPath)
	if err != nil {
		t.Fatalf("readEntries: %v", err)
	}
	// Break the link without breaking the entry hash itself: change
	// entry 1's PrevHash, then recompute its entry hash so only the
	// chain link is wrong.
	entries[1].PrevHash = strings.Repeat("0", 64)
	entries[1].EntryHash = HashEntry(entries[1])
	var sb strings.Builder
	for _, e := range entries {
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o644); err != nil {
		t.Fatalf("rewrite log: %v", err)
	}
	_, err = Verify(logPath)
	if err == nil {
		t.Fatal("Verify after prev-hash tamper: want error, got nil")
	}
	if !strings.Contains(err.Error(), "entry 1") || !strings.Contains(err.Error(), "previous hash") {
		t.Errorf("Verify error = %v, want entry 1 previous-hash mismatch", err)
	}
}

func TestAppendInvalidBundleRejected(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.jsonl")

	// Nonexistent bundle path.
	if _, err := Append(logPath, filepath.Join(t.TempDir(), "no-such-bundle")); err == nil {
		t.Error("Append nonexistent bundle: want error, got nil")
	}

	// Bundle with a corrupted fingerprint: fingerprint no longer matches
	// the payload, so bundle.Verify rejects it.
	dir := makeTestBundle(t, "bad.example", probe.GradeHybridKEXOnly)
	raw, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
	if err != nil {
		t.Fatalf("read bundle.json: %v", err)
	}
	corrupted := strings.Replace(string(raw), `"fingerprint": "`, `"fingerprint": "0`, 1)
	if corrupted == string(raw) {
		t.Fatal("could not corrupt bundle fingerprint")
	}
	if err := os.WriteFile(filepath.Join(dir, "bundle.json"), []byte(corrupted), 0o644); err != nil {
		t.Fatalf("rewrite bundle.json: %v", err)
	}
	if _, err := Append(logPath, dir); err == nil {
		t.Error("Append corrupted bundle: want error, got nil")
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Error("rejected appends still created a log file")
	}
}

func TestVerifyMissingAndEmptyLog(t *testing.T) {
	rep, err := Verify(filepath.Join(t.TempDir(), "does-not-exist.jsonl"))
	if err != nil {
		t.Fatalf("Verify missing log: %v", err)
	}
	if rep.Entries != 0 || rep.Exists {
		t.Errorf("Verify missing log = %+v, want {Entries:0 Exists:false}", rep)
	}

	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(empty, []byte{}, 0o644); err != nil {
		t.Fatalf("write empty log: %v", err)
	}
	rep, err = Verify(empty)
	if err != nil {
		t.Fatalf("Verify empty log: %v", err)
	}
	if rep.Entries != 0 || !rep.Exists {
		t.Errorf("Verify empty log = %+v, want {Entries:0 Exists:true}", rep)
	}
}

func TestAppendRefusesBrokenLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "log.jsonl")
	if _, err := Append(logPath, makeTestBundle(t, "one.example", probe.GradeHybridKEXOnly)); err != nil {
		t.Fatalf("Append: %v", err)
	}
	// Break the existing entry's hash.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	broken := strings.Replace(string(raw), "one.example", "one.examplX", 1)
	if err := os.WriteFile(logPath, []byte(broken), 0o644); err != nil {
		t.Fatalf("rewrite log: %v", err)
	}
	if _, err := Append(logPath, makeTestBundle(t, "two.example", probe.GradeHybridKEXOnly)); err == nil {
		t.Error("Append onto broken log: want error, got nil")
	}
}

func TestDefaultLogPath(t *testing.T) {
	p, err := DefaultLogPath()
	if err != nil {
		t.Fatalf("DefaultLogPath: %v", err)
	}
	if !strings.HasSuffix(p, filepath.Join(".config", "pq-half", "log.jsonl")) {
		t.Errorf("DefaultLogPath = %q, want suffix .config/pq-half/log.jsonl", p)
	}
}
