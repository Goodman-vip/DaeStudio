package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCoreLogFormats(t *testing.T) {
	for _, tc := range []struct{ line, level string }{
		{"[2026-11-29 13:07:28]  WARN DNS failed error=timeout", "warn"},
		{"time=now level=debug msg=hello", "debug"},
		{"[2026-11-29 13:07:28] INFO message contains error", "info"},
		{`{"level":"error","msg":"failed"}`, "error"},
	} {
		got := parseCoreLogLine(tc.line)
		if got.Level != tc.level || got.Source != "core" {
			t.Fatalf("%q: %+v", tc.line, got)
		}
	}
}

func TestCoreLogTailReadsNewLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dae.log")
	initial := "[2026-11-29 13:07:28] WARN first\n"
	if err := os.WriteFile(p, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	if got := readDaeLogFile(p, 120, 0); len(got) != 1 || got[0].Time != "2026-11-29 13:07:28" {
		t.Fatal(got)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("[2026-11-29 13:07:30] ERROR second\n")
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	got := readDaeLogFile(p, 120, int64(len(initial)))
	if len(got) != 1 || got[0].Level != "error" {
		t.Fatal(got)
	}
}
