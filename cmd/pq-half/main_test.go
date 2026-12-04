package main

import (
	"reflect"
	"testing"
)

func TestRunVersion(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Errorf("version exit = %d, want 0", code)
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"bogus"},
		{"scan"},
		{"scan", "a", "b"},
		{"verify"},
		{"verify", "a", "b"},
		{"version", "extra"},
	} {
		if code := run(args); code != 1 {
			t.Errorf("run(%v) exit = %d, want 1", args, code)
		}
	}
}

func TestExtractHost(t *testing.T) {
	valueFlags := map[string]bool{
		"port": true, "ssh-port": true, "timeout": true,
		"proof-bundle": true, "signing-key": true,
	}
	cases := []struct {
		args     []string
		wantHost string
		wantRest []string
	}{
		{[]string{"example.com", "--ssh", "--timeout", "10s"},
			"example.com", []string{"--ssh", "--timeout", "10s"}},
		{[]string{"--ssh", "example.com", "--port", "8443"},
			"example.com", []string{"--ssh", "--port", "8443"}},
		{[]string{"--proof-bundle", "/tmp/x", "example.com"},
			"example.com", []string{"--proof-bundle", "/tmp/x"}},
		{[]string{"example.com", "--proof-bundle=/tmp/x", "--json"},
			"example.com", []string{"--proof-bundle=/tmp/x", "--json"}},
		{[]string{"--ssh"}, "", []string{"--ssh"}},
	}
	for _, c := range cases {
		host, rest := extractHost(c.args, valueFlags)
		if host != c.wantHost || !reflect.DeepEqual(rest, c.wantRest) {
			t.Errorf("extractHost(%v) = (%q, %v), want (%q, %v)",
				c.args, host, rest, c.wantHost, c.wantRest)
		}
	}
}

func TestProbeOneLine(t *testing.T) {
	if got := probeOneLine("negotiated", "X25519MLKEM768", ""); got != "negotiated -- X25519MLKEM768" {
		t.Errorf("probeOneLine = %q", got)
	}
	if got := probeOneLine("failed", "", "boom"); got != "failed -- boom" {
		t.Errorf("probeOneLine = %q", got)
	}
}
