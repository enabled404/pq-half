// Command pq-half is the CLI for the pq-half prober (DESIGN.md section 7):
//
//	pq-half scan <host> [--port 443] [--ssh] [--ssh-port 22]
//	                 [--timeout 10s] [--json] [--proof-bundle <dir>]
//	                 [--signing-key <path>]
//	pq-half gate <host> --min-grade <grade> [--port 443] [--ssh]
//	                 [--ssh-port 22] [--timeout 10s] [--json]
//	pq-half log append <bundle> [--log <file>]
//	pq-half log verify [logfile]
//	pq-half verify <bundle.json | bundle-dir>
//	pq-half lab [--filter <name>] [--json]
//	pq-half version
//
// Exit codes: scan 0 when a grade was determined, 2 when the grade is
// UNKNOWN, 1 on usage/transport errors that prevented any probe.
// Gate exits 0 only when the grade meets the minimum, 1 otherwise.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/enabled404/pq-half/internal/bundle"
	"github.com/enabled404/pq-half/internal/gate"
	"github.com/enabled404/pq-half/internal/lab"
	"github.com/enabled404/pq-half/internal/probe"
	"github.com/enabled404/pq-half/internal/scan"
	"github.com/enabled404/pq-half/internal/transparency"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 1
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "gate":
		return runGate(args[1:])
	case "log":
		return runLog(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "lab":
		return runLab(args[1:])
	case "version":
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: pq-half version")
			return 1
		}
		fmt.Printf("pq-half %s\n", scan.Version)
		return 0
	case "-h", "--help", "help":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "pq-half: unknown subcommand %q\n", args[0])
		usage(os.Stderr)
		return 1
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `usage:
  pq-half scan <host> [--port 443] [--ssh] [--ssh-port 22]
                   [--timeout 10s] [--json] [--proof-bundle <dir>]
                   [--signing-key <path>]
  pq-half gate <host> --min-grade <grade> [--port 443] [--ssh]
                   [--ssh-port 22] [--timeout 10s] [--json]
  pq-half log append <bundle> [--log <file>]
  pq-half log verify [logfile]
  pq-half verify <bundle.json | bundle-dir>
  pq-half lab [--filter <name>] [--json]
  pq-half version
`)
}

func runScan(args []string) int {
	// Go's flag package stops parsing at the first positional argument,
	// but the documented form is `scan <host> [flags...]`. Extract the
	// host (first bare token that is not a flag value) first, then
	// parse the remaining flags.
	host, rest := extractHost(args, map[string]bool{
		"port": true, "ssh-port": true, "timeout": true,
		"proof-bundle": true, "signing-key": true,
	})
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	port := fs.Int("port", 443, "TLS port")
	ssh := fs.Bool("ssh", false, "also probe SSH")
	sshPort := fs.Int("ssh-port", 22, "SSH port")
	timeout := fs.Duration("timeout", 10*time.Second, "per-probe timeout")
	asJSON := fs.Bool("json", false, "print the ScanResult JSON")
	bundleDir := fs.String("proof-bundle", "", "write a proof bundle to this directory")
	signingKey := fs.String("signing-key", "", "Ed25519 signing key path")
	if err := fs.Parse(rest); err != nil {
		return 1
	}
	if host == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: pq-half scan <host> [--port 443] [--ssh] [--ssh-port 22] [--timeout 10s] [--json] [--proof-bundle <dir>] [--signing-key <path>]")
		return 1
	}
	opts := scan.Options{
		Host:           host,
		Port:           *port,
		SSH:            *ssh,
		SSHPort:        *sshPort,
		Timeout:        *timeout,
		ProofBundleDir: *bundleDir,
		SigningKeyPath: *signingKey,
	}
	r, err := scan.Run(context.Background(), opts)
	if err != nil {
		if r != nil {
			printReport(r, *asJSON)
		}
		fmt.Fprintf(os.Stderr, "pq-half scan: %v\n", err)
		return 1
	}
	printReport(r, *asJSON)
	if r.OverallGrade == probe.GradeUnknown || r.OverallGrade == "" {
		return 2
	}
	return 0
}

// printReport prints the human report (default) or the ScanResult JSON.
func printReport(r *probe.ScanResult, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return
	}
	fmt.Printf("pq-half scan %s:%d\n", r.Host, r.Port)
	fmt.Printf("overall grade: %s\n", r.OverallGrade)
	fmt.Printf("tls grade: %s\n", r.TLSGrade)
	if r.SSHGrade != "" {
		fmt.Printf("ssh grade: %s\n", r.SSHGrade)
	}
	fmt.Println("\nrole verdicts:")
	for _, v := range r.RoleVerdicts {
		fmt.Printf("  %s: %s -- %s\n", v.Role, v.Verdict, v.Detail)
		for _, e := range v.Evidence {
			fmt.Printf("    evidence: %s\n", e)
		}
	}
	fmt.Println("\ntls probes:")
	for _, p := range r.TLSProbes {
		fmt.Printf("  %s %s: %s\n", p.ID, p.Name, probeOneLine(p.Outcome, p.NegotiatedGroupName, p.Error))
	}
	if len(r.SSHProbes) > 0 {
		fmt.Println("\nssh probes:")
		for _, p := range r.SSHProbes {
			neg := p.NegotiatedKEX
			if neg == "" {
				neg = p.NegotiatedHostKeyAlgo
			}
			fmt.Printf("  %s %s: %s\n", p.ID, p.Name, probeOneLine(p.Outcome, neg, p.Error))
		}
	}
	fmt.Printf("\nfingerprint: %s\n", r.Fingerprint)
}

// probeOneLine is the one-line evidence for a probe: its outcome, the
// negotiated value when there is one, and the error string when it
// failed.
func probeOneLine(outcome, negotiated, errStr string) string {
	parts := []string{outcome}
	if negotiated != "" {
		parts = append(parts, negotiated)
	}
	if errStr != "" {
		parts = append(parts, errStr)
	}
	return strings.Join(parts, " -- ")
}

// extractHost pulls the first positional argument (the host) out of
// args, leaving flags behind. valueFlags names the flags that consume
// the following token as their value, so a value is never mistaken
// for the host.
func extractHost(args []string, valueFlags map[string]bool) (host string, rest []string) {
	rest = []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if host == "" && !strings.HasPrefix(a, "-") {
			host = a
			continue
		}
		rest = append(rest, a)
		if strings.HasPrefix(a, "--") || (strings.HasPrefix(a, "-") && len(a) > 1) {
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				name = name[:eq]
			} else if valueFlags[name] && i+1 < len(args) {
				i++
				rest = append(rest, args[i])
			}
		}
	}
	return host, rest
}

func runVerify(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: pq-half verify <bundle.json | bundle-dir>")
		return 1
	}
	r, err := bundle.Verify(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-half verify: %v\n", err)
		return 1
	}
	fmt.Printf("bundle valid, fingerprint %s, verdict %s\n", r.Fingerprint, r.OverallGrade)
	return 0
}

// runGate runs the same scan as runScan, then exits 0 only when the
// host's overall grade meets or beats --min-grade in the strictness
// order FULL-PQ > HYBRID-KEX-ONLY > CLASSICAL-FALLBACK >
// SILENT-DOWNGRADE > CLASSICAL-ONLY. UNKNOWN and UNREACHABLE (the scan
// could not run, so no grade exists) always fail. --min-grade is
// required; an invalid value is a usage error. The human output is one
// line: "GATE PASS: <host> grades <grade>, meets minimum <min>" (or
// GATE FAIL with the reason). --json prints the machine-readable
// gate.Result instead.
func runGate(args []string) int {
	host, rest := extractHost(args, map[string]bool{
		"port": true, "ssh-port": true, "timeout": true, "min-grade": true,
	})
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	port := fs.Int("port", 443, "TLS port")
	ssh := fs.Bool("ssh", false, "also probe SSH")
	sshPort := fs.Int("ssh-port", 22, "SSH port")
	timeout := fs.Duration("timeout", 10*time.Second, "per-probe timeout")
	asJSON := fs.Bool("json", false, "print the gate result JSON")
	minGradeFlag := fs.String("min-grade", "", "minimum acceptable grade")
	if err := fs.Parse(rest); err != nil {
		return 1
	}
	if host == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: pq-half gate <host> --min-grade <grade> [--port 443] [--ssh] [--ssh-port 22] [--timeout 10s] [--json]")
		return 1
	}
	if *minGradeFlag == "" {
		fmt.Fprintln(os.Stderr, "pq-half gate: --min-grade is required (one of FULL-PQ, HYBRID-KEX-ONLY, CLASSICAL-FALLBACK, SILENT-DOWNGRADE, CLASSICAL-ONLY)")
		return 1
	}
	minGrade, err := gate.ParseMinGrade(*minGradeFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-half gate: %v\n", err)
		return 1
	}
	opts := scan.Options{
		Host:    host,
		Port:    *port,
		SSH:     *ssh,
		SSHPort: *sshPort,
		Timeout: *timeout,
	}
	r, err := scan.Run(context.Background(), opts)
	if err != nil && r == nil {
		// No scan result at all: the scan could not run.
		res := gate.Result{
			Host: host, Grade: "UNREACHABLE",
			MinGrade: string(minGrade), Pass: false,
			Reason: fmt.Sprintf("unreachable: %v, cannot meet minimum %s", err, minGrade),
		}
		printGateResult(res, *asJSON)
		return 1
	}
	pass, reason := gate.Evaluate(r.OverallGrade, minGrade)
	res := gate.Result{
		Host: host, Grade: string(r.OverallGrade),
		MinGrade: string(minGrade), Pass: pass, Reason: reason,
	}
	printGateResult(res, *asJSON)
	if pass {
		return 0
	}
	return 1
}

// printGateResult prints one line ("GATE PASS: ..." / "GATE FAIL: ...")
// or the gate.Result JSON.
func printGateResult(res gate.Result, asJSON bool) {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	status := "FAIL"
	if res.Pass {
		status = "PASS"
	}
	fmt.Printf("GATE %s: %s %s\n", status, res.Host, res.Reason)
}

// runLog dispatches the transparency-log subcommands:
//
//	pq-half log append <bundle> [--log <file>]
//	pq-half log verify [logfile]
func runLog(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pq-half log append <bundle> [--log <file>] | pq-half log verify [logfile]")
		return 1
	}
	switch args[0] {
	case "append":
		return runLogAppend(args[1:])
	case "verify":
		return runLogVerify(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "pq-half log: unknown subcommand %q\n", args[0])
		fmt.Fprintln(os.Stderr, "usage: pq-half log append <bundle> [--log <file>] | pq-half log verify [logfile]")
		return 1
	}
}

func runLogAppend(args []string) int {
	bundlePath, rest := extractHost(args, map[string]bool{"log": true})
	fs := flag.NewFlagSet("log append", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	logPath := fs.String("log", "", "log file (default ~/.config/pq-half/log.jsonl)")
	if err := fs.Parse(rest); err != nil {
		return 1
	}
	if bundlePath == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: pq-half log append <bundle> [--log <file>]")
		return 1
	}
	e, err := transparency.Append(*logPath, bundlePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-half log append: %v\n", err)
		return 1
	}
	resolved, _ := transparency.ResolveLogPath(*logPath)
	fmt.Printf("appended entry %d to %s: fingerprint %s, grade %s, host %s\n",
		e.Index, resolved, e.Fingerprint, e.Grade, e.Host)
	return 0
}

func runLogVerify(args []string) int {
	fs := flag.NewFlagSet("log verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(os.Stderr, "usage: pq-half log verify [logfile]")
		return 1
	}
	logPath := ""
	if fs.NArg() == 1 {
		logPath = fs.Arg(0)
	}
	rep, err := transparency.Verify(logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-half log verify: %v\n", err)
		return 1
	}
	resolved, _ := transparency.ResolveLogPath(logPath)
	if !rep.Exists {
		fmt.Printf("log valid: 0 entries (no log file yet at %s)\n", resolved)
		return 0
	}
	if rep.Entries == 1 {
		fmt.Println("log valid: 1 entry")
		return 0
	}
	fmt.Printf("log valid: %d entries\n", rep.Entries)
	return 0
}

func runLab(args []string) int {
	fs := flag.NewFlagSet("lab", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	filter := fs.String("filter", "", "run only cases whose name contains this substring")
	asJSON := fs.Bool("json", false, "print the lab report JSON")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: pq-half lab [--filter <name>] [--json]")
		return 1
	}
	rep, err := lab.Run(*filter)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq-half lab: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, c := range rep.Cases {
			status := "FAIL"
			if c.Pass {
				status = "PASS"
			}
			fmt.Printf("%s %s: expected %s, got %s\n", status, c.Name, c.Expected, c.Got)
			if c.Detail != "" {
				fmt.Printf("  %s\n", c.Detail)
			}
		}
	}
	for _, c := range rep.Cases {
		if !c.Pass {
			return 1
		}
	}
	return 0
}
