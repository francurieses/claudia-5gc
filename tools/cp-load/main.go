// Command cp-load measures a control-plane load or soak run driven by scripts/perf/cp-load.sh.
//
//	cp-load sample -out samples.jsonl          one line per interval: NF /metrics, DB, VM memory
//	cp-load report -dir RUN [run parameters]   N2 capture + samples + log ledger -> report.json, report.md
//
// Exit status of report: 0 every check passed, 1 at least one failed (a value that cannot be
// measured is a failed check), 2 the inputs could not be read.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fatal(fmt.Errorf("usage: cp-load sample|report [flags]"))
	}
	switch os.Args[1] {
	case "sample":
		fs := flag.NewFlagSet("sample", flag.ExitOnError)
		out := fs.String("out", "samples.jsonl", "output file (appended)")
		host := fs.String("host", "localhost", "host publishing the NF metrics ports")
		every := fs.Duration("interval", 5*time.Second, "sampling interval")
		_ = fs.Parse(os.Args[2:]) // ExitOnError
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runSampler(ctx, *host, *out, *every); err != nil {
			stop()
			fatal(err)
		}
	case "report":
		os.Exit(reportCmd(os.Args[2:]))
	default:
		fatal(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}

func reportCmd(args []string) int {
	var p params
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	dir := fs.String("dir", ".", "run directory with n2.pcap, samples.jsonl, ledger.jsonl")
	prefix := fs.String("supi-prefix", "imsi-00101000900", "SUPI prefix of the test subscribers")
	fs.StringVar(&p.Mode, "mode", "load", "load | soak")
	fs.IntVar(&p.UEs, "ues", 0, "UEs requested")
	fs.Float64Var(&p.Rate, "rate", 0, "registrations per second requested")
	fs.Float64Var(&p.RegP95MS, "p95", 500, "registration p95 target, ms")
	fs.Float64Var(&p.Start, "start", 0, "generator start, unix seconds")
	fs.Float64Var(&p.Stop, "stop", 0, "end of the loaded period, unix seconds")
	fs.Float64Var(&p.End, "end", 0, "sampler told to stop, unix seconds")
	fs.IntVar(&p.Cycles, "cycles", 1, "register-to-deregister cycles per UE")
	fs.Float64Var(&p.Warmup, "warmup", 0, "seconds ignored by the growth rule")
	fs.Float64Var(&p.MaxGap, "max-gap", 60, "longest allowed gap between samples, seconds")
	fs.BoolVar(&p.WantIdle, "idle", false, "service requests are expected")
	fs.BoolVar(&p.WantHO, "handover", false, "handovers are expected")
	fs.IntVar(&p.GenRestarts, "generator-exits", 0, "unexpected generator exits")
	fs.IntVar(&p.Drops, "capture-drops", -1, "packets dropped by the capture, -1 unknown")
	fs.IntVar(&p.Mismatches, "consistency-errors", -1, "core_consistency_check error findings, -1 unknown")
	_ = fs.Parse(args) // ExitOnError
	if p.UEs < 1 || p.Start <= 0 || p.Stop <= p.Start || p.End < p.Stop || p.Cycles < 1 || (p.Mode != "load" && p.Mode != "soak") {
		fmt.Fprintln(os.Stderr, "cp-load: -ues, -start, -stop, -end, -cycles and -mode load|soak are required")
		return 2
	}
	t, st, err := analyseCapture(filepath.Join(*dir, "n2.pcap"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	sm, err := readSamples(filepath.Join(*dir, "samples.jsonl"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	l, err := readLedgerFile(filepath.Join(*dir, "ledger.jsonl"), *prefix)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	r := build(p, t, st, sm, l)
	js, err := json.MarshalIndent(r, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(*dir, "report.json"), append(js, '\n'), 0o600)
	}
	if err == nil {
		err = os.WriteFile(filepath.Join(*dir, "report.md"), []byte(r.markdown()), 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cp-load: write report:", err)
		return 2
	}
	fmt.Print(r.markdown())
	if r.Verdict != "PASS" {
		return 1
	}
	return 0
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "cp-load:", err)
	os.Exit(2)
}
