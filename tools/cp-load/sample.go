package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// nfPorts are the published /metrics ports of the visited core (docker-compose.yml).
var nfPorts = map[string]int{
	"NRF": 9100, "AMF": 9101, "AUSF": 9102, "UDM": 9103, "UDR": 9104, "SMF": 9105,
	"PCF": 9106, "UPF": 9107, "NSSF": 9109, "BSF": 9111,
}

// stateGauges are the context counts that must rise by one per UE and return to the baseline.
var stateGauges = []struct{ Key, NF, Metric string }{
	{"amf_registered", "AMF", "fivegc_ue_registered"},
	{"smf_sessions", "SMF", "fivegc_pdu_sessions_active"},
	{"upf_sessions", "UPF", "fivegc_upf_pfcp_sessions_active"},
	{"bsf_bindings", "BSF", "fivegc_bsf_bindings_active"},
}

// resources are the per-NF process metrics.
var resources = map[string]string{
	"go_goroutines":                 "goroutines",
	"go_memstats_heap_inuse_bytes":  "heap",
	"process_resident_memory_bytes": "rss",
	"process_cpu_seconds_total":     "cpu",
}

// sample is one line of samples.jsonl. A value that could not be read is absent, never 0.
type sample struct {
	TS    float64                       `json:"ts"`
	NF    map[string]map[string]float64 `json:"nf"`
	State map[string]float64            `json:"state"`
	Host  map[string]float64            `json:"host"` // db_conns, mem_available
	Errs  []string                      `json:"errors,omitempty"`
}

// parseMetrics sums each family of a Prometheus text exposition over its series, keeping only
// series of this NF when the family carries an nf label.
func parseMetrics(r io.Reader, nf string) (map[string]float64, error) {
	out := map[string]float64{}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || l[0] == '#' {
			continue
		}
		i := strings.LastIndexByte(l, ' ')
		if i < 0 {
			continue
		}
		name, labels, _ := strings.Cut(l[:i], "{")
		if strings.Contains(labels, `nf="`) && !strings.Contains(labels, `nf="`+nf+`"`) {
			continue
		}
		v, err := strconv.ParseFloat(l[i+1:], 64)
		if err != nil {
			continue
		}
		out[name] += v
	}
	return out, sc.Err()
}

func scrape(ctx context.Context, host string, port int, nf string) (map[string]float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s:%d/metrics", host, port), nil)
	if err != nil {
		return nil, err
	}
	rsp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rsp.Body.Close() }()
	if rsp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", rsp.StatusCode)
	}
	return parseMetrics(rsp.Body, nf)
}

func take(ctx context.Context, host string) sample {
	s := sample{
		TS: float64(time.Now().UnixMilli()) / 1000, NF: map[string]map[string]float64{},
		State: map[string]float64{}, Host: map[string]float64{},
	}
	for nf, port := range nfPorts {
		m, err := scrape(ctx, host, port, nf)
		if err != nil {
			s.Errs = append(s.Errs, nf+": "+err.Error())
			continue
		}
		s.NF[nf] = map[string]float64{}
		for name, key := range resources {
			if v, ok := m[name]; ok {
				s.NF[nf][key] = v
			}
		}
		for _, g := range stateGauges {
			if g.NF == nf {
				if v, ok := m[g.Metric]; ok {
					s.State[g.Key] = v
				}
			}
		}
	}
	// The Docker VM's memory and the DB connections, in one exec.
	out, err := exec.CommandContext(ctx, "docker", "exec", "postgres", "sh", "-c",
		`awk '/^MemAvailable/{print $2}' /proc/meminfo; psql -U 5gc -d 5gc -tAc "select count(*) from pg_stat_activity where datname='5gc' and pid<>pg_backend_pid()"`).Output()
	f := strings.Fields(string(out))
	if err != nil || len(f) != 2 {
		s.Errs = append(s.Errs, fmt.Sprintf("postgres: %v (%d values)", err, len(f)))
		return s
	}
	if v, err := strconv.ParseFloat(f[0], 64); err == nil {
		s.Host["mem_available"] = v * 1024
	}
	if v, err := strconv.ParseFloat(f[1], 64); err == nil {
		s.Host["db_conns"] = v
	}
	return s
}

// runSampler appends one sample per interval to path until ctx ends.
func runSampler(ctx context.Context, host, path string, every time.Duration) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- operator-supplied path
	if err != nil {
		return fmt.Errorf("cp-load: samples: %w", err)
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		s := take(c, host)
		cancel()
		if ctx.Err() != nil {
			return nil // interrupted mid-scrape: not a measurement
		}
		if err := enc.Encode(s); err != nil {
			return fmt.Errorf("cp-load: samples: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func readSamples(path string) ([]sample, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("cp-load: samples: %w", err)
	}
	defer func() { _ = f.Close() }()
	var out []sample
	dec := json.NewDecoder(f)
	for {
		var s sample
		if err := dec.Decode(&s); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("cp-load: samples line %d: %w", len(out)+1, err)
		}
		out = append(out, s)
	}
}
