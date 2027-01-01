package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// params describe the run the driver performed.
type params struct {
	Mode        string  `json:"mode"` // load | soak
	UEs         int     `json:"ues"`
	Rate        float64 `json:"target_rate"`
	RegP95MS    float64 `json:"registration_p95_target_ms"`
	Start       float64 `json:"start"` // generator started
	Stop        float64 `json:"stop"`  // generator told to stop / end of the hold
	End         float64 `json:"end"`   // sampler told to stop
	Cycles      int     `json:"cycles_per_ue"`
	Warmup      float64 `json:"warmup_seconds"`
	MaxGap      float64 `json:"max_sample_gap_seconds"`
	WantIdle    bool    `json:"want_idle"`
	WantHO      bool    `json:"want_handover"`
	GenRestarts int     `json:"generator_restarts"`
	Drops       int     `json:"capture_drops"`      // packets lost by the capture, -1 unknown
	Mismatches  int     `json:"consistency_errors"` // core_consistency_check findings, -1 unknown
}

// check is one line of the verdict. A check that could not be evaluated is not OK.
type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type latency struct {
	N   int     `json:"n"`
	P50 float64 `json:"p50_ms"`
	P95 float64 `json:"p95_ms"`
	P99 float64 `json:"p99_ms"`
	Max float64 `json:"max_ms"`
}

type procResult struct {
	series
	Latency *latency `json:"latency,omitempty"` // absent when nothing completed
}

type nfUse struct {
	CPUAvg  float64 `json:"cpu_avg_cores"`
	CPUPeak float64 `json:"cpu_peak_cores"`
	RSSPeak float64 `json:"rss_peak_mib"`
	GoBase  float64 `json:"goroutines_before"`
	GoPeak  float64 `json:"goroutines_peak"`
	GoEnd   float64 `json:"goroutines_after"`
}

type report struct {
	Params    params                      `json:"params"`
	Verdict   string                      `json:"verdict"`
	Checks    []check                     `json:"checks"`
	Capture   captureStats                `json:"capture"`
	RegRate   float64                     `json:"registration_rate"`
	Proc      map[string]procResult       `json:"procedures"`
	Dereg     int                         `json:"deregistration_requests"`
	Base      map[string]float64          `json:"contexts_before"`
	Peak      map[string]float64          `json:"contexts_peak"`
	End       map[string]float64          `json:"contexts_after"`
	Ledger    map[string]int              `json:"ledger_created"`
	Open      map[string]int              `json:"ledger_left_over"`
	NF        map[string]nfUse            `json:"nf"`
	DBPeak    float64                     `json:"db_connections_peak"`
	MemMin    float64                     `json:"vm_memory_available_min_mib"`
	Trends    map[string]map[string]trend `json:"trends,omitempty"`
	SampleGap float64                     `json:"longest_sample_gap_seconds"`
}

func summarise(s series) procResult {
	r := procResult{series: s}
	if len(s.lat) > 0 {
		r.Latency = &latency{len(s.lat), percentile(s.lat, 50), percentile(s.lat, 95), percentile(s.lat, 99), percentile(s.lat, 100)}
	}
	return r
}

func causes(s series) string {
	if len(s.Failures) == 0 {
		return ""
	}
	var c []string
	for k, v := range s.Failures {
		c = append(c, fmt.Sprintf("%s x%d", k, v))
	}
	sort.Strings(c)
	return "; " + strings.Join(c, ", ")
}

// rateMinUEs is the smallest level at which the offered rate says anything.
const rateMinUEs = 50

// absFloor is the smallest rise that counts as growth, per resource.
var absFloor = map[string]float64{"goroutines": 5, "heap": 5 << 20, "rss": 10 << 20}

func build(p params, t *tracker, st captureStats, sm []sample, l *ledger) report {
	r := report{
		Params: p, Capture: st, RegRate: t.regRate(), Dereg: t.Dereg, Ledger: l.created,
		Proc: map[string]procResult{
			"registration": summarise(t.Reg), "registration_core": summarise(t.RegCore), "pdu_session": summarise(t.PDU), "service_request": summarise(t.SR),
			"xn_handover": summarise(t.XN), "n2_handover": summarise(t.N2),
		},
		Base: map[string]float64{}, Peak: map[string]float64{}, End: map[string]float64{},
		Open: map[string]int{}, NF: map[string]nfUse{}, MemMin: math.MaxFloat64,
	}
	add := func(name string, ok bool, format string, a ...any) {
		r.Checks = append(r.Checks, check{name, ok, fmt.Sprintf(format, a...)})
	}

	// 1. The measurement itself.
	var before, during []sample
	for _, s := range sm {
		if s.TS < p.Start {
			before = append(before, s)
		} else if s.TS <= p.Stop {
			during = append(during, s)
		}
	}
	add("capture usable", st.NGAPPDUs > 0 && st.DecodeErrs == 0 && st.Ciphered == 0 && st.Fragments == 0 && p.Drops == 0,
		"%d NGAP PDUs, %d undecodable, %d unreadable NAS, %d fragmented chunks, %d packets dropped (-1 = unknown)",
		st.NGAPPDUs, st.DecodeErrs, st.Ciphered, st.Fragments, p.Drops)
	if len(before) == 0 || len(during) == 0 || len(sm) < 3 {
		add("samples usable", false, "%d samples before and %d during the run: cannot measure", len(before), len(during))
		r.MemMin, r.Verdict = 0, "FAIL"
		return r
	}
	// The samples must cover the whole run, including its edges: a sampler that died early leaves the
	// last loaded value as the "final" state.
	r.SampleGap = max(during[0].TS-p.Start, p.Stop-during[len(during)-1].TS, p.End-sm[len(sm)-1].TS)
	missing := map[string]int{}
	for i, s := range sm {
		if i > 0 {
			r.SampleGap = max(r.SampleGap, s.TS-sm[i-1].TS)
		}
		for nf := range nfPorts {
			if len(s.NF[nf]) < len(resources) {
				missing[nf]++
			}
		}
		for _, g := range stateGauges {
			if _, ok := s.State[g.Key]; !ok {
				missing[g.Key]++
			}
		}
		for _, k := range []string{"db_conns", "mem_available"} {
			if _, ok := s.Host[k]; !ok {
				missing[k]++
			}
		}
	}
	bad := []string{}
	for k, n := range missing {
		if float64(n) > 0.05*float64(len(sm)) {
			bad = append(bad, fmt.Sprintf("%s missing in %d/%d", k, n, len(sm)))
		}
	}
	sort.Strings(bad)
	add("samples usable", len(bad) == 0 && r.SampleGap <= p.MaxGap && sm[len(sm)-1].TS > p.Stop,
		"%d samples, longest gap %.0f s (limit %.0f)%s", len(sm), r.SampleGap, p.MaxGap, strings.Join(append([]string{""}, bad...), "; "))
	add("generator stayed up", p.GenRestarts == 0, "%d unexpected exits", p.GenRestarts)

	// 2. Procedures.
	proc := func(name string, s series, want int, need bool) {
		if !need {
			return
		}
		ok := s.Started > 0 && s.Started >= want && s.failed() == 0 && s.Completed == s.Started
		add(name, ok, "%d of %d completed (at least %d expected)%s", s.Completed, s.Started, want, causes(s))
	}
	want := p.UEs * p.Cycles
	proc("registration", t.Reg, want, true)
	proc("PDU session", t.PDU, want, true)
	proc("idle to active (service request)", t.SR, want, p.WantIdle)
	proc("Xn handover (path switch)", t.XN, want, p.WantHO)
	proc("N2 handover (preparation)", t.N2, want, p.WantHO)
	if p.Mode == "load" && p.UEs >= rateMinUEs {
		add("offered rate reached", r.RegRate >= 0.9*p.Rate, "%.1f registrations/s offered on N2, target %.1f", r.RegRate, p.Rate)
	}
	if lat := r.Proc["registration"].Latency; lat == nil {
		add("registration p95", false, "no completed registration: cannot measure")
	} else {
		add("registration p95", lat.P95 < p.RegP95MS, "%.1f ms, target < %.0f ms", lat.P95, p.RegP95MS)
	}

	// 3. Contexts: peak while loaded, back to the baseline at the end.
	last := sm[len(sm)-1]
	for _, g := range stateGauges {
		base, okB := before[len(before)-1].State[g.Key]
		end, okE := last.State[g.Key]
		peak, okP := 0.0, false
		for _, s := range during {
			if v, ok := s.State[g.Key]; ok {
				peak, okP = max(peak, v), true
			}
		}
		if !okB || !okE || !okP {
			add("contexts "+g.Key, false, "gauge not readable before, during or after the run: cannot measure")
			continue
		}
		r.Base[g.Key], r.Peak[g.Key], r.End[g.Key] = base, peak, end
		if p.Mode == "load" {
			add("contexts held "+g.Key, peak-base >= float64(p.UEs), "%.0f on top of %.0f, expected %d", peak-base, base, p.UEs)
		} else {
			add("contexts held "+g.Key, peak > base, "peak %.0f on top of %.0f", peak-base, base)
		}
		add("contexts released "+g.Key, end == base, "%.0f before, %.0f after", base, end)
	}
	// The capture says how many contexts the NFs must have logged; fewer means lost log lines.
	for _, k := range ledgerKinds {
		want = t.Reg.Completed
		if k == "pcf_sm_policy" {
			want = t.PDU.Completed
		}
		r.Open[k] = len(l.open[k])
		add("contexts released "+k, want > 0 && l.created[k] >= want && len(l.open[k]) == 0,
			"%d created (at least %d expected), %d left over", l.created[k], want, len(l.open[k]))
	}
	add("core_consistency_check", p.Mismatches == 0, "%d error findings (-1 = the MCP server did not answer)", p.Mismatches)
	if l.bad > 0 {
		add("ledger readable", false, "%d log lines not understood", l.bad)
	}

	// 4. Resources.
	for nf := range nfPorts {
		r.NF[nf] = use(nf, before[len(before)-1], during, last)
	}
	for _, s := range during {
		r.DBPeak = max(r.DBPeak, s.Host["db_conns"])
		if v, ok := s.Host["mem_available"]; ok {
			r.MemMin = min(r.MemMin, v/(1<<20))
		}
	}
	if p.Mode == "soak" {
		r.trends(p, during, add)
	}

	r.Verdict = "PASS"
	for _, c := range r.Checks {
		if !c.OK {
			r.Verdict = "FAIL"
		}
	}
	return r
}

// use summarises one NF; a CPU counter that goes back (restart) is skipped here and shows up as a
// goroutine or context check elsewhere.
func use(nf string, base sample, during []sample, last sample) nfUse {
	u := nfUse{GoBase: base.NF[nf]["goroutines"], GoEnd: last.NF[nf]["goroutines"]}
	var prev *sample
	cpu, wall := 0.0, 0.0
	for i := range during {
		m, ok := during[i].NF[nf]
		if !ok {
			continue
		}
		u.RSSPeak = max(u.RSSPeak, m["rss"]/(1<<20))
		u.GoPeak = max(u.GoPeak, m["goroutines"])
		if prev != nil {
			dt, dc := during[i].TS-prev.TS, m["cpu"]-prev.NF[nf]["cpu"]
			if dt > 0 && dc >= 0 {
				cpu, wall = cpu+dc, wall+dt
				u.CPUPeak = max(u.CPUPeak, dc/dt)
			}
		}
		prev = &during[i]
	}
	if wall > 0 {
		u.CPUAvg = cpu / wall
	}
	return u
}

func (r *report) trends(p params, during []sample, add func(string, bool, string, ...any)) {
	from := p.Start + p.Warmup
	r.Trends = map[string]map[string]trend{}
	for _, res := range []string{"goroutines", "heap", "rss"} {
		var grow, unknown []string
		for nf := range nfPorts {
			var ts, v []float64
			for _, s := range during {
				if x, ok := s.NF[nf][res]; ok {
					ts, v = append(ts, s.TS), append(v, x)
				}
			}
			t := growthTrend(ts, v, from, p.Stop, absFloor[res])
			if r.Trends[nf] == nil {
				r.Trends[nf] = map[string]trend{}
			}
			r.Trends[nf][res] = t
			if t.Unknown {
				unknown = append(unknown, nf)
			} else if t.Growth {
				grow = append(grow, nf)
			}
		}
		sort.Strings(grow)
		sort.Strings(unknown)
		add("no growth trend: "+res, len(grow)+len(unknown) == 0, "growing: [%s], not measurable: [%s]",
			strings.Join(grow, " "), strings.Join(unknown, " "))
	}
}

func nfNames() []string {
	var n []string
	for k := range nfPorts {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// markdown renders the report for a person.
func (r report) markdown() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# Control-plane %s run: %s", r.Params.Mode, r.Verdict)
	w("\n%d UEs, target %.1f registrations/s, offered %.1f/s. Latency is measured on N2 at the AMF's network interface.\n",
		r.Params.UEs, r.Params.Rate, r.RegRate)
	w("| Check | Result | Detail |\n|---|---|---|")
	for _, c := range r.Checks {
		res := "PASS"
		if !c.OK {
			res = "FAIL"
		}
		w("| %s | %s | %s |", c.Name, res, c.Detail)
	}
	w("\n| Procedure | Started | Completed | Failed | p50 ms | p95 ms | p99 ms | max ms |\n|---|---|---|---|---|---|---|---|")
	for _, k := range []string{"registration", "registration_core", "pdu_session", "service_request", "xn_handover", "n2_handover"} {
		p := r.Proc[k]
		if p.Started == 0 {
			continue
		}
		if l := p.Latency; l != nil {
			w("| %s | %d | %d | %d | %.1f | %.1f | %.1f | %.1f |", k, p.Started, p.Completed, p.failed(), l.P50, l.P95, l.P99, l.Max)
		} else {
			w("| %s | %d | %d | %d | - | - | - | - |", k, p.Started, p.Completed, p.failed())
		}
	}
	w("\n| NF | CPU avg (cores) | CPU peak | RSS peak MiB | goroutines before / peak / after |\n|---|---|---|---|---|")
	for _, nf := range nfNames() {
		if u, ok := r.NF[nf]; ok {
			w("| %s | %.2f | %.2f | %.0f | %.0f / %.0f / %.0f |", nf, u.CPUAvg, u.CPUPeak, u.RSSPeak, u.GoBase, u.GoPeak, u.GoEnd)
		}
	}
	w("\nDB connections peak %.0f. Lowest available memory in the Docker VM %.0f MiB.", r.DBPeak, r.MemMin)
	if r.Trends != nil {
		w("\n| NF | Resource | First window | Last window | Slope per hour | p | Growth |\n|---|---|---|---|---|---|---|")
		for _, nf := range nfNames() {
			for _, res := range []string{"goroutines", "heap", "rss"} {
				t, unit := r.Trends[nf][res], 1.0
				if res != "goroutines" {
					unit = 1 << 20
				}
				g := "no"
				if t.Unknown {
					g = "not measurable"
				} else if t.Growth {
					g = "YES"
				}
				w("| %s | %s | %.1f | %.1f | %+.2f | %.3f | %s |", nf, res, t.First/unit, t.Last/unit, t.PerHour/unit, t.PValue, g)
			}
		}
	}
	return b.String()
}
