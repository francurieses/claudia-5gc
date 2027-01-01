package overload

import (
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *fakeClock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func ip(v int) *int { return &v }

func sp(v string) *string { return &v }

func testConfig() Config { return Config{StartThreshold: 10, StopThreshold: 4} }

func newTest(t *testing.T, cfg Config, opts ...Option) (*Controller, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_000_000, 0)}
	c, err := New(cfg, append([]Option{WithClock(clk.now)}, opts...)...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, clk
}

func run(c *Controller, clk *fakeClock, secs int) {
	for range secs {
		clk.advance(time.Second)
		c.Tick()
	}
}

func observe(c *Controller, n int) {
	for range n {
		c.Observe()
	}
}

// T1: default configuration is off: no controller, nil-safe methods.
func TestOffIsNilAndNilSafe(t *testing.T) {
	c, err := New(Config{})
	if err != nil || c != nil {
		t.Fatalf("New(off) = %v, %v; want nil, nil", c, err)
	}
	c.Observe()
	c.Tick()
	if c.Active() || c.NextT3346() != 0 || c.Changed() != nil || c.Count() != 0 {
		t.Fatal("nil controller must be inert")
	}
}

// T2: the count reaching start_threshold activates and signals once.
func TestStartAtThreshold(t *testing.T) {
	c, _ := newTest(t, testConfig())
	observe(c, 9)
	if c.Active() {
		t.Fatal("active below the threshold")
	}
	c.Observe()
	if !c.Active() {
		t.Fatal("not active at the threshold")
	}
	select {
	case <-c.Changed():
	default:
		t.Fatal("no change signal")
	}
	observe(c, 20)
	select {
	case <-c.Changed():
		t.Fatal("second signal within one episode")
	default:
	}
}

func TestWindowSlides(t *testing.T) {
	c, clk := newTest(t, testConfig())
	observe(c, 9)
	clk.advance(10 * time.Second)
	c.Observe()
	if c.Active() || c.Count() != 1 {
		t.Fatalf("old messages still counted: active=%v count=%d", c.Active(), c.Count())
	}
}

// T4: recovery only after a full hold; a rebound restarts the hold.
func TestRecoveryHoldAndRebound(t *testing.T) {
	c, clk := newTest(t, testConfig())
	observe(c, 10) // t=0
	run(c, clk, 15)
	observe(c, 6) // rebound at t=15, above stop_threshold
	run(c, clk, 9)
	run(c, clk, 9) // t=33: count 0 since t=25
	if !c.Active() {
		t.Fatal("stopped before a full hold")
	}
	run(c, clk, 2) // t=35
	if c.Active() {
		t.Fatal("still active after a full hold")
	}
}

func TestZeroHoldStopsAtFirstTick(t *testing.T) {
	cfg := testConfig()
	cfg.StopHoldSecs = ip(0)
	c, clk := newTest(t, cfg)
	observe(c, 10)
	run(c, clk, 9)
	if !c.Active() {
		t.Fatal("stopped while the count is above stop_threshold")
	}
	run(c, clk, 1)
	if c.Active() {
		t.Fatal("not stopped")
	}
}

// T12: only representable GPRS timer 2 values inside [min,max], all reachable.
func TestT3346Values(t *testing.T) {
	next := 0
	c, _ := newTest(t, testConfig(), WithRandom(func(n int) int { v := next % n; next++; return v }))
	seen := map[time.Duration]bool{}
	for range 64 {
		d := c.NextT3346()
		if d < 900*time.Second || d > 1800*time.Second || d%time.Minute != 0 {
			t.Fatalf("T3346 %s out of range or not representable", d)
		}
		seen[d] = true
	}
	if len(seen) != 16 {
		t.Fatalf("distinct values = %d, want 16", len(seen))
	}
}

func TestRepresentableValues(t *testing.T) {
	for _, tc := range []struct {
		lo, hi int
		want   []int
	}{
		{2, 6, []int{2, 4, 6}},
		{58, 120, []int{58, 60, 62, 120}},
		{1860, 2520, []int{1860, 2160, 2520}},
		{11160, 11160, []int{11160}},
	} {
		got := representable(tc.lo, tc.hi)
		if len(got) != len(tc.want) {
			t.Fatalf("[%d,%d] = %v, want %v", tc.lo, tc.hi, got, tc.want)
		}
		for i, d := range got {
			if d != time.Duration(tc.want[i])*time.Second {
				t.Fatalf("[%d,%d] = %v, want %v", tc.lo, tc.hi, got, tc.want)
			}
		}
	}
}

// T14: invalid values are errors, also when the feature is off.
func TestValidate(t *testing.T) {
	bad := map[string]Config{
		"negative start":   {StartThreshold: -1},
		"negative stop":    {StopThreshold: -1},
		"stop >= start":    {StartThreshold: 5, StopThreshold: 5},
		"window 0":         {WindowSecs: ip(0)},
		"window 61":        {WindowSecs: ip(61)},
		"hold -1":          {StopHoldSecs: ip(-1)},
		"action unknown":   {OverloadAction: sp("reject-all")},
		"action empty":     {OverloadAction: sp("")},
		"reduction 100":    {TrafficLoadReductionPercent: 100},
		"reduction -1":     {TrafficLoadReductionPercent: -1},
		"t3346 min 1":      {T3346MinSecs: ip(1)},
		"t3346 max high":   {T3346MaxSecs: ip(11161)},
		"t3346 min>max":    {T3346MinSecs: ip(1200), T3346MaxSecs: ip(900)},
		"nothing in range": {T3346MinSecs: ip(63), T3346MaxSecs: ip(119)},
	}
	for name, cfg := range bad {
		if cfg.Validate() == nil {
			t.Errorf("%s: no error", name)
		}
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
	for name, cfg := range map[string]Config{
		"zero":             {},
		"stop when off":    {StopThreshold: 7},
		"on with defaults": {StartThreshold: 1},
		"hold 0":           {StopHoldSecs: ip(0)},
	} {
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestYAMLTagsAndDefaults(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("start_threshold: 10\nstop_threshold: 4\nwindow_secs: 5\nstop_hold_secs: 3\n"+
		"overload_action: permit-emergency-and-mt-only\ntraffic_load_reduction_percent: 50\n"+
		"t3346_min_secs: 60\nt3346_max_secs: 120\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	s := cfg.Settings()
	want := Settings{StartThreshold: 10, StopThreshold: 4, Window: 5 * time.Second, StopHold: 3 * time.Second,
		Action: ActionPermitEmergencyAndMT, ReductionPercent: 50, T3346Min: time.Minute, T3346Max: 2 * time.Minute}
	if s != want {
		t.Fatalf("settings = %+v", s)
	}
	d := Config{}.Settings()
	want = Settings{Window: 10 * time.Second, StopHold: 10 * time.Second, Action: ActionRejectRRCCRSignalling,
		T3346Min: 900 * time.Second, T3346Max: 1800 * time.Second}
	if d != want {
		t.Fatalf("defaults = %+v", d)
	}
}

// TS 24.501 §5.3.9 a), c), e), f).
func TestExemptRRCCause(t *testing.T) {
	for v := int64(0); v <= 11; v++ {
		want := v == 0 || v == 1 || v == 2 || v == 8 || v == 9
		if got := ExemptRRCCause(&v); got != want {
			t.Errorf("cause %d exempt = %v", v, got)
		}
	}
	if ExemptRRCCause(nil) {
		t.Error("absent cause must be rejectable")
	}
}

func TestConcurrentUse(t *testing.T) {
	c, clk := newTest(t, testConfig())
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				c.Observe()
				c.Tick()
				c.Active()
				c.Count()
				c.NextT3346()
				clk.advance(time.Millisecond)
			}
		}()
	}
	wg.Wait()
}

// Buckets are seconds since construction, not wall-clock seconds: the first
// second of a controller built in the middle of a Unix second is one bucket.
// With time.Now the difference uses the monotonic reading, so a wall-clock step
// does not move the window.
func TestBucketsCountFromConstruction(t *testing.T) {
	cfg := testConfig()
	cfg.WindowSecs = ip(1)
	clk := &fakeClock{t: time.Unix(1_000_000, int64(500*time.Millisecond))}
	c, err := New(cfg, WithClock(clk.now))
	if err != nil {
		t.Fatal(err)
	}
	observe(c, 9)
	clk.advance(600 * time.Millisecond) // next Unix second, same elapsed second
	c.Observe()
	if !c.Active() || c.Count() != 10 {
		t.Fatalf("active=%v count=%d", c.Active(), c.Count())
	}
	clk.advance(400 * time.Millisecond) // elapsed second 1
	if c.Count() != 0 {
		t.Fatalf("count = %d in the next second", c.Count())
	}
}

// A clock reading before construction (only possible with an injected clock
// without a monotonic reading) counts in the first second and never panics.
func TestClockBeforeConstruction(t *testing.T) {
	c, clk := newTest(t, testConfig())
	clk.advance(-time.Hour)
	observe(c, 10)
	c.Tick()
	if !c.Active() || c.Count() != 10 {
		t.Fatalf("active=%v count=%d", c.Active(), c.Count())
	}
}
