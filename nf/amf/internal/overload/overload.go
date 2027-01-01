// Package overload implements the AMF overload detector: a sliding-window count
// of INITIAL UE MESSAGEs with start/stop hysteresis, and the T3346 back-off
// value selection. A nil *Controller means the feature is off.
//
// Ref: TS 23.501 §5.19.5, §5.19.7; TS 24.501 §5.3.9; docs/procedures/OverloadControl.md.
package overload

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Overload Action configuration names (TS 38.413 §9.3.1.105).
const (
	ActionRejectNonEmergencyMoDt  = "reject-non-emergency-mo-dt"
	ActionRejectRRCCRSignalling   = "reject-rrc-cr-signalling"
	ActionPermitEmergencyAndMT    = "permit-emergency-and-mt-only"
	ActionPermitHighPriorityAndMT = "permit-high-priority-and-mt-only"
)

// Configuration defaults and bounds (project operator policy, design §8).
const (
	defaultWindowSecs   = 10
	maxWindowSecs       = 60
	defaultStopHoldSecs = 10
	// defaultT3346MinSecs / defaultT3346MaxSecs bound the back-off assigned with
	// 5GMM cause #22 (TS 24.501 §5.3.9).
	defaultT3346MinSecs = 900
	defaultT3346MaxSecs = 1800
	minT3346Secs        = 2
	// maxT3346Secs is 31 decihours, the largest GPRS timer 2 value (TS 24.008 §10.5.7.4).
	maxT3346Secs = 11160
)

// Event is the start or the end of an overload episode, queued for logging.
type Event struct {
	Episode uint64
	Started bool
	// Count is the window count at the transition.
	Count int
	// Duration is how long the episode lasted (end only).
	Duration time.Duration
}

// UnmarshalYAML rejects unknown keys in the block: a mistyped start_threshold
// would otherwise silently leave the feature off.
func (c *Config) UnmarshalYAML(n *yaml.Node) error {
	var keys map[string]any // merge keys and aliases resolved
	if err := n.Decode(&keys); err != nil {
		return fmt.Errorf("amf: overload_control: %w", err)
	}
	t := reflect.TypeFor[Config]()
	known := make(map[string]bool, t.NumField())
	for i := range t.NumField() {
		known[t.Field(i).Tag.Get("yaml")] = true
	}
	for k := range keys {
		if !known[k] {
			return fmt.Errorf("amf: overload_control: unknown key %q", k)
		}
	}
	type plain Config
	if err := n.Decode((*plain)(c)); err != nil {
		return fmt.Errorf("amf: overload_control: %w", err)
	}
	return nil
}

// Config is the operator configuration block overload_control. Pointer fields
// distinguish an absent key (documented default) from an explicit value.
type Config struct {
	StartThreshold              int     `yaml:"start_threshold"`
	StopThreshold               int     `yaml:"stop_threshold"`
	WindowSecs                  *int    `yaml:"window_secs"`
	StopHoldSecs                *int    `yaml:"stop_hold_secs"`
	OverloadAction              *string `yaml:"overload_action"`
	TrafficLoadReductionPercent int     `yaml:"traffic_load_reduction_percent"`
	T3346MinSecs                *int    `yaml:"t3346_min_secs"`
	T3346MaxSecs                *int    `yaml:"t3346_max_secs"`
}

// Settings is a Config with the defaults applied.
type Settings struct {
	StartThreshold, StopThreshold int
	Window, StopHold              time.Duration
	Action                        string
	ReductionPercent              int
	T3346Min, T3346Max            time.Duration
}

// Enabled reports whether the feature is on.
func (c Config) Enabled() bool { return c.StartThreshold > 0 }

// Settings applies the defaults.
func (c Config) Settings() Settings {
	val := func(p *int, def int) int {
		if p == nil {
			return def
		}
		return *p
	}
	secs := func(p *int, def int) time.Duration { return time.Duration(val(p, def)) * time.Second }
	action := ActionRejectRRCCRSignalling
	if c.OverloadAction != nil {
		action = *c.OverloadAction
	}
	return Settings{
		StartThreshold: c.StartThreshold, StopThreshold: c.StopThreshold,
		Window: secs(c.WindowSecs, defaultWindowSecs), StopHold: secs(c.StopHoldSecs, defaultStopHoldSecs),
		Action: action, ReductionPercent: c.TrafficLoadReductionPercent,
		T3346Min: secs(c.T3346MinSecs, defaultT3346MinSecs), T3346Max: secs(c.T3346MaxSecs, defaultT3346MaxSecs),
	}
}

// Validate checks the block, also when the feature is off.
func (c Config) Validate() error {
	s := c.Settings()
	bad := func(format string, args ...any) error {
		return fmt.Errorf("amf: overload_control: "+format, args...)
	}
	switch {
	case s.StartThreshold < 0:
		return bad("start_threshold %d is negative", s.StartThreshold)
	case s.StopThreshold < 0:
		return bad("stop_threshold %d is negative", s.StopThreshold)
	case s.StartThreshold > 0 && s.StopThreshold >= s.StartThreshold:
		return bad("stop_threshold %d must be below start_threshold %d", s.StopThreshold, s.StartThreshold)
	case s.Window < time.Second || s.Window > maxWindowSecs*time.Second:
		return bad("window_secs out of range 1..%d", maxWindowSecs)
	case s.StopHold < 0:
		return bad("stop_hold_secs is negative")
	case s.ReductionPercent < 0 || s.ReductionPercent > 99:
		return bad("traffic_load_reduction_percent %d out of range 0..99", s.ReductionPercent)
	case s.T3346Min < minT3346Secs*time.Second || s.T3346Min > maxT3346Secs*time.Second,
		s.T3346Max < minT3346Secs*time.Second || s.T3346Max > maxT3346Secs*time.Second:
		return bad("t3346_min_secs / t3346_max_secs out of range %d..%d", minT3346Secs, maxT3346Secs)
	case s.T3346Min > s.T3346Max:
		return bad("t3346_min_secs exceeds t3346_max_secs")
	}
	switch s.Action {
	case ActionRejectNonEmergencyMoDt, ActionRejectRRCCRSignalling,
		ActionPermitEmergencyAndMT, ActionPermitHighPriorityAndMT:
	default:
		return bad("unknown overload_action %q", s.Action)
	}
	if len(representable(int(s.T3346Min/time.Second), int(s.T3346Max/time.Second))) == 0 {
		return bad("no GPRS timer 2 value between t3346_min_secs and t3346_max_secs")
	}
	return nil
}

// representable returns the distinct GPRS timer 2 durations inside [lo, hi]
// seconds: 0..31 units of 2 s, 1 min or 6 min. Ref: TS 24.008 §10.5.7.4
func representable(lo, hi int) []time.Duration {
	var out []time.Duration
	for _, unit := range []int{2, 60, 360} {
		for v := 1; v <= 31; v++ {
			if s := v * unit; s >= lo && s <= hi {
				out = append(out, time.Duration(s)*time.Second)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type bucket struct {
	sec int64
	n   int
}

// Controller detects overload. All methods are safe for concurrent use and on a
// nil receiver (feature off).
type Controller struct {
	set     Settings
	values  []time.Duration
	now     func() time.Time
	intn    func(int) int
	changed chan struct{}

	// t0 is the construction time. Buckets are numbered by now.Sub(t0), which
	// uses the monotonic reading of time.Now: wall-clock steps do not move them.
	t0 time.Time

	mu         sync.Mutex
	startedAt  time.Time
	events     []Event  // not yet drained
	buckets    []bucket // one per second of the window
	active     bool
	belowSince time.Time // zero while the count is above stop_threshold
	episode    uint64
}

// Option customises a Controller.
type Option func(*Controller)

// WithClock replaces the time source.
func WithClock(now func() time.Time) Option { return func(c *Controller) { c.now = now } }

// WithRandom replaces the random source; intn returns a value in [0, n) and must
// be safe for concurrent use.
func WithRandom(intn func(n int) int) Option { return func(c *Controller) { c.intn = intn } }

// New validates cfg and returns the controller, or nil when the feature is off.
func New(cfg Config, opts ...Option) (*Controller, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		return nil, nil
	}
	s := cfg.Settings()
	c := &Controller{
		set:     s,
		values:  representable(int(s.T3346Min/time.Second), int(s.T3346Max/time.Second)),
		now:     time.Now,
		intn:    rand.IntN,
		changed: make(chan struct{}, 1),
		buckets: make([]bucket, int(s.Window/time.Second)),
	}
	for _, o := range opts {
		o(c)
	}
	c.t0 = c.now()
	return c, nil
}

// Settings returns the effective configuration (zero when off).
func (c *Controller) Settings() Settings {
	if c == nil {
		return Settings{}
	}
	return c.set
}

// Observe counts one INITIAL UE MESSAGE and starts overload when the window
// count reaches start_threshold.
func (c *Controller) Observe() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	sec := c.second(now)
	b := &c.buckets[sec%int64(len(c.buckets))]
	if b.sec != sec {
		*b = bucket{sec: sec}
	}
	b.n++
	n := c.countLocked(sec)
	switch {
	case !c.active && n >= c.set.StartThreshold:
		c.active, c.belowSince = true, time.Time{}
		c.episode++
		c.startedAt = now
		c.events = append(c.events, Event{Episode: c.episode, Started: true, Count: n})
		c.signal()
	case c.active && n > c.set.StopThreshold:
		c.belowSince = time.Time{} // rebound: the hold starts again
	}
}

// Tick evaluates recovery: overload ends once the count stayed at or below
// stop_threshold for stop_hold_secs.
func (c *Controller) Tick() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.active {
		return
	}
	now := c.now()
	n := c.countLocked(c.second(now))
	if n > c.set.StopThreshold {
		c.belowSince = time.Time{}
		return
	}
	if c.belowSince.IsZero() {
		c.belowSince = now
	}
	if now.Sub(c.belowSince) >= c.set.StopHold {
		c.active, c.belowSince = false, time.Time{}
		c.events = append(c.events, Event{Episode: c.episode, Count: n, Duration: now.Sub(c.startedAt)})
		c.signal()
	}
}

// second is the bucket number of now. An injected clock that goes back before t0
// counts in the first second.
func (c *Controller) second(now time.Time) int64 {
	return max(0, int64(now.Sub(c.t0)/time.Second))
}

// DrainEvents returns, once each and in order, the episode starts and ends since
// the previous call. Unlike Changed it does not coalesce.
func (c *Controller) DrainEvents() []Event {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.events
	c.events = nil
	return out
}

func (c *Controller) countLocked(sec int64) int {
	n := 0
	for _, b := range c.buckets {
		if b.sec > sec-int64(len(c.buckets)) && b.sec <= sec {
			n += b.n
		}
	}
	return n
}

func (c *Controller) signal() {
	select {
	case c.changed <- struct{}{}:
	default:
	}
}

// Active reports whether the AMF is overloaded (including the hold time).
func (c *Controller) Active() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active
}

// Count returns the messages in the current window.
func (c *Controller) Count() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.countLocked(c.second(c.now()))
}

// Episode returns the number of overload episodes started so far.
func (c *Controller) Episode() uint64 {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.episode
}

// Changed receives after Active changed (coalesced); nil when off.
func (c *Controller) Changed() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.changed
}

// NextT3346 picks uniformly among the representable durations of the configured
// range, so that UE timeouts are not synchronised. Ref: TS 24.501 §5.3.9
func (c *Controller) NextT3346() time.Duration {
	if c == nil {
		return 0
	}
	return c.values[c.intn(len(c.values))]
}
