package main

import (
	"math"
	"sort"
)

// Trend rule constants (docs/performance/control-plane-load.md, "Growth rule").
const (
	trendWindows    = 12   // the period after the warm-up is split into this many windows
	trendMinWindows = 8    // fewer windows with data = inconclusive
	trendAlpha      = 0.05 // one-sided Mann-Kendall significance
	trendMinWidth   = 60   // seconds; a shorter window is not longer than a soak cycle
	trendMinRel     = 0.10 // and the projected rise is at least 10 % of the first level
)

// percentile is the nearest-rank percentile of v (p in 0..100).
func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	if i < 0 {
		i = 0
	}
	return s[i]
}

// trend is the verdict on one resource series.
type trend struct {
	First     float64 `json:"first"`      // median of the first window
	Last      float64 `json:"last"`       // median of the last window
	PerHour   float64 `json:"per_hour"`   // Theil-Sen slope
	Projected float64 `json:"projected"`  // slope times the observed period
	PValue    float64 `json:"p_value"`    // one-sided Mann-Kendall
	Windows   int     `json:"windows"`    // windows with data
	Growth    bool    `json:"growth"`     // both conditions of the rule hold
	Unknown   bool    `json:"unmeasured"` // too few windows
}

// growthTrend applies the growth rule: windowed medians, one-sided Mann-Kendall p < 0.05 AND a
// Theil-Sen rise over the period of at least max(10 % of the first window, absFloor).
func growthTrend(ts, v []float64, from, to, absFloor float64) trend {
	width := (to - from) / trendWindows
	if width < trendMinWidth {
		return trend{Unknown: true}
	}
	buckets := make([][]float64, trendWindows)
	for i := range ts {
		if ts[i] < from || ts[i] > to {
			continue
		}
		b := min(int((ts[i]-from)/width), trendWindows-1)
		buckets[b] = append(buckets[b], v[i])
	}
	var x, y []float64
	for i, b := range buckets {
		if len(b) > 0 {
			x = append(x, from+(float64(i)+0.5)*width)
			y = append(y, percentile(b, 50))
		}
	}
	t := trend{Windows: len(y)}
	if len(y) < trendMinWindows {
		t.Unknown = true
		return t
	}
	t.First, t.Last = y[0], y[len(y)-1]
	var slopes []float64
	s := 0.0
	ties := map[float64]int{}
	for i := range y {
		ties[y[i]]++
		for j := i + 1; j < len(y); j++ {
			slopes = append(slopes, (y[j]-y[i])/(x[j]-x[i]))
			switch {
			case y[j] > y[i]:
				s++
			case y[j] < y[i]:
				s--
			}
		}
	}
	slope := percentile(slopes, 50)
	n := float64(len(y))
	variance := n * (n - 1) * (2*n + 5)
	for _, c := range ties {
		f := float64(c)
		variance -= f * (f - 1) * (2*f + 5)
	}
	variance /= 18
	z := 0.0
	if s > 0 && variance > 0 {
		z = (s - 1) / math.Sqrt(variance)
	}
	t.PValue = 0.5 * math.Erfc(z/math.Sqrt2)
	t.PerHour = slope * 3600
	t.Projected = slope * (to - from)
	t.Growth = t.PValue < trendAlpha && t.Projected >= math.Max(trendMinRel*t.First, absFloor)
	return t
}
