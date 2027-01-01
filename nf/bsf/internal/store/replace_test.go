package store

import (
	"fmt"
	"sync"
	"testing"
)

const (
	pcfA = "11111111-1111-4111-8111-111111111111"
	pcfB = "22222222-2222-4222-8222-222222222222"
	t0   = "2026-12-26T10:00:00Z"
	t1   = "2026-12-26T10:05:00Z"
)

func rb(id, supi, pcfID, recovery string) *PcfBinding {
	return &PcfBinding{BindingID: id, Supi: supi, Ipv4Addr: "10.60.0.1", PcfId: pcfID, RecoveryTime: recovery}
}

// TestRegisterDecisionTable covers every row of the decision table in
// docs/procedures/binding-support.md.
func TestRegisterDecisionTable(t *testing.T) {
	tests := []struct {
		name            string
		replace         bool
		reqPcf, reqTime string
		oldPcf, oldTime string
		want            Conflict
	}{
		{"profile without replacement", false, pcfA, t1, pcfA, t0, ConflictReplacementDisabled},
		{"pcfId missing", true, "", t1, pcfA, t0, ConflictPcfIDMissing},
		{"pcfId missing on both", true, "", t1, "", t0, ConflictPcfIDMissing},
		{"pcfId different", true, pcfB, t1, pcfA, t0, ConflictPcfIDMismatch},
		{"stored without pcfId", true, pcfA, t1, "", t0, ConflictPcfIDMismatch},
		{"request time absent", true, pcfA, "", pcfA, t0, ConflictRecoveryTimeInvalid},
		{"request time malformed", true, pcfA, "not-a-date-time", pcfA, "", ConflictRecoveryTimeInvalid},
		{"stored time absent", true, pcfA, t1, pcfA, "", ""},
		{"stored time malformed", true, pcfA, t1, pcfA, "garbage", ""},
		{"stored time older", true, pcfA, t1, pcfA, t0, ""},
		{"newer by a fraction", true, pcfA, "2026-12-26T10:00:00.5Z", pcfA, t0, ""},
		{"newer instant, smaller string", true, pcfA, "2026-12-26T09:05:00-01:00", pcfA, t0, ""},
		{"equal", true, pcfA, t0, pcfA, t0, ConflictRecoveryTimeNotNewer},
		{"equal instant, other offset", true, pcfA, "2026-12-26T11:00:00+01:00", pcfA, t0, ConflictRecoveryTimeNotNewer},
		{"older", true, pcfA, t0, pcfA, t1, ConflictRecoveryTimeNotNewer},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := New()
			if _, ok := s.Create(rb("old", "imsi-1", tc.oldPcf, tc.oldTime)); !ok {
				t.Fatal("seed")
			}
			res := s.Register(rb("new", "imsi-2", tc.reqPcf, tc.reqTime), tc.replace)
			if res.Conflict != tc.want {
				t.Fatalf("conflict = %q, want %q", res.Conflict, tc.want)
			}
			owner, gone, supi, goneSupi := "new", "old", "imsi-2", "imsi-1"
			if tc.want != "" {
				owner, gone, supi, goneSupi = "old", "new", "imsi-1", "imsi-2"
				if res.Binding != nil || res.ReplacedID != "" || res.ExistingPcfID != tc.oldPcf {
					t.Fatalf("refusal result: %+v", res)
				}
			} else if res.ReplacedID != "old" || res.Binding.BindingID != "new" {
				t.Fatalf("replace result: %+v", res)
			}
			assertOnly(t, s, owner, supi)
			if _, ok := s.supiIndex[goneSupi]; ok {
				t.Fatalf("supi index still holds %s", goneSupi)
			}
			if s.Delete(gone) {
				t.Fatalf("delete of %s succeeded", gone)
			}
			assertOnly(t, s, owner, supi)
		})
	}
}

// assertOnly checks that id is the only record and that both indices point to it.
func assertOnly(t *testing.T, s *Store, id, supi string) {
	t.Helper()
	if len(s.bindings) != 1 || s.bindings[id] == nil {
		t.Fatalf("bindings = %v, want only %s", s.bindings, id)
	}
	if got := s.ipv4Index[ipv4Key("10.60.0.1", "")]; got != id {
		t.Fatalf("ipv4 index = %q, want %q", got, id)
	}
	if got := s.supiIndex[supi]; len(got) != 1 || got[0] != id {
		t.Fatalf("supi index[%s] = %v, want [%s]", supi, got, id)
	}
}

func TestRegisterReplaceKeepsOtherBindings(t *testing.T) {
	s := New()
	s.Create(rb("old", "imsi-1", pcfA, t0))
	other := rb("other", "imsi-1", pcfA, t0)
	other.Ipv4Addr = "10.60.0.2"
	s.Create(other)
	domain := rb("domain", "", pcfA, t0)
	domain.IpDomain = "d2"
	s.Create(domain)

	if res := s.Register(rb("new", "imsi-1", pcfA, t1), true); res.ReplacedID != "old" {
		t.Fatalf("result: %+v", res)
	}
	if len(s.bindings) != 3 || s.bindings["other"] == nil || s.bindings["domain"] == nil {
		t.Fatalf("bindings = %v", s.bindings)
	}
	if got := fmt.Sprint(s.supiIndex["imsi-1"]); got != "[other new]" {
		t.Fatalf("supi index = %s", got)
	}
}

func TestRegisterConcurrentReplace(t *testing.T) {
	s := New()
	s.Create(rb("old", "imsi-1", pcfA, t0))
	const n = 50
	var wg sync.WaitGroup
	results := make([]RegisterResult, n)
	for i := range n {
		wg.Add(2)
		go func() {
			defer wg.Done()
			rec := fmt.Sprintf("2026-12-26T11:00:%02dZ", i)
			results[i] = s.Register(rb(fmt.Sprintf("n%d", i), "imsi-1", pcfA, rec), true)
		}()
		go func() {
			defer wg.Done()
			s.Delete("old")
			s.FindByQuery(&DiscoveryQuery{Supi: "imsi-1"})
		}()
	}
	wg.Wait()
	// The newest recoveryTime always wins, whatever the order.
	assertOnly(t, s, fmt.Sprintf("n%d", n-1), "imsi-1")
}
