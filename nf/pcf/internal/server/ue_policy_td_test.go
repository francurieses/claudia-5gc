package server

// URSP rules that cannot be encoded are left out of the UE policy.
// Ref: TS 24.526 §5.2; TS 29.525 §4.2.2.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/config"
	"github.com/francurieses/claudia-5gc/nf/pcf/internal/policy"
	"github.com/francurieses/claudia-5gc/shared/types"
)

func tdConfigRule(prec uint8, matchAll bool, dnns ...string) config.URSPRuleConfig {
	r := config.URSPRuleConfig{Precedence: prec}
	r.TrafficDescriptor.MatchAll = matchAll
	r.TrafficDescriptor.DNNs = dnns
	return r
}

func createURSP(t *testing.T, rules ...config.URSPRuleConfig) (map[string]any, []map[string]any) {
	t.Helper()
	p := newPushPCF(t, tShort)
	p.s.cfg.DefaultURSP.Rules = rules
	w := serve(p.s, http.MethodPost, "/npcf-ue-policy-control/v1/policies", `{"supi":"`+tSUPI+`"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	var warns []map[string]any
	for _, rec := range logRecords(t, p.logs) {
		if rec["level"] == "WARN" && rec["spec_ref"] == "TS 24.526 §5.2" {
			assertMandatory(t, rec)
			if rec["supi"] != tSUPI {
				t.Errorf("WARN without supi: %v", rec)
			}
			warns = append(warns, rec)
		}
	}
	return resp, warns
}

func TestUEPolicyCreate_RejectedRuleLeftOut(t *testing.T) {
	resp, warns := createURSP(t,
		tdConfigRule(10, true, "internet"), tdConfigRule(20, false, "ims"), tdConfigRule(255, true))
	want, err := policy.EncodeURSPRules([]types.URSPRule{
		{Precedence: 20, TrafficDescriptor: types.TrafficDescriptor{DNNs: []string{"ims"}}},
		{Precedence: 255, TrafficDescriptor: types.TrafficDescriptor{MatchAll: true}},
	}, "00101")
	if err != nil {
		t.Fatal(err)
	}
	if got := resp["uePolicy"]; got != base64.StdEncoding.EncodeToString(want) {
		t.Errorf("uePolicy = %v, want %x", got, want)
	}
	if len(warns) != 1 || warns[0]["result"] != "REJECT" || warns[0]["precedence"] != float64(10) {
		t.Fatalf("warns = %v", warns)
	}
	if reason, _ := warns[0]["reason"].(string); !strings.Contains(reason, "match-all") {
		t.Errorf("reason = %q", reason)
	}
}

func TestUEPolicyCreate_AllRulesRejected(t *testing.T) {
	resp, warns := createURSP(t, tdConfigRule(10, true, "ims"), tdConfigRule(20, false, ""))
	if v, ok := resp["uePolicy"]; ok {
		t.Errorf("uePolicy = %v, want none", v)
	}
	if len(warns) != 3 {
		t.Fatalf("want one WARN per rule and one for nothing left, got %v", warns)
	}
}

func TestDefaultURSPRules_MapsEveryComponent(t *testing.T) {
	r := config.URSPRuleConfig{Precedence: 10}
	r.TrafficDescriptor.PortRanges = []config.URSPPortRangeConfig{{Low: 5000, High: 5100}}
	r.TrafficDescriptor.ConnCapabilities = []uint8{1}
	s := newTestPCF(t)
	s.cfg.DefaultURSP.Rules = []config.URSPRuleConfig{r}
	got := s.defaultURSPRules()[0].TrafficDescriptor
	want := types.TrafficDescriptor{PortRanges: []types.PortRange{{Low: 5000, High: 5100}}, ConnCapabilities: []uint8{1}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("td = %+v, want %+v", got, want)
	}
}
