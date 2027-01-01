package server_test

import (
	"encoding/json"
	"net/http"
	"path"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

func restartBinding(recovery string) string {
	b := `{"ipv4Addr":"10.60.0.9","dnn":"internet","snssai":{"sst":1},"pcfFqdn":"pcf.example",` +
		`"pcfId":"11111111-1111-4111-8111-111111111111"`
	if recovery != "" {
		b += `,"recoveryTime":"` + recovery + `"`
	}
	return b + "}"
}

// TestRegisterReplacement checks the handler side of replacing the stale
// binding of a restarted PCF: status, gauge, logs and the old bindingId.
func TestRegisterReplacement(t *testing.T) {
	h, logs := newFeatureBSF(t, profileNamed(t, "rel19"), implCatalog())
	gauge := func() float64 { return testutil.ToFloat64(metrics.BSFBindingsActive) }
	ok := metrics.ProcedureTotal.WithLabelValues("BSF", "PcfBindingRegister", "OK")

	first, _ := rawPost(t, h, restartBinding("2026-12-26T10:00:00Z"))
	if first.StatusCode != http.StatusCreated {
		t.Fatalf("first: %d", first.StatusCode)
	}
	oldID := path.Base(first.Header.Get("Location"))
	g, c := gauge(), testutil.ToFloat64(ok)

	// Malformed recoveryTime: 403 (not 400), logged.
	if resp, _ := rawPost(t, h, restartBinding("not-a-date-time")); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("malformed: %d", resp.StatusCode)
	}

	second, _ := rawPost(t, h, restartBinding("2026-12-26T10:05:00Z"))
	if second.StatusCode != http.StatusCreated {
		t.Fatalf("second: %d", second.StatusCode)
	}
	newID := path.Base(second.Header.Get("Location"))
	if newID == oldID {
		t.Fatal("bindingId not renewed")
	}
	if gauge() != g || testutil.ToFloat64(ok) != c+1 {
		t.Fatalf("gauge %v->%v, OK counter %v->%v", g, gauge(), c, testutil.ToFloat64(ok))
	}
	if resp := do(t, h, http.MethodDelete, "/nbsf-management/v1/pcfBindings/"+oldID, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("delete old: %d", resp.StatusCode)
	}
	if resp := do(t, h, http.MethodDelete, "/nbsf-management/v1/pcfBindings/"+newID, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete new: %d", resp.StatusCode)
	}

	want := map[string]map[string]any{
		"register: malformed recoveryTime treated as absent": {"level": "WARN"},
		"register: duplicate binding detected": {"level": "WARN", "result": "REJECT",
			"reason": "recovery_time_absent_or_invalid"},
		"register: stale PCF binding replaced": {"level": "INFO", "result": "OK",
			"binding_id": newID, "replaced_binding_id": oldID, "spec_ref": "TS 23.527 §6.4.2"},
	}
	for _, line := range strings.Split(strings.TrimSpace(string(logs.bytes())), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		msg, _ := rec["msg"].(string)
		for k, v := range want[msg] {
			if rec[k] != v {
				t.Errorf("%s: %s = %v, want %v", msg, k, rec[k], v)
			}
		}
		delete(want, msg)
	}
	if len(want) != 0 {
		t.Errorf("log records not found: %v", want)
	}
}
