package mgmt

import (
	"io"
	"testing"
)

// TestUESubtreeRouting: known paths keep their behaviour; an unknown
// multi-segment sub-path is 404 and never reaches deregistration.
func TestUESubtreeRouting(t *testing.T) {
	const base = "/amf/v1/ue-contexts/"
	for _, tc := range []struct {
		method, path     string
		code             int
		deregs, releases int
	}{
		{"GET", base, 200, 0, 0},
		{"POST", base, 405, 0, 0},
		{"DELETE", base, 400, 0, 0},
		{"GET", base + keysSUPI, 200, 0, 0},
		{"DELETE", base + keysSUPI, 202, 1, 0},
		{"PUT", base + keysSUPI, 405, 0, 0},
		{"DELETE", base + "imsi-001010000000999", 404, 0, 0},
		{"DELETE", base + keysSUPI + "/pdu-sessions/1", 202, 0, 1},
		{"GET", base + keysSUPI + "/pdu-sessions/1", 405, 0, 0},
		{"GET", base + keysSUPI + "/push-policies", 405, 0, 0},
		{"DELETE", base + keysSUPI + "/push-policies", 405, 0, 0},
		{"GET", base + keysSUPI + "/nssaa/reauth", 405, 0, 0},
		{"GET", base + keysSUPI + "/nssaa/revoke", 405, 0, 0},
		{"GET", base + keysSUPI + "/pdu-sessions/1/qos", 405, 0, 0},
		{"GET", base + keysSUPI + "/unknown", 404, 0, 0},
		{"POST", base + keysSUPI + "/unknown", 404, 0, 0},
		{"DELETE", base + keysSUPI + "/unknown", 404, 0, 0},
		{"DELETE", base + keysSUPI + "/", 404, 0, 0},
		{"DELETE", base + keysSUPI + "%2Fx", 404, 0, 0},
		{"DELETE", base + keysSUPI + "/pdu-sessions/1/unknown", 404, 0, 0},
		{"DELETE", base + "a/b/pdu-sessions/1", 404, 0, 0},
	} {
		ues, act := keysUEs(), &fakeActions{}
		// UEs whose "SUPI" is a whole sub-path expose a mis-routed DELETE: without
		// them it would also be 404 ("UE not found").
		for _, alias := range []string{keysSUPI + "/unknown", keysSUPI + "/", keysSUPI + "/x",
			keysSUPI + "/pdu-sessions/1/unknown", "a/b", "a/b/pdu-sessions/1"} {
			ues[alias] = ues[keysSUPI]
		}
		rec := mgmtReq(keysMux(ues, act, false, io.Discard), tc.method, tc.path)
		if rec.Code != tc.code || act.deregs != tc.deregs || len(act.calls) != tc.releases {
			t.Errorf("%s %s: status=%d deregs=%d releases=%d; want %d/%d/%d", tc.method, tc.path,
				rec.Code, act.deregs, len(act.calls), tc.code, tc.deregs, tc.releases)
		}
	}
}
