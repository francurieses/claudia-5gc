package server

import (
	"log/slog"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func cancelBody() map[string]interface{} {
	return map[string]interface{}{"hoState": "CANCELLED", "cause": "HO_FAILURE"}
}

// Ref: TS 29.502 §5.2.2.3.4.4; docs/procedures/N2Handover.md §10.7.
func TestHandoverCancel(t *testing.T) {
	tests := []struct {
		name, hoState, state, wantHO string
		wantCleared                  bool
		wantLevel                    string
	}{
		{"empty", "", "ACTIVE", hoStateNone, true, "INFO"},
		{"preparing", hoStatePreparing, "ACTIVE", hoStateNone, true, "INFO"},
		{"prepared", hoStatePrepared, "ACTIVE", hoStateNone, true, "INFO"},
		{"releasing", hoStatePrepared, sessionStateReleasing, hoStateNone, true, "INFO"},
		{"completed", hoStateCompleted, "ACTIVE", hoStateCompleted, false, "WARN"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, sess, upf := hoN2Fixture(t)
			logs := &lockedBuf{}
			s.logger = newJSONTestLogger(logs)
			prepareHO(s, sess, tc.hoState)
			sess.State = tc.state
			sess.HODirectForwarding, sess.HOTargetFailed, sess.HOReleaseOnDeactivate = true, true, true

			before := *sess
			for i := 0; i < 2; i++ { // repeat: same answer
				w := hoPost(s, hoTestRef, cancelBody())
				if w.Code != http.StatusOK {
					t.Fatalf("status = %d", w.Code)
				}
				if got := strings.TrimSpace(w.Body.String()); got != `{"hoState":"CANCELLED"}` {
					t.Fatalf("body = %s", got)
				}
			}
			if sess.HOState != tc.wantHO || sess.State != tc.state {
				t.Errorf("HOState=%q State=%q", sess.HOState, sess.State)
			}
			cleared := sess.HOTargetGNBIP == nil && sess.HOTargetDLTEID == 0 &&
				!sess.HODirectForwarding && !sess.HOTargetFailed && !sess.HOReleaseOnDeactivate
			if cleared != tc.wantCleared {
				t.Errorf("cleared = %v, want %v", cleared, tc.wantCleared)
			}
			// After COMPLETED nothing moves: handover fields and the DL tunnel are kept.
			if tc.hoState == hoStateCompleted {
				if !sess.HOTargetGNBIP.Equal(net.IPv4(10, 0, 0, 7)) || sess.HOTargetDLTEID != 0xABCD ||
					!sess.HODirectForwarding || !sess.HOTargetFailed || !sess.HOReleaseOnDeactivate {
					t.Errorf("HO data changed: %v %#x %v %v %v", sess.HOTargetGNBIP, sess.HOTargetDLTEID,
						sess.HODirectForwarding, sess.HOTargetFailed, sess.HOReleaseOnDeactivate)
				}
				if !reflect.DeepEqual(before, *sess) {
					t.Errorf("session changed: %+v -> %+v", before, *sess)
				}
			}
			logs.mu.Lock()
			out := logs.b.String()
			logs.mu.Unlock()
			for _, want := range []string{`"level":"` + tc.wantLevel + `"`, `"procedure":"N2Handover"`,
				`"interface":"Nsmf"`, `"direction":"IN"`, `"spec_ref":"TS 29.502 §5.2.2.3.4.4"`, `"seid":42`} {
				if !strings.Contains(out, want) {
					t.Errorf("log misses %s: %s", want, out)
				}
			}
			noPFCP(t, upf)
		})
	}
}

func TestHandoverCancelUnknownContext(t *testing.T) {
	s, _, upf := hoN2Fixture(t)
	w := hoPost(s, "nope", cancelBody())
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d", w.Code)
	}
	m := hoDecodeResp(t, w)
	if e, _ := m["error"].(map[string]interface{}); e["cause"] != "CONTEXT_NOT_FOUND" {
		t.Errorf("body = %v", m)
	}
	if _, ok := m["n2SmInfo"]; ok {
		t.Error("unexpected n2SmInfo")
	}
	noPFCP(t, upf)
}

// A 4xx/5xx answer to PREPARING or HANDOVER_REQ_ACK leaves hoState NONE.
// Ref: TS 29.502 §5.2.2.3.4.2.
func TestRejectedHandoverUpdateResetsHOState(t *testing.T) {
	bad := b64s([]byte{0xff, 0xff, 0xff})
	for name, body := range map[string]map[string]interface{}{
		"preparing": {"hoState": hoStatePreparing, "n2SmInfoType": n2SmInfoTypeHandoverRequired, "n2SmInfo": bad},
		"req-ack":   {"hoState": hoStatePrepared, "n2SmInfoType": n2SmInfoTypeHandoverReqAck, "n2SmInfo": bad},
	} {
		t.Run(name, func(t *testing.T) {
			s, sess, upf := hoN2Fixture(t)
			prepareHO(s, sess, hoStatePrepared)
			sess.HODirectForwarding = true
			if w := hoPost(s, hoTestRef, body); w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d", w.Code)
			}
			if sess.HOState != hoStateNone || sess.HOTargetGNBIP != nil || sess.HOTargetDLTEID != 0 || sess.HODirectForwarding {
				t.Errorf("HO data not reset: %q %v %d %v", sess.HOState, sess.HOTargetGNBIP, sess.HOTargetDLTEID, sess.HODirectForwarding)
			}
			noPFCP(t, upf)
		})
	}
}

// Cancel concurrent with Handover Complete must be race free and end NONE or COMPLETED.
func TestHandoverCancelConcurrentWithComplete(t *testing.T) {
	s, sess, _ := hoRespFixture(t)
	s.logger = slog.New(slog.DiscardHandler)
	prepareHO(s, sess, hoStatePrepared)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); completePost(s) }()
	go func() { defer wg.Done(); hoPost(s, hoTestRef, cancelBody()) }()
	wg.Wait()
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	if sess.HOState != hoStateCompleted && sess.HOState != hoStateNone {
		t.Errorf("HOState = %q", sess.HOState)
	}
	if sess.HOTargetGNBIP != nil {
		t.Errorf("target IP kept: %v", sess.HOTargetGNBIP)
	}
}
