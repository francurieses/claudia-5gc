package server

// bsf_recovery_test.go - recoveryTime of the PcfBinding and the 403 answer to
// Nbsf_Management_Register.
// Ref: TS 29.521 §4.2.2.2, §5.6.2.2; TS 23.527 §6.4.2.

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/francurieses/claudia-5gc/shared/capability"
)

func TestRecoveryTimeSetByNew(t *testing.T) {
	before := time.Now()
	s, _ := newFeaturePCF(t, nil, Catalogs{})
	after := time.Now()

	got, err := time.Parse(time.RFC3339Nano, s.recoveryTime)
	if err != nil {
		t.Fatalf("recoveryTime %q: %v", s.recoveryTime, err)
	}
	if !strings.HasSuffix(s.recoveryTime, "Z") {
		t.Errorf("recoveryTime %q is not UTC", s.recoveryTime)
	}
	// Round(0) drops the monotonic reading so that wall clocks are compared.
	if got.Before(before.Round(0).Truncate(time.Microsecond)) || got.After(after.Round(0)) {
		t.Errorf("recoveryTime %v outside [%v, %v]", got, before, after)
	}
}

// TestRecoveryTimeSameOnEveryRegister checks the value is fixed for the
// lifetime of the server.
func TestRecoveryTimeSameOnEveryRegister(t *testing.T) {
	bodies := make(chan string, 2)
	s, _ := newTestPCFWithBSF(t, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		bodies <- string(b)
		w.Header().Set("Location", "/nbsf-management/v1/pcfBindings/b-1")
		w.WriteHeader(http.StatusCreated)
	})
	s.SetProfile(udrTestProfile(t, capability.ProfileRel19))

	for _, ip := range []string{"10.60.0.1", "10.60.0.2"} {
		postSmPolicyWithIP(t, s, "imsi-001010000000001", "internet", ip)
		var got PcfBindingRequest
		if err := json.Unmarshal([]byte(<-bodies), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got.RecoveryTime != s.recoveryTime {
			t.Errorf("recoveryTime = %q, want %q", got.RecoveryTime, s.recoveryTime)
		}
	}
}

func TestBSFRegisterRejected(t *testing.T) {
	tests := []struct {
		name, body, cause string
	}{
		{"cause from body", `{"cause":"OTHER_CAUSE"}`, "OTHER_CAUSE"},
		{"bindingId ignored", `{"cause":"EXISTING_BINDING_INFO_FOUND","bindingId":"binding-stale"}`,
			causeExistingBindingInfoFound},
		{"empty body", "", causeExistingBindingInfoFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var deletes atomic.Int32
			bsf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					deletes.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(bsf.Close)
			client := &HTTPBSFClient{BaseURL: bsf.URL, Client: bsf.Client()}

			id, err := client.RegisterBinding(t.Context(), &PcfBindingRequest{})
			var rejected *BindingRejectedError
			if id != "" || !errors.As(err, &rejected) || rejected.Cause != tc.cause {
				t.Fatalf("RegisterBinding = %q, %v; want empty id and cause %s", id, err, tc.cause)
			}

			// Create the policy without a BSF, then register synchronously.
			s, _ := newFeaturePCF(t, nil, Catalogs{})
			_, policyID := postSmPolicyWithIP(t, s, "imsi-001010000000001", "internet", "10.60.0.1")
			s.WithBSFClient(client)
			logs := &syncBuf{}
			s.registerBSFBinding(slog.New(slog.NewJSONHandler(logs, nil)), policyID, &PcfBindingRequest{})

			out := string(logs.bytes())
			for _, field := range []string{`"level":"WARN"`, `"result":"REJECT"`, `"cause":"` + tc.cause + `"`} {
				if !strings.Contains(out, field) {
					t.Errorf("log lacks %s: %s", field, out)
				}
			}
			if strings.Contains(out, `"result":"OK"`) {
				t.Errorf("rejected register logged as OK: %s", out)
			}

			r := httptest.NewRequest(http.MethodPost,
				"/npcf-smpolicycontrol/v1/sm-policies/"+policyID+"/delete", nil)
			r.SetPathValue("smPolicyId", policyID)
			w := httptest.NewRecorder()
			s.handleDeleteSmPolicyPost(w, r)
			if w.Code != http.StatusNoContent {
				t.Fatalf("delete = %d, want 204", w.Code)
			}
			if n := deletes.Load(); n != 0 {
				t.Errorf("BSF DELETE calls = %d, want 0", n)
			}
		})
	}
}
