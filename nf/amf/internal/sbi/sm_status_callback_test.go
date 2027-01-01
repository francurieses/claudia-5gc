package sbi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

func TestSMContextStatusNotifyCallback(t *testing.T) {
	const released = `{"statusInfo":{"resourceStatus":"RELEASED","cause":"REL_DUE_TO_REACTIVATION"}}`
	const supi = "imsi-001010000000001"
	ok := SMContextStatusCallbackPath + "/" + supi + "/1/n1"
	cases := []struct {
		name, path, body string
		status           int
		cause, result    string
	}{
		{"released", ok, released, 204, "", "OK"},
		{"other status", ok, `{"statusInfo":{"resourceStatus":"UNUSED_NEW"}}`, 204, "", "OK"},
		{"truncated", ok, `{"statusInfo":`, 400, "INVALID_MSG_FORMAT", "REJECT"},
		{"statusInfo type", ok, `{"statusInfo":"RELEASED"}`, 400, "INVALID_MSG_FORMAT", "REJECT"},
		{"resourceStatus type", ok, `{"statusInfo":{"resourceStatus":1}}`, 400, "INVALID_MSG_FORMAT", "REJECT"},
		{"no statusInfo", ok, `{}`, 400, "MANDATORY_IE_MISSING", "REJECT"},
		{"no resourceStatus", ok, `{"statusInfo":{}}`, 400, "MANDATORY_IE_MISSING", "REJECT"},
		{"empty resourceStatus", ok, `{"statusInfo":{"resourceStatus":""}}`, 400, "MANDATORY_IE_MISSING", "REJECT"},
		{"body checked before lookup", SMContextStatusCallbackPath + "/imsi-9/1/n1", `{}`, 400, "MANDATORY_IE_MISSING", "REJECT"},
		{"unknown SUPI", SMContextStatusCallbackPath + "/imsi-9/1/n1", released, 404, "SUBSCRIPTION_NOT_FOUND", "REJECT"},
		{"bad PSI", SMContextStatusCallbackPath + "/" + supi + "/x/n1", released, 404, "SUBSCRIPTION_NOT_FOUND", "REJECT"},
		{"PSI out of range", SMContextStatusCallbackPath + "/" + supi + "/257/n1", released, 404, "SUBSCRIPTION_NOT_FOUND", "REJECT"},
		{"notifyId mismatch", SMContextStatusCallbackPath + "/" + supi + "/1/old", released, 404, "SUBSCRIPTION_NOT_FOUND", "REJECT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, mgr := newTestServer(t)
			seedRegisteredUE(mgr, supi)
			s.SetSMContextStatusHandler(func(_ context.Context, _ *amfctx.UEContext, psi uint8, id, _ string) bool {
				return psi == 1 && id == "n1"
			})
			counter := metrics.ProcedureTotal.WithLabelValues("AMF", "SMContextStatusNotify", tc.result)
			before := testutil.ToFloat64(counter)
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			s.HTTPHandler().ServeHTTP(rr, req)
			if rr.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rr.Code, tc.status, rr.Body)
			}
			if tc.cause == "" {
				if rr.Body.Len() != 0 {
					t.Fatalf("204 with body %s", rr.Body)
				}
			} else {
				var pd ProblemDetails
				if err := json.Unmarshal(rr.Body.Bytes(), &pd); err != nil || pd.Cause != tc.cause {
					t.Fatalf("cause = %q (%v), want %q", pd.Cause, err, tc.cause)
				}
				if ct := rr.Header().Get("Content-Type"); ct != "application/problem+json" {
					t.Fatalf("content type %q", ct)
				}
			}
			if got := testutil.ToFloat64(counter) - before; got != 1 {
				t.Fatalf("counter delta = %v", got)
			}
		})
	}
}

func TestSMContextStatusNotifyUnwired(t *testing.T) {
	s, mgr := newTestServer(t)
	seedRegisteredUE(mgr, "imsi-001010000000001")
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, SMContextStatusCallbackPath+"/imsi-001010000000001/1/n1",
		strings.NewReader(`{"statusInfo":{"resourceStatus":"RELEASED"}}`))
	req.Header.Set("Content-Type", "application/json")
	s.HTTPHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rr.Code)
	}
}

func TestSMContextStatusNotifyCallback_SizeAndMediaType(t *testing.T) {
	const released = `{"statusInfo":{"resourceStatus":"RELEASED"}}`
	const supi = "imsi-001010000000001"
	big := strings.Repeat(" ", maxCallbackBodyBytes) + released
	cases := []struct {
		name, contentType, body string
		status                  int
		cause                   string
	}{
		{"oversized JSON", "application/json", big, 413, "MAX_JSON_SIZE_EXCEEDED"},
		{"oversized other type", "text/plain", big, 413, ""},
		{"other type", "text/plain", released, 415, ""},
		{"multipart", "multipart/related; boundary=b", released, 415, ""},
		{"no Content-Type", "", released, 415, ""},
		{"parameters accepted", "application/json; charset=utf-8", released, 204, ""},
		{"empty body without Content-Type", "", "", 400, "INVALID_MSG_FORMAT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, mgr := newTestServer(t)
			seedRegisteredUE(mgr, supi)
			s.SetSMContextStatusHandler(func(context.Context, *amfctx.UEContext, uint8, string, string) bool { return true })
			req := httptest.NewRequest(http.MethodPost, SMContextStatusCallbackPath+"/"+supi+"/1/n1", strings.NewReader(tc.body))
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			rr := httptest.NewRecorder()
			s.HTTPHandler().ServeHTTP(rr, req)
			if rr.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rr.Code, tc.status, rr.Body)
			}
			if tc.status == 204 {
				return
			}
			var pd ProblemDetails
			if err := json.Unmarshal(rr.Body.Bytes(), &pd); err != nil || pd.Cause != tc.cause {
				t.Fatalf("problem = %s, want cause %q", rr.Body, tc.cause)
			}
		})
	}
}
