package mgmt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

type pushTestPCF struct{ container []byte }

func (p pushTestPCF) CreateUEPolicyAssociation(context.Context, string, string) (string, []byte, error) {
	return "a1", p.container, nil
}
func (pushTestPCF) DeleteUEPolicyAssociation(context.Context, string) error { return nil }

func TestPushPoliciesHandler(t *testing.T) {
	for _, tt := range []struct {
		name        string
		cm          amfctx.CMState
		container   []byte
		status, snd int
	}{
		{"PCF pushes itself", amfctx.CMConnected, nil, http.StatusNoContent, 0},
		{"older PCF", amfctx.CMConnected, []byte{1}, http.StatusNoContent, 1},
		{"CM-IDLE", amfctx.CMIdle, nil, http.StatusConflict, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01"}, nil, nil, nil)
			ue := mgr.AllocateUEContext(1)
			mgr.SetSUPI(ue, "imsi-1")
			ue.CMState = tt.cm
			sent := 0
			mux := http.NewServeMux()
			mux.Handle("POST /p/{supi}", PushPoliciesHandler(mgr.GetBySUPI, pushTestPCF{tt.container},
				func(context.Context, *amfctx.UEContext, []byte) error { sent++; return nil },
				"00101", "", slog.New(slog.NewTextHandler(io.Discard, nil))))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/p/imsi-1", nil))
			if rec.Code != tt.status || sent != tt.snd {
				t.Errorf("status=%d sent=%d, want %d/%d", rec.Code, sent, tt.status, tt.snd)
			}
		})
	}
}

func TestPushPoliciesHandler_LogsFailuresAndCountsThem(t *testing.T) {
	for _, tt := range []struct {
		name    string
		sendErr error
		status  int
		failed  float64
	}{
		{"409", procedures.ErrNotConnected, http.StatusConflict, 1},
		{"500", errors.New("ngap down"), http.StatusInternalServerError, 1},
	} {
		mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01"}, nil, nil, nil)
		ue := mgr.AllocateUEContext(1)
		mgr.SetSUPI(ue, "imsi-1")
		ue.CMState = amfctx.CMConnected
		var buf bytes.Buffer
		mux := http.NewServeMux()
		mux.Handle("POST /p/{supi}", PushPoliciesHandler(mgr.GetBySUPI, pushTestPCF{[]byte{1}},
			func(context.Context, *amfctx.UEContext, []byte) error { return tt.sendErr },
			"00101", "", slog.New(slog.NewJSONHandler(&buf, nil))))
		c := metrics.ProcedureTotal.WithLabelValues("AMF", "UEPolicyDelivery", "FAILURE")
		before := testutil.ToFloat64(c)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/p/imsi-1", nil))
		if rec.Code != tt.status || testutil.ToFloat64(c)-before != tt.failed ||
			!strings.Contains(buf.String(), `"level":"WARN"`) {
			t.Errorf("%s: status=%d failed=%v log=%q", tt.name, rec.Code, testutil.ToFloat64(c)-before, buf.String())
		}
	}
}
