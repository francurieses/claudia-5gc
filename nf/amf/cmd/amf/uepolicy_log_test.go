package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// TestPCFClientSetSelf_IncompleteIdentityWarns: without an identity the PCF
// uses the legacy path, so the operator must be told.
func TestPCFClientSetSelf_IncompleteIdentityWarns(t *testing.T) {
	for _, tt := range []struct{ id, root string }{{"", "https://amf:8001"}, {"nf-1", "http://amf:8001"}} {
		buf := captureDefaultLog(t)
		(&HTTPPCFClient{}).SetSelf(tt.id, tt.root, "001", "01", 1, 1, 1)
		if !strings.Contains(buf.String(), `"level":"WARN"`) {
			t.Errorf("id=%q root=%q: no WARN: %q", tt.id, tt.root, buf.String())
		}
	}
	buf := captureDefaultLog(t)
	(&HTTPPCFClient{}).SetSelf("nf-1", "https://amf:8001", "001", "01", 1, 1, 1)
	if buf.Len() != 0 {
		t.Errorf("complete identity logged %q", buf.String())
	}
}

func TestCreateUEPolicyAssociation_LogsFirst400Problem(t *testing.T) {
	calls := 0
	srv, addr := pcfTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"cause":"FIRST_CAUSE","detail":"servingPlmn is not a string"}`))
	})
	buf := captureDefaultLog(t)
	c := &HTTPPCFClient{address: addr, client: srv.Client()}
	_, _, _ = c.CreateUEPolicyAssociation(context.Background(), "imsi-001010000000001", "00101")
	if !strings.Contains(buf.String(), "FIRST_CAUSE") || !strings.Contains(buf.String(), "servingPlmn is not a string") {
		t.Errorf("ProblemDetails not logged: %s", buf.String())
	}
	calls = 0
	_, _, _ = c.CreateUEPolicyAssociation(context.Background(), "imsi-001010000000001", "")
	if calls != 1 {
		t.Errorf("without servingPlmn: %d requests, want 1", calls)
	}
}
