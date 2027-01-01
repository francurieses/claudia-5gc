package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

// TestCreateUEPolicyAssociation_SchemaBodyAnd400Repeat: suppFeat and the
// PlmnIdNid object are sent; a 400 is repeated once without servingPlmn
// (TS 29.525 §4.2.2.1, Table 5.6.2.3-1; docs/procedures/UEPolicyDelivery.md §4.1).
func TestCreateUEPolicyAssociation_SchemaBodyAnd400Repeat(t *testing.T) {
	var bodies []map[string]any
	srv, addr := pcfTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		bodies = append(bodies, m)
		if _, ok := m["servingPlmn"]; ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", uePolicyCollection+"/p1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"suppFeat":"0"}`))
	})
	c := &HTTPPCFClient{address: addr, client: srv.Client()}
	id, cont, err := c.CreateUEPolicyAssociation(context.Background(), "imsi-001010000000001", "00101")
	if err != nil || id != "p1" || len(cont) != 0 {
		t.Fatalf("id=%q container=%x err=%v", id, cont, err)
	}
	if len(bodies) != 2 {
		t.Fatalf("Create requests = %d, want 2", len(bodies))
	}
	plmn, ok := bodies[0]["servingPlmn"].(map[string]any)
	if !ok || plmn["mcc"] != "001" || plmn["mnc"] != "01" || bodies[0]["suppFeat"] != "0" {
		t.Errorf("first body = %v", bodies[0])
	}
}

// TestCreateUEPolicyAssociation_PushAttributes: the configured identity is sent,
// and a status other than 400 is not repeated.
func TestCreateUEPolicyAssociation_PushAttributes(t *testing.T) {
	for _, tt := range []struct{ status, requests int }{{400, 2}, {500, 1}, {503, 1}} {
		var bodies []map[string]any
		srv, addr := pcfTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			bodies = append(bodies, m)
			w.WriteHeader(tt.status)
		})
		c := &HTTPPCFClient{address: addr, client: srv.Client()}
		c.SetSelf("nf-id-1", "https://amf:8001/", "001", "01", 2, 1, 1)
		if _, _, err := c.CreateUEPolicyAssociation(context.Background(), "imsi-001010000000001", "00101"); err == nil {
			t.Fatalf("status %d: no error", tt.status)
		}
		if len(bodies) != tt.requests {
			t.Fatalf("status %d: %d requests, want %d", tt.status, len(bodies), tt.requests)
		}
		b := bodies[0]
		g, _ := b["guami"].(map[string]any)
		if b["servingNfId"] != "nf-id-1" || g["amfId"] != "020041" ||
			b["notificationUri"] != "https://amf:8001/namf-callback/v1/ue-policy/imsi-001010000000001" {
			t.Errorf("body = %v", b)
		}
		if len(bodies) == 2 {
			delete(b, "servingPlmn")
			x, _ := json.Marshal(b)
			y, _ := json.Marshal(bodies[1])
			if string(x) != string(y) {
				t.Errorf("repeat %s differs from %s", y, x)
			}
		}
	}
}
