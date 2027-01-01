package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestPcfBaseURI covers the PCF apiRoot table of the PcfBinding
// (TS 29.521 §4.2.2.2; TS 29.510 §6.1.6.2.5 NOTE 2-6; TS 29.500 §6.1).
func TestPcfBaseURI(t *testing.T) {
	type eps = []PcfIpEndPoint
	const v4, v6 = "192.0.2.10", "2001:db8::1"
	tests := []struct {
		name string
		fqdn string
		eps  eps
		want string
	}{
		{"fqdn only", "pcf", nil, "https://pcf"},
		{"fqdn empty list", "pcf", eps{}, "https://pcf"},
		{"fqdn port-only", "pcf", eps{{Port: 8006}}, "https://pcf:8006"},
		{"fqdn keeps name over ipv4", "pcf", eps{{Ipv4Address: v4, Port: 8006}}, "https://pcf:8006"},
		{"fqdn keeps name over ipv6", "pcf", eps{{Ipv6Address: v6, Port: 8006}}, "https://pcf:8006"},
		{"fqdn second entry has port", "pcf", eps{{Ipv4Address: v4}, {Port: 8006}}, "https://pcf:8006"},
		{"fqdn first valid port wins", "pcf", eps{{Port: 8006}, {Port: 9000}}, "https://pcf:8006"},
		{"fqdn port 0", "pcf", eps{{Port: 0}}, "https://pcf"},
		{"fqdn negative port", "pcf", eps{{Port: -1}}, "https://pcf"},
		{"fqdn port 70000", "pcf", eps{{Port: 70000}}, "https://pcf"},
		{"fqdn skips invalid port", "pcf", eps{{Port: 70000}, {Port: 65535}}, "https://pcf:65535"},
		{"ipv4 and port", "", eps{{Ipv4Address: v4, Port: 8006}}, "https://192.0.2.10:8006"},
		{"ipv4 no port", "", eps{{Ipv4Address: v4}}, "https://192.0.2.10"},
		{"ipv4 invalid port", "", eps{{Ipv4Address: v4, Port: 70000}}, "https://192.0.2.10"},
		{"ipv4 negative port", "", eps{{Ipv4Address: v4, Port: -5}}, "https://192.0.2.10"},
		{"ipv6 and port", "", eps{{Ipv6Address: v6, Port: 8006}}, "https://[2001:db8::1]:8006"},
		{"ipv6 no port", "", eps{{Ipv6Address: v6}}, "https://[2001:db8::1]"},
		{"port-only skipped", "", eps{{Port: 9000}, {Ipv4Address: v4, Port: 8006}}, "https://192.0.2.10:8006"},
		{"first address wins without port", "", eps{{Ipv4Address: v4}, {Ipv4Address: "192.0.2.11", Port: 8006}}, "https://192.0.2.10"},
		{"port-only unusable", "", eps{{Port: 8006}}, ""},
		{"empty list", "", eps{}, ""},
		{"nothing", "", nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pcfBaseURI(&PcfBinding{PcfFqdn: tc.fqdn, PcfIpEndPoints: tc.eps})
			if got != tc.want {
				t.Errorf("pcfBaseURI = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestPcfBaseURICreateAndDelete verifies that Delete is relayed to the apiRoot
// used at Create, and that an unusable binding yields 500 without a PCF call.
func TestPcfBaseURICreateAndDelete(t *testing.T) {
	tests := []struct {
		name       string
		binding    PcfBinding
		wantStatus int
		wantURI    string
	}{
		{"fqdn with port", PcfBinding{PcfFqdn: "pcf", PcfIpEndPoints: []PcfIpEndPoint{{Port: 8006}}}, http.StatusCreated, "https://pcf:8006"},
		{"port-only without fqdn", PcfBinding{PcfIpEndPoints: []PcfIpEndPoint{{Port: 8006}}}, http.StatusInternalServerError, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bsf := &mockBSFClient{DiscoverFunc: func(context.Context, string) (*PcfBinding, error) {
				b := tc.binding
				return &b, nil
			}}
			pcf := defaultPCF()
			_, ts := newTestServer(t, bsf, pcf)
			token := mintToken(t, "3gpp-as-session-with-qos")
			base := ts.URL + "/3gpp-as-session-with-qos/v1/af-001/subscriptions"

			resp := doJSON(t, ts.Client(), http.MethodPost, base, map[string]any{
				"ueIpv4Addr":              "10.60.0.1",
				"qosReference":            "GBR-VIDEO-LOW",
				"notificationDestination": "https://af.example.com/notify",
			}, token)
			resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("create status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if pcf.lastCreateBaseURI != tc.wantURI {
				t.Fatalf("create base URI = %q, want %q", pcf.lastCreateBaseURI, tc.wantURI)
			}
			if tc.wantStatus != http.StatusCreated {
				return
			}

			location := resp.Header.Get("Location")
			id := location[strings.LastIndex(location, "/")+1:]
			del := doJSON(t, ts.Client(), http.MethodDelete, base+"/"+id, nil, token)
			del.Body.Close()
			if del.StatusCode != http.StatusNoContent {
				t.Fatalf("delete status = %d, want 204", del.StatusCode)
			}
			if pcf.lastDeleteBaseURI != tc.wantURI {
				t.Errorf("delete base URI = %q, want %q", pcf.lastDeleteBaseURI, tc.wantURI)
			}
		})
	}
}
