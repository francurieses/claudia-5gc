package server

// bsf_endpoint_test.go - pcfIpEndPoints of the PcfBinding the PCF registers
// with the BSF. Ref: TS 29.521 §4.2.2.2, §5.6.2.2; TS 29.510 §6.1.6.2.5.

import (
	"io"
	"net/http"
	"reflect"
	"testing"

	"github.com/francurieses/claudia-5gc/shared/capability"
)

func TestPcfIPEndPoints(t *testing.T) {
	one := func(v4, v6 string, port int) []PcfBindingIpEndPoint {
		return []PcfBindingIpEndPoint{{Ipv4Address: v4, Ipv6Address: v6, Port: port}}
	}
	tests := []struct {
		name, address, fqdn string
		want                []PcfBindingIpEndPoint
	}{
		{"wildcard IPv4", "0.0.0.0:8006", "pcf", one("", "", 8006)},
		{"wildcard IPv6", "[::]:8006", "pcf", one("", "", 8006)},
		{"mapped wildcard", "[::ffff:0.0.0.0]:8006", "pcf", one("", "", 8006)},
		{"empty host", ":8006", "pcf", one("", "", 8006)},
		{"host name", "pcf.local:8006", "pcf", one("", "", 8006)},
		{"IPv4 literal", "192.0.2.10:8006", "pcf", one("192.0.2.10", "", 8006)},
		{"IPv6 literal", "[2001:db8::1]:8006", "pcf", one("", "2001:db8::1", 8006)},
		{"zoned IPv6", "[fe80::1%eth0]:8006", "pcf", one("", "", 8006)},
		{"highest port", ":65535", "pcf", one("", "", 65535)},
		{"no port", "0.0.0.0", "pcf", nil},
		{"port zero", "0.0.0.0:0", "pcf", nil},
		{"port out of range", "0.0.0.0:65536", "pcf", nil},
		{"named port", "0.0.0.0:https", "pcf", nil},
		{"empty address", "", "pcf", nil},
		{"no fqdn, wildcard", "0.0.0.0:8006", "", nil},
		{"no fqdn, host name", "pcf.local:8006", "", nil},
		{"no fqdn, literal", "192.0.2.10:8006", "", one("192.0.2.10", "", 8006)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := pcfIPEndPoints(tc.address, tc.fqdn); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("pcfIPEndPoints(%q, %q) = %+v, want %+v", tc.address, tc.fqdn, got, tc.want)
			}
		})
	}
}

// TestGolden_BSFRegisterBody compares the exact bytes of the POST body sent to
// the BSF. The rel17 / no-profile bytes are the legacy ones.
func TestGolden_BSFRegisterBody(t *testing.T) {
	const (
		prefix = `{"supi":"imsi-001010000000001","ipv4Addr":"10.60.0.1","dnn":"internet",` +
			`"snssai":{"sst":1,"sd":"000001"},"pcfFqdn":"pcf.test.local",`
		suffix = `"pcfId":"pcf-test-instance"}`
		legacy = prefix + suffix
		start  = "2026-12-26T10:00:00.000000001Z"
		rel19  = prefix + `"pcfIpEndPoints":[{"port":8006}],"pcfId":"pcf-test-instance",` +
			`"recoveryTime":"` + start + `"}`
	)
	tests := []struct {
		name    string
		profile *capability.Profile
		want    string
	}{
		{"no profile", nil, legacy},
		{"rel17", udrTestProfile(t, capability.ProfileRel17), legacy},
		{"rel19", udrTestProfile(t, capability.ProfileRel19), rel19},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bodies := make(chan string, 1)
			s, _ := newTestPCFWithBSF(t, func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
				}
				bodies <- string(b)
				w.Header().Set("Location", "/nbsf-management/v1/pcfBindings/b-1")
				w.WriteHeader(http.StatusCreated)
			})
			s.cfg.SBI.Address = "0.0.0.0:8006"
			s.SetProfile(tc.profile)
			s.recoveryTime = start

			postSmPolicyWithIP(t, s, "imsi-001010000000001", "internet", "10.60.0.1")

			// The register runs detached; the go test timeout bounds the wait.
			if got := <-bodies; got != tc.want {
				t.Errorf("PcfBinding body\n got: %s\nwant: %s", got, tc.want)
			}
		})
	}
}
