package sbi

import (
	"encoding/json"
	"net"
	"strconv"
	"testing"
)

// The PCF builds the namf-comm apiRoot from the registered profile: service or
// NF FQDN, else IP endpoint / IPv4 address, plus the endpoint port.
// Ref: TS 29.510 §6.1.6.2.2.
func TestApplyAPIRootIdentity(t *testing.T) {
	cases := []struct {
		name, apiRoot, want string
		wantErr             bool
	}{
		{name: "dev config", apiRoot: "https://amf.5gc.local:8001", want: "amf.5gc.local:8001"},
		{name: "default port", apiRoot: "https://amf.5gc.local/", want: "amf.5gc.local:443"},
		{name: "ipv4 literal", apiRoot: "https://10.0.0.5:8001", want: "10.0.0.5:8001"},
		{name: "unset", apiRoot: ""},
		{name: "not https", apiRoot: "http://amf.5gc.local:8001", wantErr: true},
		{name: "no scheme", apiRoot: "amf.5gc.local:8001", wantErr: true},
		{name: "bad port", apiRoot: "https://amf.5gc.local:70000", wantErr: true},
		{name: "ipv6 literal", apiRoot: "https://[2001:db8::1]:8001", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := BuildNFProfile("id", nil, NamfCommunicationCatalog())
			before, _ := json.Marshal(p)
			err := ApplyAPIRootIdentity(p, c.apiRoot, "001", "01")
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if c.want == "" {
				if after, _ := json.Marshal(p); string(after) != string(before) {
					t.Fatalf("profile changed: %s", after)
				}
				return
			}
			host, eps := p.FQDN, p.NFServices[0].IPEndpoints
			if host == "" && len(p.IPv4Addresses) == 1 {
				host = p.IPv4Addresses[0]
			}
			if len(eps) != 1 {
				t.Fatalf("ipEndPoints = %v", eps)
			}
			if got := net.JoinHostPort(host, strconv.Itoa(eps[0].Port)); got != c.want {
				t.Fatalf("root = %q, want %q", got, c.want)
			}
			if net.ParseIP(p.FQDN) != nil {
				t.Fatalf("IP literal in fqdn: %q", p.FQDN)
			}
		})
	}
}
