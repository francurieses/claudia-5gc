// identity.go derives the address the AMF advertises at the NRF from its own
// SBI apiRoot, so that consumers discovering it (e.g. the PCF for namf-comm)
// can reach it. Ref: TS 29.510 §6.1.6.2.2 (NFProfile).

package sbi

import (
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/francurieses/claudia-5gc/shared/nrf"
)

// defaultHTTPSPort is the port of an https URI without one (RFC 9110 §4.2.2).
const defaultHTTPSPort = "443"

// ApplyAPIRootIdentity stamps p with the host and port of apiRoot: a DNS name
// through nrf.ApplyFQDNIdentity (fqdn, ipEndPoints, plmnList), an IPv4 literal
// as ipv4Addresses and ipEndPoints. An empty apiRoot is a no-op; on error p is
// left untouched. IPv6 literals are rejected (no NFProfile support here).
// Ref: TS 29.510 §6.1.6.2.2, §6.1.6.2.3.
func ApplyAPIRootIdentity(p *nrf.NFProfile, apiRoot, mcc, mnc string) error {
	if apiRoot == "" {
		return nil
	}
	u, err := url.Parse(apiRoot)
	if err != nil {
		return fmt.Errorf("amf: apply api root identity: %w", err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("amf: apply api root identity: %q is not an https apiRoot", apiRoot)
	}
	host, portStr := u.Hostname(), u.Port()
	if portStr == "" {
		portStr = defaultHTTPSPort
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("amf: apply api root identity: port %q not in 1-65535", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return fmt.Errorf("amf: apply api root identity: IPv6 literal %q not supported", host)
		}
		p.IPv4Addresses = []string{host}
		for i := range p.NFServices {
			p.NFServices[i].IPEndpoints = []nrf.IPEndpoint{{IPv4Address: host, Port: port}}
		}
		return nil
	}
	if err := nrf.ApplyFQDNIdentity(p, host, net.JoinHostPort(host, portStr), mcc, mnc); err != nil {
		return fmt.Errorf("amf: apply api root identity: %w", err)
	}
	return nil
}
