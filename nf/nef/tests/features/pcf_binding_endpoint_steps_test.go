//go:build functional

// Step definitions for pcf_binding_endpoint.feature: the PCF apiRoot the NEF
// builds from a discovered PcfBinding. The binding is served as raw JSON by the
// mock BSF, so it goes through the real HTTPBSFClient decoding.
//
// Ref: TS 29.521 §4.2.2.2, TS 29.510 §6.1.6.2.5, TS 29.500 §6.1.
package features_test

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/cucumber/godog"
)

func (c *nefCtx) bsfReturnsBinding(ipv4Addr, fqdn, epAddr string, port int) error {
	binding := map[string]any{"ipv4Addr": ipv4Addr, "dnn": "internet", "snssai": map[string]any{"sst": 1}}
	if fqdn != "" {
		binding["pcfFqdn"] = fqdn
	}
	if port != 0 {
		ep := map[string]any{"port": port}
		if epAddr != "" {
			ep["ipv4Address"] = epAddr
		}
		binding["pcfIpEndPoints"] = []any{ep}
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	c.bsf.mu.Lock()
	defer c.bsf.mu.Unlock()
	c.bsf.responses[ipv4Addr] = &mockBSFEntry{statusCode: http.StatusOK, raw: raw}
	return nil
}

func (c *nefCtx) pcfCreateBaseURI(want string) error {
	c.pcf.mu.Lock()
	defer c.pcf.mu.Unlock()
	if n := len(c.pcf.createCalls); n != 1 {
		return fmt.Errorf("PCF create calls = %d, want 1", n)
	}
	if got := c.pcf.createCalls[0].pcfBaseURI; got != want {
		return fmt.Errorf("PCF create base URI = %q, want %q", got, want)
	}
	return nil
}

func (c *nefCtx) pcfDeleteBaseURI(want string) error {
	c.pcf.mu.Lock()
	defer c.pcf.mu.Unlock()
	if n := len(c.pcf.deleteCalls); n != 1 {
		return fmt.Errorf("PCF delete calls = %d, want 1", n)
	}
	if got := c.pcf.deleteCalls[0].pcfBaseURI; got != want {
		return fmt.Errorf("PCF delete base URI = %q, want %q", got, want)
	}
	return nil
}

func (c *nefCtx) pcfReceivedNoRequest() error {
	c.pcf.mu.Lock()
	defer c.pcf.mu.Unlock()
	if n, m := len(c.pcf.createCalls), len(c.pcf.deleteCalls); n+m != 0 {
		return fmt.Errorf("mock PCF received %d create and %d delete requests, want none", n, m)
	}
	return nil
}

func (c *nefCtx) registerPCFBindingEndpointSteps(sc *godog.ScenarioContext) {
	const prefix = `^the mock BSF returns for ipv4Addr "([^"]+)" a PcfBinding with `
	sc.Step(prefix+`pcfFqdn "([^"]+)" and pcfIpEndPoints port (\d+)$`,
		func(ip, fqdn string, port int) error { return c.bsfReturnsBinding(ip, fqdn, "", port) })
	sc.Step(prefix+`pcfFqdn "([^"]+)" and pcfIpEndPoints ipv4Address "([^"]+)" port (\d+)$`,
		c.bsfReturnsBinding)
	sc.Step(prefix+`pcfFqdn "([^"]+)" and no pcfIpEndPoints$`,
		func(ip, fqdn string) error { return c.bsfReturnsBinding(ip, fqdn, "", 0) })
	sc.Step(prefix+`no pcfFqdn and pcfIpEndPoints ipv4Address "([^"]+)" port (\d+)$`,
		func(ip, addr string, port int) error { return c.bsfReturnsBinding(ip, "", addr, port) })
	sc.Step(prefix+`no pcfFqdn and pcfIpEndPoints port (\d+)$`,
		func(ip string, port int) error { return c.bsfReturnsBinding(ip, "", "", port) })
	sc.Step(`^the NEF responds with status 500$`,
		func() error { return c.nefRespondsWithStatus(http.StatusInternalServerError) })
	sc.Step(`^the NEF called the PCF at base URI "([^"]+)"$`, c.pcfCreateBaseURI)
	sc.Step(`^the NEF sent the PCF delete to base URI "([^"]+)"$`, c.pcfDeleteBaseURI)
	sc.Step(`^the mock PCF received no request$`, c.pcfReceivedNoRequest)
}
