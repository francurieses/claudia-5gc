//go:build functional

// Step definitions for binding_replacement.feature: replacement of the stale
// binding of a restarted PCF on Nbsf_Management_Register.
//
// Ref: TS 29.521 §4.2.2.2, §5.6.2.2, TS 23.527 §6.4.2.
package features_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/cucumber/godog"

	bsfcfg "github.com/francurieses/claudia-5gc/nf/bsf/internal/config"
	bsfsrv "github.com/francurieses/claudia-5gc/nf/bsf/internal/server"
	"github.com/francurieses/claudia-5gc/shared/capability"
)

// bsfRunsWithProfile replaces the Background instance, which holds no binding
// yet, with one that runs under the given release profile.
func (c *bsfCtx) bsfRunsWithProfile(name string) error {
	p, err := capability.NewProfile(capability.ReleaseConfig{Profile: name}, func(string) string { return "" })
	if err != nil {
		return fmt.Errorf("release profile %q: %w", name, err)
	}
	cfg := &bsfcfg.Config{}
	cfg.NFInstanceID = "test-bsf-001"
	cfg.SBI.Address = "127.0.0.1:0"
	cfg.SBI.FQDN = "bsf.test.local"
	srv := bsfsrv.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.SetProfile(p)
	if c.bsfTS != nil {
		c.bsfTS.Close()
	}
	c.bsfTS = httptest.NewServer(srv.Handler())
	return nil
}

// pcfRegistersForIPv4 sends a Register. An empty pcfId or recoveryTime omits
// the attribute.
func (c *bsfCtx) pcfRegistersForIPv4(ipv4, pcfID, recoveryTime string, port int) error {
	body := map[string]any{
		"ipv4Addr":       ipv4,
		"dnn":            "internet",
		"snssai":         map[string]any{"sst": 1, "sd": "000001"},
		"pcfFqdn":        "pcf.test.local",
		"pcfIpEndPoints": []map[string]any{{"port": port}},
	}
	if pcfID != "" {
		body["pcfId"] = pcfID
	}
	if recoveryTime != "" {
		body["recoveryTime"] = recoveryTime
	}
	enc, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.doJSON(http.MethodPost, "/nbsf-management/v1/pcfBindings", enc)
}

func (c *bsfCtx) locationHasNewBindingID() error {
	loc := c.lastResp.Header.Get("Location")
	id := loc[strings.LastIndex(loc, "/")+1:]
	if c.storedBindingID == "" || id == "" {
		return fmt.Errorf("missing bindingId: stored %q, Location %q", c.storedBindingID, loc)
	}
	if id == c.storedBindingID {
		return fmt.Errorf("Location %q carries the replaced bindingId %q", loc, id)
	}
	return nil
}

func (c *bsfCtx) discoveredBindingIs(pcfID, recoveryTime string, port int) error {
	if got := c.lastBody["pcfId"]; got != pcfID {
		return fmt.Errorf("pcfId = %v, want %q (body %v)", got, pcfID, c.lastBody)
	}
	if got := c.lastBody["recoveryTime"]; got != recoveryTime {
		return fmt.Errorf("recoveryTime = %v, want %q (body %v)", got, recoveryTime, c.lastBody)
	}
	eps, ok := c.lastBody["pcfIpEndPoints"].([]any)
	if !ok || len(eps) != 1 {
		return fmt.Errorf("pcfIpEndPoints must have exactly one entry (body %v)", c.lastBody)
	}
	ep, ok := eps[0].(map[string]any)
	if !ok || ep["port"] != float64(port) {
		return fmt.Errorf("SBI port = %v, want %d (body %v)", eps[0], port, c.lastBody)
	}
	return nil
}

func registerBindingReplacementSteps(sc *godog.ScenarioContext, c *bsfCtx) {
	sc.Step(`^the BSF runs with profile "([^"]*)"$`, c.bsfRunsWithProfile)
	sc.Step(`^the PCF registers a binding for ipv4Addr "([^"]*)" with pcfId "([^"]*)" recoveryTime "([^"]*)" and SBI port (\d+)$`, c.pcfRegistersForIPv4)
	sc.Step(`^the response Location header carries a bindingId different from the stored one$`, c.locationHasNewBindingID)
	sc.Step(`^the discovered PcfBinding has pcfId "([^"]*)", recoveryTime "([^"]*)" and SBI port (\d+)$`, c.discoveredBindingIs)
}
