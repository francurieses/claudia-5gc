//go:build functional

// Package features contains godog BDD step definitions for the UDR policy-data
// (SM Policy Data + UE Policy Set) resource. Run with:
//
//	go test -tags=functional ./nf/udr/tests/features/...
//
// Ref: UDR-001, TS 29.504 §5.2 / TS 29.519 §5.2.4, §5.2.5
package features_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/cucumber/godog"

	udrsrv "github.com/francurieses/claudia-5gc/nf/udr/internal/server"
	"github.com/francurieses/claudia-5gc/nf/udr/internal/store"
)

// policyPath is the canonical policy-data resource root (TS 29.519 §5.2.4, §5.2.5).
const policyPath = "/nudr-dr/v2/policy-data/ues/"

type udrCtx struct {
	ts       *httptest.Server
	store    *failingStore
	lastCode int
	lastType string
	lastBody []byte
}

var errStoreDown = errors.New("store unavailable")

// failingStore wraps the in-memory store; with failing set, every per-subscriber
// policy-data operation returns an error.
type failingStore struct {
	store.Store
	failing bool
}

func (f *failingStore) GetPolicySubscription(supi string) (*store.PolicySubscription, error) {
	if f.failing {
		return nil, errStoreDown
	}
	return f.Store.GetPolicySubscription(supi)
}

func (f *failingStore) PutPolicySubscription(sub *store.PolicySubscription) error {
	if f.failing {
		return errStoreDown
	}
	return f.Store.PutPolicySubscription(sub)
}

func (f *failingStore) DeletePolicySubscription(supi string) error {
	if f.failing {
		return errStoreDown
	}
	return f.Store.DeletePolicySubscription(supi)
}

func (f *failingStore) GetSmPolicyData(supi string) (*store.SmPolicyData, error) {
	if f.failing {
		return nil, errStoreDown
	}
	return f.Store.GetSmPolicyData(supi)
}

func (f *failingStore) PutSmPolicyData(data *store.SmPolicyData) error {
	if f.failing {
		return errStoreDown
	}
	return f.Store.PutSmPolicyData(data)
}

func (f *failingStore) PatchSmPolicyData(supi string, patch *store.SmPolicyData) error {
	if f.failing {
		return errStoreDown
	}
	return f.Store.PatchSmPolicyData(supi, patch)
}

func (c *udrCtx) aCleanUDRInstanceIsRunning() error {
	c.store = &failingStore{Store: store.NewInMemory()}
	srv, err := udrsrv.New(":0", udrsrv.TLSConfig{}, c.store, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		return err
	}
	c.ts = httptest.NewServer(srv.Handler())
	return nil
}

func (c *udrCtx) stop() {
	if c.ts != nil {
		c.ts.Close()
		c.ts = nil
	}
}

func (c *udrCtx) req(method, path, body string) error {
	var rdr io.Reader
	if body != "" {
		rdr = bytes.NewReader([]byte(body))
	}
	r, err := http.NewRequest(method, c.ts.URL+path, rdr)
	if err != nil {
		return err
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.ts.Client().Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	c.lastCode = resp.StatusCode
	c.lastType = resp.Header.Get("Content-Type")
	c.lastBody, err = io.ReadAll(resp.Body)
	return err
}

func smDataBody(slice, sd string, sst int, dnn string, fiveQI int) string {
	return fmt.Sprintf(`{"smPolicySnssaiData":{"%s":{"snssai":{"sst":%d,"sd":"%s"},`+
		`"smPolicyDnnData":{"%s":{"dnn":"%s","5qi":%d}}}}}`, slice, sst, sd, dnn, dnn, fiveQI)
}

func sliceParts(slice string) (int, string) {
	var sst int
	var sd string
	parts := bytes.SplitN([]byte(slice), []byte("-"), 2)
	fmt.Sscanf(string(parts[0]), "%d", &sst)
	if len(parts) == 2 {
		sd = string(parts[1])
	}
	return sst, sd
}

func (c *udrCtx) pcfPutsSMData(supi, slice, dnn string, fiveQI int) error {
	sst, sd := sliceParts(slice)
	return c.req(http.MethodPut, policyPath+supi+"/sm-data",
		smDataBody(slice, sd, sst, dnn, fiveQI))
}

func (c *udrCtx) smDataProvisioned(supi, slice, dnn string, fiveQI int) error {
	if err := c.pcfPutsSMData(supi, slice, dnn, fiveQI); err != nil {
		return err
	}
	if c.lastCode != http.StatusNoContent {
		return fmt.Errorf("provision sm-data: status %d", c.lastCode)
	}
	return nil
}

func (c *udrCtx) pcfPatchesSMData(supi, slice, dnn string, fiveQI int) error {
	sst, sd := sliceParts(slice)
	return c.req(http.MethodPatch, policyPath+supi+"/sm-data",
		smDataBody(slice, sd, sst, dnn, fiveQI))
}

func (c *udrCtx) pcfGetsSMData(supi string) error {
	return c.req(http.MethodGet, policyPath+supi+"/sm-data", "")
}

func (c *udrCtx) statusIs(code int) error {
	if c.lastCode != code {
		return fmt.Errorf("expected status %d, got %d (%s)", code, c.lastCode, string(c.lastBody))
	}
	return nil
}

func (c *udrCtx) smDataHas5QI(fiveQI int, slice, dnn string) error {
	var data store.SmPolicyData
	if err := json.Unmarshal(c.lastBody, &data); err != nil {
		return err
	}
	got := data.SmPolicySnssaiData[slice].SmPolicyDnnData[dnn].FiveQI
	if got != fiveQI {
		return fmt.Errorf("slice %s dnn %s: 5qi got %d want %d", slice, dnn, got, fiveQI)
	}
	return nil
}

func (c *udrCtx) uePolicySetProvisioned(supi string, prec int) error {
	if err := c.req(http.MethodPut, policyPath+supi+"/ue-policy-set",
		fmt.Sprintf(`{"precedence":%d,"rules":[]}`, prec)); err != nil {
		return err
	}
	if c.lastCode != http.StatusNoContent {
		return fmt.Errorf("provision ue-policy-set: status %d", c.lastCode)
	}
	return nil
}

func (c *udrCtx) pcfPatchesUEPolicySet(supi string, prec int) error {
	return c.req(http.MethodPatch, policyPath+supi+"/ue-policy-set",
		fmt.Sprintf(`{"precedence":%d}`, prec))
}

func (c *udrCtx) pcfGetsUEPolicySet(supi string) error {
	return c.req(http.MethodGet, policyPath+supi+"/ue-policy-set", "")
}

func (c *udrCtx) uePolicySetPrecedenceIs(prec int) error {
	var sub store.PolicySubscription
	if err := json.Unmarshal(c.lastBody, &sub); err != nil {
		return err
	}
	if sub.Precedence != prec {
		return fmt.Errorf("precedence got %d want %d", sub.Precedence, prec)
	}
	return nil
}

func (c *udrCtx) udrReceives(method, path string) error {
	return c.req(method, path, "")
}

func (c *udrCtx) udrReceivesWithBody(method, path, body string) error {
	return c.req(method, path, body)
}

func (c *udrCtx) bodyContains(want string) error {
	if !strings.Contains(string(c.lastBody), want) {
		return fmt.Errorf("body %q does not contain %q", c.lastBody, want)
	}
	return nil
}

func (c *udrCtx) problemDetailsCause(cause string) error {
	mt, _, err := mime.ParseMediaType(c.lastType)
	if err != nil || mt != "application/problem+json" {
		return fmt.Errorf("Content-Type %q is not application/problem+json", c.lastType)
	}
	var pd struct {
		Status int    `json:"status"`
		Cause  string `json:"cause"`
	}
	if err := json.Unmarshal(c.lastBody, &pd); err != nil {
		return fmt.Errorf("decode ProblemDetails %q: %w", c.lastBody, err)
	}
	if pd.Status != c.lastCode {
		return fmt.Errorf("ProblemDetails status %d, HTTP status %d", pd.Status, c.lastCode)
	}
	if pd.Cause != cause {
		return fmt.Errorf("cause %q, want %q", pd.Cause, cause)
	}
	return nil
}

func (c *udrCtx) storeIsFailing() error {
	c.store.failing = true
	return nil
}

// identicalTo compares status, Content-Type and body of the last response with
// those of a second request. The last response stays current.
func (c *udrCtx) identicalTo(method, path, body string) error {
	code, ct, got := c.lastCode, c.lastType, c.lastBody
	if err := c.req(method, path, body); err != nil {
		return err
	}
	other, otherCT, otherBody := c.lastCode, c.lastType, c.lastBody
	c.lastCode, c.lastType, c.lastBody = code, ct, got
	if code != other || ct != otherCT || !bytes.Equal(got, otherBody) {
		return fmt.Errorf("responses differ: %d %q %q vs %d %q %q",
			code, ct, got, other, otherCT, otherBody)
	}
	return nil
}

func (c *udrCtx) identicalToRequest(method, path string) error {
	return c.identicalTo(method, path, "")
}

func InitializeScenario(ctx *godog.ScenarioContext) {
	c := &udrCtx{}
	ctx.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		c.stop()
		return ctx, nil
	})

	ctx.Step(`^a clean UDR instance is running$`, c.aCleanUDRInstanceIsRunning)
	ctx.Step(`^the PCF PUTs SM policy data for "([^"]*)" slice "([^"]*)" dnn "([^"]*)" with 5qi (\d+)$`, c.pcfPutsSMData)
	ctx.Step(`^SM policy data for "([^"]*)" slice "([^"]*)" dnn "([^"]*)" with 5qi (\d+) is provisioned$`, c.smDataProvisioned)
	ctx.Step(`^the PCF PATCHes SM policy data for "([^"]*)" slice "([^"]*)" dnn "([^"]*)" with 5qi (\d+)$`, c.pcfPatchesSMData)
	ctx.Step(`^the PCF GETs SM policy data for "([^"]*)"$`, c.pcfGetsSMData)
	ctx.Step(`^the policy-data response status is (\d+)$`, c.statusIs)
	ctx.Step(`^the SM policy data has 5qi (\d+) for slice "([^"]*)" dnn "([^"]*)"$`, c.smDataHas5QI)
	ctx.Step(`^UE policy set for "([^"]*)" with precedence (\d+) is provisioned$`, c.uePolicySetProvisioned)
	ctx.Step(`^the PCF PATCHes UE policy set for "([^"]*)" with precedence (\d+)$`, c.pcfPatchesUEPolicySet)
	ctx.Step(`^the PCF GETs UE policy set for "([^"]*)"$`, c.pcfGetsUEPolicySet)
	ctx.Step(`^the UE policy set precedence is (\d+)$`, c.uePolicySetPrecedenceIs)
	ctx.Step(`^the UDR receives "([^"]*)" on "([^"]*)"$`, c.udrReceives)
	ctx.Step(`^the UDR receives "([^"]*)" on "([^"]*)" with body '(.*)'$`, c.udrReceivesWithBody)
	ctx.Step(`^the policy-data response body contains '(.*)'$`, c.bodyContains)
	ctx.Step(`^the policy-data response is a ProblemDetails with cause "([^"]*)"$`, c.problemDetailsCause)
	ctx.Step(`^the UDR policy-data store is failing$`, c.storeIsFailing)
	ctx.Step(`^the policy-data response is byte-identical to "([^"]*)" on "([^"]*)"$`, c.identicalToRequest)
	ctx.Step(`^the policy-data response is byte-identical to "([^"]*)" on "([^"]*)" with body '(.*)'$`, c.identicalTo)
}

func TestFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"policy_data.feature"},
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
