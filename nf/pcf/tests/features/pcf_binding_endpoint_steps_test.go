//go:build functional

// Step definitions for pcf_binding_endpoint.feature: the PcfBinding the PCF
// registers over Nbsf_Management_Register, checked on the wire at a mock BSF
// reached through the real server.HTTPBSFClient.
//
// Ref: TS 29.521 §4.2.2.2, §5.6.2.2, TS 29.510 §6.1.6.2.5.
package features_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/cucumber/godog"
)

const bindingWait = 10 * time.Second

// bindingState is the per-scenario state of the binding registration scenarios.
type bindingState struct {
	bsf        *httptest.Server
	bodies     chan []byte // raw register bodies received by the mock BSF
	status     int         // status the mock BSF answers with
	advertised string      // sbi.address advertised by the PCF (not listened on)
	raw        []byte      // register body under assertion
	obj        map[string]any
	prev       map[string]any // register body received before obj

	rejectBindingID string      // bindingId in the mock BSF's 403 body
	deletes         chan string // bindingIds of the received Deregister requests
}

func (b *bindingState) close() {
	if b.bsf != nil {
		b.bsf.Close()
	}
}

func (w *world) advertisedSBIAddress(addr string) error {
	if err := w.needCfg(); err != nil {
		return err
	}
	w.bind.advertised = addr
	return nil
}

func (w *world) mockBSFForRegister() error {
	bodies := make(chan []byte, 4)
	w.bind.bodies, w.bind.status = bodies, http.StatusCreated
	deletes := make(chan string, 4)
	w.bind.deletes = deletes
	mux := http.NewServeMux()
	mux.HandleFunc("POST /nbsf-management/v1/pcfBindings", func(rw http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		// status is only written by Given steps, before the create request.
		status := w.bind.status
		if status == http.StatusCreated {
			rw.Header().Set("Location", "/nbsf-management/v1/pcfBindings/binding-1")
		}
		if status == http.StatusForbidden {
			writeBindingRejection(rw, w.bind.rejectBindingID)
		} else {
			rw.WriteHeader(status)
		}
		bodies <- raw
	})
	mux.HandleFunc("DELETE /nbsf-management/v1/pcfBindings/{bindingId}", func(rw http.ResponseWriter, r *http.Request) {
		deletes <- r.PathValue("bindingId")
		rw.WriteHeader(http.StatusNoContent)
	})
	w.bind.bsf = httptest.NewServer(mux)
	return nil
}

func (w *world) mockBSFAnswers(status int) error {
	if w.bind.bsf == nil {
		return errors.New("no mock BSF")
	}
	w.bind.status = status
	return nil
}

func (w *world) smfCreatesSMPolicyWithIPv4(supi, dnn, ipv4 string) error {
	// A full round trip (not just the start-up dial) orders Server.Start's read
	// of sbi.address before the write below.
	if err := w.do(http.MethodGet, "/healthz", nil, ""); err != nil {
		return err
	}
	// The server already listens on the loopback address; sbi.address is from
	// here on only what the PCF advertises.
	if w.bind.advertised != "" {
		w.cfg.SBI.Address = w.bind.advertised
	}
	b, err := json.Marshal(map[string]any{
		"supi": supi, "dnn": dnn, "ipv4Address": ipv4,
		"snssai": map[string]any{"sst": 1, "sd": "000001"},
	})
	if err != nil {
		return err
	}
	return w.do(http.MethodPost, kinds["SM policy"].createPath, b, "")
}

func (w *world) bsfReceivesBindingWithFqdn(fqdn string) error {
	if w.bind.bsf == nil {
		return errors.New("no mock BSF")
	}
	select {
	case w.bind.raw = <-w.bind.bodies:
	case <-time.After(bindingWait):
		return fmt.Errorf("mock BSF received no register request within %s", bindingWait)
	}
	w.bind.prev, w.bind.obj = w.bind.obj, nil
	if err := json.Unmarshal(w.bind.raw, &w.bind.obj); err != nil {
		return fmt.Errorf("register body is not a JSON object: %w: %s", err, w.bind.raw)
	}
	if got := w.bind.obj["pcfFqdn"]; got != fqdn {
		return fmt.Errorf("pcfFqdn = %v, want %q: %s", got, fqdn, w.bind.raw)
	}
	return nil
}

// endPoint returns the single pcfIpEndPoints entry of the received binding.
func (w *world) endPoint() (map[string]any, error) {
	eps, ok := w.bind.obj["pcfIpEndPoints"].([]any)
	if !ok || len(eps) != 1 {
		return nil, fmt.Errorf("pcfIpEndPoints must have exactly one entry: %s", w.bind.raw)
	}
	ep, ok := eps[0].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("pcfIpEndPoints entry is not an object: %s", w.bind.raw)
	}
	return ep, nil
}

func (w *world) oneEndPointWithPort(port int) error {
	ep, err := w.endPoint()
	if err != nil {
		return err
	}
	if got, ok := ep["port"].(float64); !ok || got != float64(port) {
		return fmt.Errorf("port = %v, want %d: %s", ep["port"], port, w.bind.raw)
	}
	return nil
}

func (w *world) endPointHasNo(attr string) error {
	ep, err := w.endPoint()
	if err != nil {
		return err
	}
	if v, ok := ep[attr]; ok {
		return fmt.Errorf("endpoint has %q = %v: %s", attr, v, w.bind.raw)
	}
	return nil
}

func (w *world) endPointHasEqual(attr, want string) error {
	ep, err := w.endPoint()
	if err != nil {
		return err
	}
	if ep[attr] != want {
		return fmt.Errorf("endpoint %q = %v, want %q: %s", attr, ep[attr], want, w.bind.raw)
	}
	return nil
}

func (w *world) bindingDoesNotContain(s string) error {
	if len(w.bind.raw) == 0 {
		return errors.New("no PcfBinding received")
	}
	if bytes.Contains(w.bind.raw, []byte(s)) {
		return fmt.Errorf("PcfBinding contains %q: %s", s, w.bind.raw)
	}
	return nil
}

func (w *world) bindingHasNo(attr string) error {
	if w.bind.obj == nil {
		return errors.New("no PcfBinding received")
	}
	if _, ok := w.bind.obj[attr]; ok {
		return fmt.Errorf("PcfBinding has %q: %s", attr, w.bind.raw)
	}
	return nil
}

func registerPCFBindingEndpointSteps(sc *godog.ScenarioContext, w *world) {
	sc.Step(`^a mock BSF is available for Nbsf_Management_Register$`, w.mockBSFForRegister)
	sc.Step(`^the PCF sbi\.address is "([^"]*)"$`, w.advertisedSBIAddress)
	sc.Step(`^the mock BSF answers (\d+) to Nbsf_Management_Register$`, w.mockBSFAnswers)
	sc.Step(`^the SMF creates an SM policy for "([^"]*)" on dnn "([^"]*)" with ipv4Address "([^"]*)"$`, w.smfCreatesSMPolicyWithIPv4)
	sc.Step(`^the mock BSF receives a PcfBinding with pcfFqdn "([^"]*)"$`, w.bsfReceivesBindingWithFqdn)
	sc.Step(`^the PcfBinding pcfIpEndPoints has exactly one entry with port (\d+)$`, w.oneEndPointWithPort)
	sc.Step(`^the PcfBinding pcfIpEndPoints entry has no "([^"]*)" attribute$`, w.endPointHasNo)
	sc.Step(`^the PcfBinding pcfIpEndPoints entry has "([^"]*)" equal to "([^"]*)"$`, w.endPointHasEqual)
	sc.Step(`^the PcfBinding does not contain "([^"]*)"$`, w.bindingDoesNotContain)
	sc.Step(`^the PcfBinding has no "([^"]*)" attribute$`, w.bindingHasNo)
}
