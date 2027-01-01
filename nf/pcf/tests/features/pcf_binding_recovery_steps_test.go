//go:build functional

// Step definitions for pcf_binding_recovery.feature: recoveryTime and pcfId of
// the PcfBinding, and the handling of the BSF answer. Reuses the mock BSF of
// pcf_binding_endpoint_steps_test.go.
//
// Ref: TS 29.521 §4.2.2.2, §5.6.2.2, TS 23.527 §6.4.2.
package features_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/cucumber/godog"
)

const (
	bindingRegisterSpecRef = "TS 29.521 §4.2.2.2"
	bindingPollInterval    = 5 * time.Millisecond
)

func (w *world) pcfInstanceID(id string) error {
	if err := w.needCfg(); err != nil {
		return err
	}
	w.cfg.NFInstanceID = id
	return nil
}

func (w *world) mockBSFRejects(bindingID string) error {
	if err := w.mockBSFAnswers(http.StatusForbidden); err != nil {
		return err
	}
	w.bind.rejectBindingID = bindingID
	return nil
}

// writeBindingRejection is the body of the mock BSF's 403 answer.
func writeBindingRejection(rw http.ResponseWriter, bindingID string) {
	body := map[string]any{"status": http.StatusForbidden, "cause": "EXISTING_BINDING_INFO_FOUND"}
	if bindingID != "" {
		body["bindingId"] = bindingID
	}
	rw.Header().Set("Content-Type", "application/problem+json")
	rw.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(rw).Encode(body)
}

func (w *world) bindingAttrEquals(attr, want string) error {
	if got := w.bind.obj[attr]; got != want {
		return fmt.Errorf("PcfBinding %q = %v, want %q: %s", attr, got, want, w.bind.raw)
	}
	return nil
}

func recoveryTimeOf(obj map[string]any) (time.Time, error) {
	s, ok := obj["recoveryTime"].(string)
	if !ok {
		return time.Time{}, fmt.Errorf("PcfBinding has no recoveryTime string: %v", obj)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("recoveryTime %q is not RFC 3339: %w", s, err)
	}
	if _, offset := t.Zone(); offset != 0 {
		return time.Time{}, fmt.Errorf("recoveryTime %q is not in UTC", s)
	}
	return t, nil
}

func (w *world) recoveryTimeIsUTC() error {
	_, err := recoveryTimeOf(w.bind.obj)
	return err
}

func (w *world) recoveryTimeSameAsPrevious() error {
	if _, err := recoveryTimeOf(w.bind.prev); err != nil {
		return fmt.Errorf("previous: %w", err)
	}
	if got, want := w.bind.obj["recoveryTime"], w.bind.prev["recoveryTime"]; got != want {
		return fmt.Errorf("recoveryTime = %v, want %v", got, want)
	}
	return nil
}

func (w *world) recoveryTimeNewerThanPrevious() error {
	prev, err := recoveryTimeOf(w.bind.prev)
	if err != nil {
		return fmt.Errorf("previous: %w", err)
	}
	cur, err := recoveryTimeOf(w.bind.obj)
	if err != nil {
		return err
	}
	if !cur.After(prev) {
		return fmt.Errorf("recoveryTime %s is not strictly newer than %s", cur, prev)
	}
	return nil
}

// restartPCF stops the server and builds a new one from the same configuration,
// at least one second after the previous one started.
func (w *world) restartPCF(ctx context.Context) error {
	prev, err := recoveryTimeOf(w.bind.obj)
	if err != nil {
		return err
	}
	w.stop()
	select {
	case <-time.After(time.Until(prev.Add(time.Second))):
	case <-ctx.Done():
		return ctx.Err()
	}
	return w.start()
}

// registerRecords returns the outcome log lines of Nbsf_Management_Register.
func (w *world) registerRecords() ([]map[string]any, error) {
	recs, err := w.logRecords()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, r := range recs {
		if _, ok := r["result"]; ok && r["interface"] == "Nbsf" && r["direction"] == "OUT" &&
			r["spec_ref"] == bindingRegisterSpecRef {
			out = append(out, r)
		}
	}
	return out, nil
}

// registerRunning reports whether the PCF's detached register goroutine is
// still alive. It logs its outcome before it stores the bindingId.
func registerRunning() bool {
	buf := make([]byte, 1<<20)
	return strings.Contains(string(buf[:runtime.Stack(buf, true)]), ".registerBSFBinding(")
}

// awaitRegisterOutcome waits until the register flow has logged its outcome
// and has finished, and returns the single outcome line.
func (w *world) awaitRegisterOutcome(ctx context.Context) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, bindingWait)
	defer cancel()
	tick := time.NewTicker(bindingPollInterval)
	defer tick.Stop()
	for {
		finished := !registerRunning()
		recs, err := w.registerRecords()
		if err != nil {
			return nil, err
		}
		if finished && len(recs) > 0 {
			if len(recs) != 1 {
				return nil, fmt.Errorf("want one register outcome line, got %d: %s", len(recs), w.logs.bytes())
			}
			return recs[0], nil
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return nil, fmt.Errorf("no finished register outcome within %s: %s", bindingWait, w.logs.bytes())
		}
	}
}

func (w *world) registerOutcome(ctx context.Context, result string) error {
	r, err := w.awaitRegisterOutcome(ctx)
	if err != nil {
		return err
	}
	if r["result"] != result {
		return fmt.Errorf("register result = %v, want %q: %v", r["result"], result, r)
	}
	return checkMandatory(r)
}

func (w *world) registerRejected(ctx context.Context, result, cause string) error {
	if err := w.registerOutcome(ctx, result); err != nil {
		return err
	}
	r, err := w.awaitRegisterOutcome(ctx)
	if err != nil {
		return err
	}
	if r["cause"] != cause || r["level"] != "WARN" {
		return fmt.Errorf("register outcome cause=%v level=%v, want %q/WARN: %v", r["cause"], r["level"], cause, r)
	}
	return nil
}

func (w *world) noRegisterLineWithResult(result string) error {
	recs, err := w.registerRecords()
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		return errors.New("no register outcome line: the flow has not finished")
	}
	for _, r := range recs {
		if r["result"] == result {
			return fmt.Errorf("register log line has result %q: %v", result, r)
		}
	}
	return nil
}

func (w *world) smfDeletesThatSMPolicy() error {
	loc := w.header.Get("Location")
	if loc == "" {
		return errors.New("no Location header from the SM policy create")
	}
	return w.do(http.MethodPost, kinds["SM policy"].createPath+"/"+lastSegment(loc)+"/delete", []byte(`{}`), "")
}

// bsfReceivesNoDeregister checks after the delete response: the PCF sends the
// deregister synchronously, before it answers the SMF.
func (w *world) bsfReceivesNoDeregister() error {
	if w.status != http.StatusNoContent {
		return fmt.Errorf("SM policy delete not completed: status %d", w.status)
	}
	select {
	case id := <-w.bind.deletes:
		return fmt.Errorf("mock BSF received Deregister for %q", id)
	default:
		return nil
	}
}

func (w *world) bsfReceivesDeregister(bindingID string) error {
	select {
	case id := <-w.bind.deletes:
		if id != bindingID {
			return fmt.Errorf("Deregister bindingId = %q, want %q", id, bindingID)
		}
		return nil
	case <-time.After(bindingWait):
		return fmt.Errorf("mock BSF received no Deregister within %s", bindingWait)
	}
}

func registerPCFBindingRecoverySteps(sc *godog.ScenarioContext, w *world) {
	sc.Step(`^the PCF nfInstanceId is "([^"]*)"$`, w.pcfInstanceID)
	sc.Step(`^the mock BSF rejects Nbsf_Management_Register with 403 EXISTING_BINDING_INFO_FOUND and bindingId "([^"]*)"$`, w.mockBSFRejects)
	sc.Step(`^the PcfBinding attribute "([^"]*)" equals "([^"]*)"$`, w.bindingAttrEquals)
	sc.Step(`^the PcfBinding recoveryTime is an RFC 3339 date-time in UTC$`, w.recoveryTimeIsUTC)
	sc.Step(`^the PcfBinding recoveryTime equals that of the previous PcfBinding$`, w.recoveryTimeSameAsPrevious)
	sc.Step(`^the PcfBinding recoveryTime is strictly newer than that of the previous PcfBinding$`, w.recoveryTimeNewerThanPrevious)
	sc.Step(`^the PCF restarts at least one second later with the same nfInstanceId$`, w.restartPCF)
	sc.Step(`^the PCF logs the Nbsf_Management_Register outcome with result "([^"]*)"$`, w.registerOutcome)
	sc.Step(`^the PCF logs the Nbsf_Management_Register outcome with result "([^"]*)" and cause "([^"]*)"$`, w.registerRejected)
	sc.Step(`^no Nbsf_Management_Register log line has result "([^"]*)"$`, w.noRegisterLineWithResult)
	sc.Step(`^the SMF deletes that SM policy$`, w.smfDeletesThatSMPolicy)
	sc.Step(`^the mock BSF receives no Nbsf_Management_Deregister request$`, w.bsfReceivesNoDeregister)
	sc.Step(`^the mock BSF receives Nbsf_Management_Deregister for bindingId "([^"]*)"$`, w.bsfReceivesDeregister)
}
