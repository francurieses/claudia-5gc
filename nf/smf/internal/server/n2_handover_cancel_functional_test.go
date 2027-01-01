//go:build functional

// godog step definitions for n2_handover_cancel.feature (AMF-013, SMF side): the
// Nsmf_PDUSession_UpdateSMContext hoState=CANCELLED request of an aborted N2 handover. The
// shared world (hoStepsWorld), its fake UPF / AMF and the common steps live in
// handover_n2sm_functional_test.go and n2_handover_user_plane_functional_test.go.
// Ref: TS 23.502 §4.9.1.4; TS 29.502 §5.2.2.3.4.4, §6.1.6.2.4, §6.1.6.3; TS 29.244 §8.2.26.
package server

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/cucumber/godog"
	pfcpie "github.com/wmnsk/go-pfcp/ie"
)

// cancelHO posts the handover cancel; the body carries no N2 SM information.
func (w *hoStepsWorld) cancelHO(ref, cause string) error {
	return w.post(ref, map[string]interface{}{"hoState": "CANCELLED", "cause": cause})
}

// updateFARBuffer asserts Update FAR 1 with Apply Action BUFF+NOCP (AN release).
func (w *hoStepsWorld) updateFARBuffer() error {
	req, err := w.upf.modification(0)
	if err != nil {
		return err
	}
	if len(req.UpdateFAR) != 1 || req.UpdateFAR[0] == nil {
		return fmt.Errorf("Session Modification Request carries %d Update FAR, want 1", len(req.UpdateFAR))
	}
	children, err := req.UpdateFAR[0].UpdateFAR()
	if err != nil {
		return fmt.Errorf("Update FAR does not parse: %w", err)
	}
	var id uint32
	var action uint8
	for _, c := range children {
		switch c.Type {
		case pfcpie.FARID:
			id, _ = c.FARID()
		case pfcpie.ApplyAction:
			action, _ = c.ApplyAction()
		}
	}
	if id != 1 || action != applyActionBUFF|applyActionNOCP {
		return fmt.Errorf("Update FAR ID %d Apply Action %#x, want FAR 1 BUFF+NOCP", id, action)
	}
	return nil
}

func (w *hoStepsWorld) logsHOCancel(iface, dir, prev, next string) error {
	return w.logsAttrs("N2Handover", "interface", iface, "direction", dir,
		"previous_ho_state", prev, "ho_state", next, "result", "OK",
		"spec_ref", "TS 29.502 §5.2.2.3.4.4")
}

func (w *hoStepsWorld) logsHOCancelAfterCompleted() error {
	if _, ok := w.logs.find(func(r hoRec) bool {
		return r.level == slog.LevelWarn && strings.Contains(r.msg, "HO cancel") &&
			r.attrs["previous_ho_state"] == "COMPLETED"
	}); !ok {
		return fmt.Errorf("no WARN log record for the HO cancel of a completed handover")
	}
	return nil
}

func registerHandoverCancelSteps(ctx *godog.ScenarioContext, w *hoStepsWorld) {
	ctx.Step(`^the AMF sends UpdateSMContext for "([^"]+)" with hoState "CANCELLED" and cause "([^"]+)"$`, w.cancelHO)
	ctx.Step(`^that PFCP Session Modification Request carries Update FAR with FAR ID 1 and Apply Action BUFF\+NOCP$`, w.updateFARBuffer)
	ctx.Step(`^the SMF logs the HO cancel on interface "([^"]+)" direction "([^"]+)" with previous_ho_state "([^"]+)" and ho_state "([^"]+)"$`, w.logsHOCancel)
	ctx.Step(`^the SMF logs a WARN for the HO cancel of a completed handover$`, w.logsHOCancelAfterCompleted)
}

// TestN2HandoverCancelFeatures runs n2_handover_cancel.feature against the real
// handleUpdateSMContext handler.
func TestN2HandoverCancelFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeHandoverN2SMScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/n2_handover_cancel.feature"},
			TestingT: t,
			Strict:   true,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
