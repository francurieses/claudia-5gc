package nasmsg

// uepolicy_result_test.go - one terminal UEPolicyDelivery result per delivery,
// and release of the UE policy association against a concurrent refresh.

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

func uepTotal(proc, result string) float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("AMF", proc, result))
}

func TestUEPolicyResult_SentIsOKAndTheAnswerIsNotCountedAgain(t *testing.T) {
	h := NewHandler(&recSender{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ue := newTestUE(t)
	ok, rej := uepTotal(procUEPolicy, "OK"), uepTotal("UEPolicyCommandReject", "REJECT")
	all := uepTotal(procUEPolicy, "REJECT")
	if err := h.SendUEPolicyContainer(context.Background(), ue, uepTestContainer); err != nil {
		t.Fatal(err)
	}
	_ = h.handleUEPolicyDelivery(context.Background(), ue, []byte{0x80, updsManageUEPolicyComplete})
	_ = h.handleUEPolicyDelivery(context.Background(), ue, []byte{0x80, updsManageUEPolicyCommandReject, 0, 0})
	if d := uepTotal(procUEPolicy, "OK") - ok; d != 1 {
		t.Errorf("OK = %v, want 1", d)
	}
	if uepTotal(procUEPolicy, "REJECT") != all || uepTotal("UEPolicyCommandReject", "REJECT")-rej != 1 {
		t.Error("UE REJECT must count only under UEPolicyCommandReject")
	}
}

func TestUEPolicyLegacyContainer_NotConnectedCountsFailure(t *testing.T) {
	e := newRegTmrEnv(t, regAudUDM{allowed: []amfctx.SNSSAISubscribed{{SST: 1}}})
	e.toSMC(t)
	e.send(t, buildULSecuredPDU(t, e.ue, nas.MsgTypeSecurityModeComplete, nil))
	e.ue.PendingPolicyContainer = uepTestContainer
	e.ue.SetCMState(amfctx.CMIdle)
	failed := uepTotal(procUEPolicy, "FAILURE")
	e.send(t, buildULSecuredPDU(t, e.ue, nas.MsgTypeRegistrationComplete, nil))
	if d := uepTotal(procUEPolicy, "FAILURE") - failed; d != 1 {
		t.Errorf("FAILURE = %v, want 1", d)
	}
}

// refreshingPCF stores a newer association id while the old one is released.
type refreshingPCF struct{ ue *amfctx.UEContext }

func (refreshingPCF) CreateUEPolicyAssociation(context.Context, string, string) (string, []byte, error) {
	return "", nil, nil
}
func (p refreshingPCF) DeleteUEPolicyAssociation(context.Context, string) error {
	p.ue.Lock()
	p.ue.PolicyAssociationID = "newer"
	p.ue.Unlock()
	return nil
}

func TestReleasePCFAssociations_KeepsANewerID(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ue := newTestUE(t)
	ue.PolicyAssociationID = "old"
	reg := &procedures.RegistrationHandler{}
	reg.WithPCF(refreshingPCF{ue})
	h := NewHandler(&fakeSender{}, reg, log)
	h.releasePCFAssociations(context.Background(), ue, log)
	if ue.PolicyAssociationID != "newer" {
		t.Errorf("PolicyAssociationID = %q, want newer", ue.PolicyAssociationID)
	}
}
