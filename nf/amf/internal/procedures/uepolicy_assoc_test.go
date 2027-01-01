package procedures

import (
	"context"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// pushPCF is a new PCF: it creates the association and returns no container.
type pushPCF struct {
	id      string
	deleted []string
}

func (p *pushPCF) CreateUEPolicyAssociation(context.Context, string, string) (string, []byte, error) {
	return p.id, nil, nil
}
func (p *pushPCF) DeleteUEPolicyAssociation(_ context.Context, id string) error {
	p.deleted = append(p.deleted, id)
	return nil
}

// TestUEPolicyAssociationStoredWithoutContainer: the association id is kept even
// when the PCF sends no container, so it is released later (TS 29.525 §4.2.5).
func TestUEPolicyAssociationStoredWithoutContainer(t *testing.T) {
	h, mgr := newRegAudRegistration(t, nil, regAudUDM{allowed: []amfctx.SNSSAISubscribed{{SST: 1}}})
	h.WithPCF(&pushPCF{id: "ue-pol-1"})
	ue := mgr.AllocateUEContext(1)
	mgr.SetSUPI(ue, "imsi-001010000000001")
	ue.RequestedNSSAI = []amfctx.SNSSAISubscribed{{SST: 1}}
	if _, err := h.Phase3_ProcessSMCComplete(context.Background(), ue); err != nil {
		t.Fatal(err)
	}
	if ue.PolicyAssociationID != "ue-pol-1" {
		t.Fatalf("PolicyAssociationID = %q, want ue-pol-1", ue.PolicyAssociationID)
	}
}

// TestRefreshUEPolicy_ReleasesThePreviousAssociation: push-policies creates a
// new association and releases the replaced one.
func TestRefreshUEPolicy_ReleasesThePreviousAssociation(t *testing.T) {
	_, mgr := newRegAudRegistration(t, nil, regAudUDM{})
	ue := mgr.AllocateUEContext(1)
	ue.CMState = amfctx.CMConnected
	ue.PolicyAssociationID = "old"
	p := &pushPCF{id: "new"}
	c, id, err := RefreshUEPolicy(context.Background(), ue, p, "00101")
	if err != nil || len(c) != 0 || id != "new" || ue.PolicyAssociationID != "new" {
		t.Fatalf("c=%x id=%q stored=%q err=%v", c, id, ue.PolicyAssociationID, err)
	}
	if len(p.deleted) != 1 || p.deleted[0] != "old" {
		t.Errorf("deleted = %v, want [old]", p.deleted)
	}
}
