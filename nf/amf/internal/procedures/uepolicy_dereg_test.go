package procedures

import (
	"context"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// deregDuringCreatePCF runs during while the Create is in flight.
type deregDuringCreatePCF struct {
	pushPCF
	during func()
}

func (p *deregDuringCreatePCF) CreateUEPolicyAssociation(context.Context, string, string) (string, []byte, error) {
	p.during()
	return p.id, []byte{1}, nil
}

// TestRefreshUEPolicy_DeregisteredDuringCreate: the new association is neither
// stored nor left at the PCF (TS 29.525 §4.2.5).
func TestRefreshUEPolicy_DeregisteredDuringCreate(t *testing.T) {
	for name, gone := range map[string]func(*amfctx.Manager, *amfctx.UEContext){
		"deregistered": func(_ *amfctx.Manager, ue *amfctx.UEContext) { ue.TransitionTo(amfctx.GMMDeregistered) },
		"removed":      func(m *amfctx.Manager, ue *amfctx.UEContext) { m.Remove(context.Background(), ue) },
	} {
		t.Run(name, func(t *testing.T) {
			_, mgr := newRegAudRegistration(t, nil, regAudUDM{})
			ue := mgr.AllocateUEContext(1)
			ue.CMState = amfctx.CMConnected
			ue.State = amfctx.GMMRegistered
			p := &deregDuringCreatePCF{pushPCF: pushPCF{id: "new"}}
			p.during = func() { gone(mgr, ue) }
			c, _, err := RefreshUEPolicy(context.Background(), ue, p, "00101")
			if err == nil || len(c) != 0 || ue.PolicyAssociationID != "" {
				t.Errorf("c=%x stored=%q err=%v, want nothing kept", c, ue.PolicyAssociationID, err)
			}
			if len(p.deleted) != 1 || p.deleted[0] != "new" {
				t.Errorf("deleted = %v, want [new]", p.deleted)
			}
		})
	}
}
