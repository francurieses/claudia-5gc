package nasmsg

// Feature off: the #22 reject for a failed AUSF keeps its bytes (T3346 2 min).

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
)

type downAUSF struct{ regAudAUSF }

func (a *downAUSF) InitiateAuth(_ context.Context, id, _ string) (*procedures.AUSFInitResponse, error) {
	a.ids = append(a.ids, id)
	return nil, errors.New("ausf unreachable")
}

func TestOverloadOffAUSFFailureRejectUnchanged(t *testing.T) {
	h, _, mgr, _, s := newRegAudHandler(t, &downAUSF{}, regAudUDM{})
	fresh := mgr.AllocateUEContext(2)
	fresh.GNBAddr = "10.0.0.1:38412"
	_ = h.HandleNASMessage(context.Background(), fresh, regTmrSUCIRegRequest())
	if len(s.dl) != 1 || hex.EncodeToString(s.dl[0]) != "7e0044165f0122" {
		t.Fatalf("DL = %x, want 7e0044165f0122", s.dl)
	}
}
