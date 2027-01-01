package nasmsg

import (
	"context"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

// TestRegistrationFromUnservedTAIRejected15 covers AMF-046: initial, mobility and
// periodic registration from a TAI outside PLMN x served_tacs get REGISTRATION
// REJECT #15 before any AUSF traffic; a served TAI is not rejected with #15.
// Ref: TS 24.501 §5.5.1.2.5, §5.5.1.3.5, Annex A.
func TestRegistrationFromUnservedTAIRejected15(t *testing.T) {
	for _, tc := range []struct {
		name    string
		regType byte
		tai     amfctx.TAI
		reject  bool
	}{
		{"initial unserved TAC", 1, amfctx.TAI{MCC: "001", MNC: "01", TAC: 99}, true},
		{"mobility unserved TAC", 2, amfctx.TAI{MCC: "001", MNC: "01", TAC: 99}, true},
		{"periodic unserved TAC", 3, amfctx.TAI{MCC: "001", MNC: "01", TAC: 99}, true},
		{"initial unserved PLMN", 1, amfctx.TAI{MCC: "999", MNC: "99", TAC: 1}, true},
		{"initial served TAI", 1, amfctx.TAI{MCC: "001", MNC: "01", TAC: 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ausf := &regAudAUSF{}
			h, reg, mgr, _, s := newRegAudHandler(t, ausf, regAudUDM{})
			reg.WithServedTACs([]uint32{1})
			fresh := mgr.AllocateUEContext(2)
			fresh.GNBAddr = "10.0.0.1:38412"
			fresh.TAI = tc.tai
			_ = h.HandleNASMessage(context.Background(), fresh, regReqWithCap(t, tc.regType, ""))
			gotReject := len(s.dl) >= 1 && len(s.dl[0]) >= 4 &&
				s.dl[0][2] == byte(nas.MsgTypeRegistrationReject) && s.dl[0][3] == byte(nas.CauseNoSuitableCellsInTA)
			if gotReject != tc.reject {
				t.Fatalf("reject #15 = %v, want %v (DL %x)", gotReject, tc.reject, s.dl)
			}
			if tc.reject && len(ausf.ids) != 0 {
				t.Errorf("AUSF contacted %d times; want 0 before the reject", len(ausf.ids))
			}
		})
	}
}
