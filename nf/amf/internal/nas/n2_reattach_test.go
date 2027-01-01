package nasmsg

// n2_reattach_test.go — only an integrity-verified NAS message on a new N2 connection
// reports the UE as re-attached (which aborts a pending N2 handover). Ref: TS 24.501 §4.4.4.3.

import (
	"context"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

type reattachSender struct {
	fakeSender
	calls int
}

func (r *reattachSender) N2UEReattached(context.Context, *amfctx.UEContext) { r.calls++ }

func TestN2ReattachReportedOnlyWhenVerified(t *testing.T) {
	cases := []struct {
		name    string
		newN2   bool
		badMAC  bool
		relaxed bool
		want    int
	}{
		{"valid MAC on a new N2 connection", true, false, false, 1},
		{"invalid MAC", true, true, false, 0},
		{"invalid MAC, relaxed enforcement", true, true, true, 0},
		{"valid MAC over the existing connection", false, false, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &reattachSender{}
			h := newTestHandler(&s.fakeSender)
			h.sender = s
			if tc.relaxed {
				h.WithIntegrityEnforcement(IntegrityRelaxed)
			}
			ue := newTestUE(t)
			ue.NASOnNewN2Connection = tc.newN2
			// An unhandled message type: only the security processing matters.
			pdu := buildULSecuredPDU(t, ue, nas.MessageType(0x7f), nil)
			if tc.badMAC {
				pdu[2] ^= 0xff
			}
			_ = h.HandleNASMessage(context.Background(), ue, pdu)
			if s.calls != tc.want {
				t.Fatalf("N2UEReattached calls = %d, want %d", s.calls, tc.want)
			}
		})
	}
}

func TestN2ReattachReportedByFirstVerifiedMessage(t *testing.T) {
	s := &reattachSender{}
	h := newTestHandler(&s.fakeSender)
	h.sender = s
	ue := newTestUE(t)
	send := func(newN2, badMAC bool, want int) {
		t.Helper()
		ue.NASOnNewN2Connection = newN2
		mt := nas.MessageType(0x7f)
		if !newN2 {
			mt = nas.MsgTypeSecurityModeComplete
		}
		pdu := buildULSecuredPDU(t, ue, mt, nil)
		if badMAC {
			pdu[2] ^= 0xff
		}
		_ = h.HandleNASMessage(context.Background(), ue, pdu)
		if s.calls != want {
			t.Fatalf("N2UEReattached calls = %d, want %d", s.calls, want)
		}
	}
	send(false, false, 0) // existing connection: never reported
	send(true, true, 0)   // INITIAL UE MESSAGE with an invalid MAC
	_ = h.HandleNASMessage(context.Background(), ue, []byte{nas.PDMobilityManagement, 0, 0x7f})
	ue.NASOnNewN2Connection = false
	send(false, false, 1) // verified SECURITY MODE COMPLETE on the new connection
	send(false, false, 1) // at most once per connection
}
