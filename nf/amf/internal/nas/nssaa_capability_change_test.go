package nasmsg

// nssaa_capability_change_test.go - a UE that changes its NSSAA capability
// between registrations, and the rejected NSSAI of later update ACCEPTs.
// Ref: TS 23.501 §5.15.10; TS 24.501 §5.4.7.1, §5.5.1.3.4

import (
	"context"
	"testing"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

var (
	capNSSAA   = []byte{0x00, 0x40, 0x00} // octet 4 bit 7, TS 24.501 §9.11.3.1
	capNoNSSAA = []byte{0x00, 0x00, 0x00}
)

func TestUpdateDroppingNSSAACapability(t *testing.T) {
	for _, state := range []string{"PENDING status", "queued", "running"} {
		for _, withChange := range []bool{false, true} {
			for _, requested := range [][]byte{nil, {1, 2}} {
				name := state
				if withChange {
					name += ", config update pending"
				}
				if requested != nil {
					name += ", slice requested"
				}
				t.Run(name, func(t *testing.T) {
					s2 := subjectToNSSAA(slice2)
					e := newNSSAAEnv(t, true, slice1, s2)
					if withChange {
						e.change()
						e.next(t, nas.MsgTypeRegistrationAccept)
					} else {
						e.ue.SubscribedNSSAI = []amfctx.SNSSAISubscribed{slice1, s2}
						e.ue.AllowedNSSAI = []amfctx.SNSSAISubscribed{slice1}
					}
					switch state {
					case "PENDING status":
						e.ue.NSSAAPendingStatus = []amfctx.SNSSAISubscribed{s2}
						e.ue.NSSAAPendingAt = map[string]time.Time{"x": {}}
					case "queued":
						e.ue.PendingNSSAA = []amfctx.SNSSAISubscribed{s2}
					case "running":
						e.ue.PendingNSSAA = []amfctx.SNSSAISubscribed{s2}
						e.ue.EnqueueSerial(func() { e.h.StartNSSAA(context.Background(), e.ue) })
						barrier(e.ue)
						if n := e.commands(t); n != 1 || !e.ue.NSSAATimerRunning() {
							t.Fatalf("precondition: %d COMMAND, T3575=%v", n, e.ue.NSSAATimerRunning())
						}
					}
					e.update(t, capNoNSSAA, requested...)
					ra := e.accept(t)
					if got := nssaiHex(ra.PendingNSSAI); got != "" {
						t.Errorf("pending=%q for a UE without NSSAA", got)
					}
					if got := nssaiHex(ra.AllowedNSSAI); got != s1Hex {
						t.Errorf("allowed=%q", got)
					}
					e.uplink(t, nas.MsgTypeRegistrationComplete)
					e.serviceRequest(t)
					if n := e.commands(t); n != 0 {
						t.Errorf("%d NSSAA COMMAND to an incapable UE", n)
					}
					if len(e.ue.PendingNSSAA)+len(e.ue.NSSAAPendingStatus)+len(e.ue.NSSAAPendingAt) != 0 ||
						e.ue.NSSAAInProgress != nil || e.ue.NSSAATimerRunning() {
						t.Errorf("state left: pending=%v status=%v running=%v", e.ue.PendingNSSAA,
							e.ue.NSSAAPendingStatus, e.ue.NSSAAInProgress)
					}
				})
			}
		}
	}
}

// A UE left with only pending NSSAA and then dropping the capability must not
// get an ACCEPT with neither an Allowed nor a Pending NSSAI.
func TestUpdateDroppingNSSAACapabilityWithoutAllowedSlice(t *testing.T) {
	s2 := subjectToNSSAA(slice2)
	e := newNSSAAEnv(t, true, slice1, s2)
	e.ue.SubscribedNSSAI = []amfctx.SNSSAISubscribed{slice1, s2}
	e.ue.DefaultNSSAI = []amfctx.SNSSAISubscribed{slice1}
	e.ue.AllowedNSSAI = nil
	e.ue.NSSAAPendingStatus = []amfctx.SNSSAISubscribed{s2}
	e.update(t, capNoNSSAA)
	e.assertAccept(t, e.accept(t), s1Hex, "", "")
}

func TestReauthenticationDroppingNSSAACapability(t *testing.T) {
	e := newNSSAAEnv(t, false, slice1, subjectToNSSAA(slice2))
	e.udm.sub.DefaultNSSAI = []amfctx.SNSSAISubscribed{slice1}
	e.change()
	e.ue.RequestedNSSAI = nil
	e.ue.NSSAAPendingStatus = []amfctx.SNSSAISubscribed{subjectToNSSAA(slice2)}
	e.assertAccept(t, e.reauthenticate(t, true), s1Hex, "", "")
	if len(e.ue.NSSAAPendingStatus) != 0 {
		t.Errorf("status=%v", e.ue.NSSAAPendingStatus)
	}
}

func TestUpdateGainingNSSAACapability(t *testing.T) {
	e := newNSSAAEnv(t, false, slice1, subjectToNSSAA(slice2))
	e.change()
	e.next(t, nas.MsgTypeRegistrationAccept)
	e.update(t, nil, 1, 2)
	e.assertAccept(t, e.accept(t), s1Hex, "", "40"+s2Hex)
	// The UE now supports NSSAA: the old rejection is not repeated.
	e.update(t, capNSSAA)
	e.assertAccept(t, e.accept(t), s1Hex, "", "")
}

// The rejected NSSAI belongs to the Requested NSSAI of the request answered;
// rel17 keeps its frozen behaviour.
func TestPeriodicUpdateRejectedNSSAI(t *testing.T) {
	for _, rel19 := range []bool{true, false} {
		e := newCUCEnv(t, amfctx.CMConnected, rel19, slice1)
		e.ue.NotAvailableNSSAI = []amfctx.SNSSAISubscribed{slice2}
		e.registration(t, 2)
		want := map[bool]int{true: 0, false: 5}[rel19]
		if got := e.accept(t).RejectedNSSAI; len(got) != want {
			t.Errorf("rel19=%v: rejected=%x, want %d octets", rel19, got, want)
		}
	}
}

func TestSubscriptionChangeClearsNotAvailableNSSAI(t *testing.T) {
	e := newNSSAAEnv(t, true, slice1, slice2)
	e.ue.NotAvailableNSSAI = []amfctx.SNSSAISubscribed{slice2}
	e.udm.sub.AllowedNSSAI = []amfctx.SNSSAISubscribed{slice1}
	e.change()
	if len(e.ue.NotAvailableNSSAI) != 0 {
		t.Errorf("NotAvailableNSSAI=%v", e.ue.NotAvailableNSSAI)
	}
}

// A slice left PENDING by NSSAA and then removed from the subscription is
// neither announced nor authenticated. Ref: TS 24.501 §4.6.2.2
func TestSubscriptionChangeDropsPendingStatusSlice(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sds      []byte
		rejected string
	}{
		{"periodic", nil, ""},
		{"requested", []byte{1, 2}, ""},
		{"requested alone", []byte{2}, "40" + s2Hex},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s2 := subjectToNSSAA(slice2)
			e := newNSSAAEnv(t, true, slice1, s2)
			e.ue.SubscribedNSSAI = []amfctx.SNSSAISubscribed{slice1, s2}
			e.ue.DefaultNSSAI = []amfctx.SNSSAISubscribed{slice1}
			e.ue.AllowedNSSAI = []amfctx.SNSSAISubscribed{slice1}
			status := []amfctx.SNSSAISubscribed{s2}
			at := map[string]time.Time{procedures.NSSAASliceKey(s2): {}}
			e.ue.NSSAAPendingStatus, e.ue.NSSAAPendingAt = status, at
			e.udm.sub.AllowedNSSAI = []amfctx.SNSSAISubscribed{slice1}
			e.udm.sub.DefaultNSSAI = []amfctx.SNSSAISubscribed{slice1}
			e.change()
			if len(e.ue.NSSAAPendingStatus) != 0 || len(e.ue.NSSAAPendingAt) != 0 {
				t.Errorf("status=%v at=%v", e.ue.NSSAAPendingStatus, e.ue.NSSAAPendingAt)
			}
			if status[0].SD != s2.SD || len(at) != 1 {
				t.Error("the previous slice or map was mutated")
			}
			e.next(t, nas.MsgTypeRegistrationAccept)
			e.update(t, nil, tc.sds...)
			e.assertAccept(t, e.accept(t), s1Hex, "", tc.rejected)
		})
	}
}
