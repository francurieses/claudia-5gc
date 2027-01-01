package nasmsg

// sdm_change_test.go - the am-data refresh task: UE-AMBR, unchanged NSSAI,
// coalescing, deferral, bounded retry and the RAT restriction.
// Ref: TS 23.502 §4.5.1; docs/procedures/SdmModificationNotification.md §7.3

import (
	"context"
	"errors"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

type refreshUDM struct {
	udmDeregUDM
	sub  procedures.UDMAMSubscription
	err  error
	gets int
}

func (u *refreshUDM) FetchAMDataForUpdate(context.Context, string) (*procedures.UDMAMSubscription, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.gets++
	if u.err != nil {
		return nil, u.err
	}
	c := u.sub
	return &c, nil
}

type refreshSender struct {
	udmDeregSender
	mods               int
	handover, releasng bool
}

func (s *refreshSender) SendUEContextModificationRequest(*amfctx.UEContext) error {
	s.mods++
	return nil
}
func (s *refreshSender) N2HandoverPending(*amfctx.UEContext) bool { return s.handover }
func (s *refreshSender) N2ReleasePending(*amfctx.UEContext) bool  { return s.releasng }

func newRefreshEnv(t *testing.T, cm amfctx.CMState) (*udmDeregEnv, *refreshUDM, *refreshSender) {
	t.Helper()
	e := newUDMDeregEnv(t, true, cm)
	udm := &refreshUDM{}
	slices := []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}
	udm.sub = procedures.UDMAMSubscription{AllowedNSSAI: slices, DefaultNSSAI: slices,
		AMBRUplink: 500, AMBRDownlink: 800}
	s := &refreshSender{}
	reg := procedures.NewRegistrationHandler(e.mgr, nil, udm, nil, "test-amf", "001", "01", e.h.logger)
	reg.WithAMDataSpecLiteral(true)
	reg.WithNSSAASpecLiteral(true)
	e.h = NewHandler(s, reg, e.h.logger)
	e.h.SetTimerSchedulerForTest(e.clk.after)
	e.ue.AMData = &amfctx.AMData{}
	e.ue.AllowedNSSAI, e.ue.SubscribedNSSAI, e.ue.DefaultNSSAI = slices, slices, slices
	e.ue.SubscribedAMBR.UL, e.ue.SubscribedAMBR.DL = 1000, 2000
	e.ue.UEAMBRSentToRAN = cm == amfctx.CMConnected
	return e, udm, s
}

func (e *udmDeregEnv) change() {
	e.h.HandleSDMChange(context.Background(), e.ue, amfctx.SDMChange{SubscriptionID: "sdm-1"})
	barrier(e.ue)
}

func TestSDMRefreshUEAMBR(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cm     amfctx.CMState
		atRAN  bool
		ul     uint64
		mods   int
		wantUL uint64
	}{
		{"connected", amfctx.CMConnected, true, 500, 1, 500},
		{"connected, gNB holds none", amfctx.CMConnected, false, 500, 0, 500},
		{"idle", amfctx.CMIdle, false, 500, 0, 500},
		{"equal", amfctx.CMConnected, true, 1000, 0, 1000},
		{"absent keeps stored", amfctx.CMConnected, true, 0, 0, 1000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, udm, s := newRefreshEnv(t, tc.cm)
			e.ue.UEAMBRSentToRAN = tc.atRAN
			udm.sub.AMBRUplink, udm.sub.AMBRDownlink = tc.ul, 2000
			e.change()
			if s.mods != tc.mods || e.ue.SubscribedAMBR.UL != tc.wantUL || udm.gets != 1 {
				t.Fatalf("mods=%d ul=%d gets=%d", s.mods, e.ue.SubscribedAMBR.UL, udm.gets)
			}
		})
	}
}

func TestSDMRefreshCoalesces(t *testing.T) {
	e, udm, s := newRefreshEnv(t, amfctx.CMConnected)
	gate := make(chan struct{})
	e.ue.EnqueueSerial(func() { <-gate })
	coalesced := 0
	for range 10 {
		if e.h.HandleSDMChange(context.Background(), e.ue, amfctx.SDMChange{}) {
			coalesced++
		}
	}
	close(gate)
	barrier(e.ue)
	if coalesced != 9 || udm.gets != 1 || s.mods != 1 {
		t.Fatalf("coalesced=%d gets=%d mods=%d", coalesced, udm.gets, s.mods)
	}
}

func TestSDMRefreshDeferral(t *testing.T) {
	cases := map[string]func(e *udmDeregEnv, s *refreshSender) (undo func()){
		"n2 handover": func(_ *udmDeregEnv, s *refreshSender) func() {
			s.handover = true
			return func() { s.handover = false }
		},
		"n2 release": func(_ *udmDeregEnv, s *refreshSender) func() {
			s.releasng = true
			return func() { s.releasng = false }
		},
		"registration": func(e *udmDeregEnv, _ *refreshSender) func() {
			e.ue.SetRegStage(amfctx.RegStageAcceptSent)
			return func() { e.ue.SetRegStage(amfctx.RegStageNone) }
		},
		"nssaa": func(e *udmDeregEnv, _ *refreshSender) func() {
			e.ue.PendingNSSAA = []amfctx.SNSSAISubscribed{{SST: 1}}
			return func() { e.ue.PendingNSSAA = nil }
		},
	}
	for name, busy := range cases {
		t.Run(name, func(t *testing.T) {
			e, udm, s := newRefreshEnv(t, amfctx.CMConnected)
			undo := busy(e, s)
			e.change()
			if udm.gets != 0 || e.clk.liveOf(SDMRefreshDeferralInterval) != 1 {
				t.Fatalf("not deferred: gets=%d", udm.gets)
			}
			undo()
			fire(e.ue, e.clk.last())
			if udm.gets != 1 || s.mods != 1 {
				t.Fatalf("gets=%d mods=%d", udm.gets, s.mods)
			}
		})
	}
}

func TestSDMRefreshDeferralBoundAndRemovedUE(t *testing.T) {
	e, udm, s := newRefreshEnv(t, amfctx.CMConnected)
	s.handover = true
	e.change()
	for range SDMRefreshMaxDeferrals {
		fire(e.ue, e.clk.last())
	}
	if udm.gets != 0 || e.clk.count() != SDMRefreshMaxDeferrals {
		t.Fatalf("gets=%d timers=%d", udm.gets, e.clk.count())
	}
	e.change() // the flag was cleared: a new notification is accepted
	e.mgr.Remove(context.Background(), e.ue)
	s.handover = false
	fire(e.ue, e.clk.last())
	if udm.gets != 0 {
		t.Fatalf("refresh of a removed UE ran")
	}
}

func TestSDMRefreshRetryKeepsData(t *testing.T) {
	e, udm, s := newRefreshEnv(t, amfctx.CMConnected)
	udm.err = errors.New("udm down")
	e.change()
	for range SDMRefreshAttempts - 1 {
		fire(e.ue, e.clk.last())
	}
	if udm.gets != SDMRefreshAttempts || e.clk.count() != SDMRefreshAttempts-1 {
		t.Fatalf("gets=%d timers=%d", udm.gets, e.clk.count())
	}
	if s.mods != 0 || e.ue.SubscribedAMBR.UL != 1000 || len(e.ue.AllowedNSSAI) != 1 {
		t.Fatal("stored data changed by a failed fetch")
	}
}

func TestSDMRefreshRATRestriction(t *testing.T) {
	t.Run("connected", func(t *testing.T) {
		e, udm, s := newRefreshEnv(t, amfctx.CMConnected)
		udm.sub.RATRestrictions = []string{"NR"}
		e.change()
		if len(s.pdus) != 1 || e.ue.State != amfctx.GMMDeregisteredInitiated || udm.uecmDL != 1 ||
			len(s.smDel) != 1 || s.mods != 0 || !e.ue.DeregByUDM() {
			t.Fatalf("pdus=%d state=%v uecm=%d sm=%d mods=%d", len(s.pdus), e.ue.State, udm.uecmDL, len(s.smDel), s.mods)
		}
		if m := s.ofType(t, e.ue, nas.MsgTypeDeregistrationRequestNW); len(m) != 1 ||
			m[0].body[len(m[0].body)-1] != byte(nas.CauseNoSuitableCellsInTA) {
			t.Fatalf("want one DEREGISTRATION REQUEST with #15, got %+v", m)
		}
	})
	t.Run("idle", func(t *testing.T) {
		e, udm, s := newRefreshEnv(t, amfctx.CMIdle)
		udm.sub.AllowedRATs = &[]string{"EUTRA"}
		e.change()
		if len(s.pdus) != 0 || e.ue.State != amfctx.GMMDeregistered || udm.uecmDL != 1 {
			t.Fatalf("pdus=%d state=%v uecm=%d", len(s.pdus), e.ue.State, udm.uecmDL)
		}
	})
	t.Run("E-UTRA only is stored", func(t *testing.T) {
		e, udm, s := newRefreshEnv(t, amfctx.CMConnected)
		udm.sub.RATRestrictions = []string{"EUTRA"}
		udm.sub.AMBRUplink, udm.sub.AMBRDownlink = 1000, 2000
		e.change()
		if len(s.pdus) != 0 || s.mods != 0 || len(e.ue.AMData.RATRestrictions) != 1 {
			t.Fatalf("unexpected signalling or nothing stored")
		}
	})
}
