package nasmsg

// config_update_test.go - subscribed NSSAI change: cases a to d, T3555, release
// of the sessions on removed slices and the CM-IDLE delivery.
// Ref: TS 23.502 §4.2.4.2; TS 24.501 §5.4.4

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"sync"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

type ucuSender struct {
	refreshSender
	withAllowed int
	plain       int
	n2Release   []uint8
	// causesMu guards causes: every T3592 guard goroutine releases through
	// ReleaseSMContext on its own.
	causesMu   sync.Mutex
	causes     []string
	ctxRelease []int64
}

func (s *ucuSender) SendDownlinkNASTransport(*amfctx.UEContext, []byte) error {
	s.plain++
	return nil
}

func (s *ucuSender) SendDownlinkNASTransportWithAllowedNSSAI(*amfctx.UEContext, []byte, []amfctx.SNSSAISubscribed) error {
	s.withAllowed++
	return nil
}

func (s *ucuSender) SendPDUSessionResourceReleaseCommand(_ *amfctx.UEContext, psi uint8, _ []byte) error {
	s.n2Release = append(s.n2Release, psi)
	return nil
}

func (s *ucuSender) ReleaseSMContext(_ context.Context, _ string, d SMContextReleaseData) error {
	s.causesMu.Lock()
	defer s.causesMu.Unlock()
	s.causes = append(s.causes, d.Cause)
	return nil
}

// releaseCauses returns a copy of the SM context release causes seen so far.
func (s *ucuSender) releaseCauses() []string {
	s.causesMu.Lock()
	defer s.causesMu.Unlock()
	return slices.Clone(s.causes)
}

func (s *ucuSender) SendUEContextReleaseCommandForUE(_ *amfctx.UEContext, _ int, cause int64) error {
	s.ctxRelease = append(s.ctxRelease, cause)
	return nil
}

var (
	slice1 = amfctx.SNSSAISubscribed{SST: 1, SD: "000001"}
	slice2 = amfctx.SNSSAISubscribed{SST: 1, SD: "000002"}
	slice3 = amfctx.SNSSAISubscribed{SST: 1, SD: "000003"}
)

func newUCUEnv(t *testing.T, cm amfctx.CMState, subscribed ...amfctx.SNSSAISubscribed) (*udmDeregEnv, *ucuSender) {
	t.Helper()
	e, udm, _ := newRefreshEnv(t, cm)
	s := &ucuSender{}
	reg := procedures.NewRegistrationHandler(e.mgr, nil, udm, nil, "test-amf", "001", "01", e.h.logger)
	reg.WithAMDataSpecLiteral(true)
	reg.WithNSSAASpecLiteral(true)
	e.h = NewHandler(s, reg, e.h.logger)
	e.h.SetTimerSchedulerForTest(e.clk.after)
	old := []amfctx.SNSSAISubscribed{slice1, slice2}
	e.ue.AllowedNSSAI, e.ue.SubscribedNSSAI, e.ue.DefaultNSSAI = old, old, old
	e.ue.PDUSessions = map[uint8]*amfctx.PDUSession{
		1: {PDUSessionID: 1, SMFInstanceID: "ref-1", SNSSAI: slice1},
		2: {PDUSessionID: 2, SMFInstanceID: "ref-2", SNSSAI: slice2},
	}
	udm.sub = procedures.UDMAMSubscription{AllowedNSSAI: subscribed, DefaultNSSAI: subscribed,
		AMBRUplink: 1000, AMBRDownlink: 2000}
	return e, s
}

func (e *udmDeregEnv) complete(t *testing.T) {
	t.Helper()
	e.ue.EnqueueSerial(func() { _ = e.h.handleConfigurationUpdateComplete(context.Background(), e.ue) })
	barrier(e.ue)
	barrier(e.ue)
}

// The NSSAI follow-up octets of TS 24.501 Table 8.2.19.1.1 (design §6.2).
func TestConfigUpdateCommandGolden(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed []amfctx.SNSSAISubscribed
		want    string
	}{
		{"a/b", []amfctx.SNSSAISubscribed{slice1}, "d115050401000001913105" + "0401000001"},
		{"c", nil, "d39131050401000001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newUCUEnv(t, amfctx.CMConnected)
			e.ue.AllowedNSSAI, e.ue.SubscribedNSSAI = tc.allowed, []amfctx.SNSSAISubscribed{slice1}
			cmd, _ := e.h.reg.SubscriptionConfigUpdate(e.ue)
			got, err := nas.EncodeConfigurationUpdateCommand(cmd)
			want, _ := hex.DecodeString(tc.want)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("got %x want %x (%v)", got, want, err)
			}
		})
	}
}

func TestSubscribedNSSAIChange(t *testing.T) {
	const slice = SMReleaseCauseSliceNotAvailable
	t.Run("a: added slice", func(t *testing.T) {
		e, s := newUCUEnv(t, amfctx.CMConnected, slice1, slice2, slice3)
		e.change()
		if s.withAllowed != 1 || !e.ue.UCUTimerRunning() || len(e.ue.AllowedNSSAI) != 2 {
			t.Fatalf("withAllowed=%d allowed=%v", s.withAllowed, e.ue.AllowedNSSAI)
		}
		e.complete(t)
		if e.ue.UCUTimerRunning() || e.ue.ConfigUpdate != nil || len(s.n2Release)+len(s.ctxRelease) != 0 {
			t.Fatalf("follow-up after a: %v %v", s.n2Release, s.ctxRelease)
		}
	})
	t.Run("b: release only after COMPLETE", func(t *testing.T) {
		e, s := newUCUEnv(t, amfctx.CMConnected, slice1)
		e.change()
		if s.withAllowed != 1 || len(s.n2Release) != 0 || len(e.ue.AllowedNSSAI) != 1 {
			t.Fatalf("before COMPLETE: %d %v", s.withAllowed, s.n2Release)
		}
		e.complete(t)
		if !slices.Equal(s.n2Release, []uint8{2}) || len(s.releaseCauses()) != 0 {
			t.Fatalf("release command: %v %v", s.n2Release, s.releaseCauses())
		}
		e.h.completeNetworkPDUSessionRelease(context.Background(), e.ue, 2, "RELEASE_COMPLETE")
		if !slices.Equal(s.releaseCauses(), []string{slice}) || len(e.ue.PDUSessions) != 1 {
			t.Fatalf("causes=%v sessions=%d", s.releaseCauses(), len(e.ue.PDUSessions))
		}
	})
	t.Run("c: AN release then SM release", func(t *testing.T) {
		e, s := newUCUEnv(t, amfctx.CMConnected, slice3)
		e.change()
		if s.withAllowed != 0 || s.plain != 1 || len(e.ue.AllowedNSSAI) != 0 {
			t.Fatalf("command: %d %d %v", s.withAllowed, s.plain, e.ue.AllowedNSSAI)
		}
		e.complete(t)
		if !slices.Equal(s.ctxRelease, []int64{ngapCauseNasNormalRelease}) || len(s.releaseCauses()) != 0 {
			t.Fatalf("release: %v %v", s.ctxRelease, s.releaseCauses())
		}
		e.ue.SetCMState(amfctx.CMIdle)
		e.ue.EnqueueSerial(e.ue.TakeN2ReleasedHook())
		barrier(e.ue)
		if !slices.Equal(s.releaseCauses(), []string{slice, slice}) || len(e.ue.PDUSessions) != 0 {
			t.Fatalf("causes=%v", s.releaseCauses())
		}
		if cu, ok := e.ue.GetConfigUpdate(); !ok || !cu.AwaitRegistration || cu.CommandPending {
			t.Fatalf("registration not awaited: %+v", cu)
		}
	})
	t.Run("d: de-registration", func(t *testing.T) {
		e, s := newUCUEnv(t, amfctx.CMConnected)
		e.change()
		if e.ue.State != amfctx.GMMDeregisteredInitiated || s.plain != 1 || e.ue.UCUTimerRunning() {
			t.Fatalf("state=%v plain=%d", e.ue.State, s.plain)
		}
		if !slices.Equal(s.releaseCauses(), []string{slice, slice}) {
			t.Fatalf("causes=%v", s.releaseCauses())
		}
	})
}

func TestT3555RetransmitsAndAborts(t *testing.T) {
	e, s := newUCUEnv(t, amfctx.CMConnected, slice1)
	e.change()
	count := e.ue.SecurityCtx.DownlinkCount
	for i := 1; i <= ConfigUpdateMaxRetransmissions; i++ {
		fire(e.ue, e.clk.last())
		if s.withAllowed != i+1 || e.ue.SecurityCtx.DownlinkCount != count+uint32(i) {
			t.Fatalf("expiry %d: sent=%d", i, s.withAllowed)
		}
	}
	fire(e.ue, e.clk.last())
	if s.withAllowed != 5 || e.ue.UCUTimerRunning() || !slices.Equal(s.n2Release, []uint8{2}) {
		t.Fatalf("abort: sent=%d release=%v", s.withAllowed, s.n2Release)
	}
	if cu, ok := e.ue.GetConfigUpdate(); !ok || !cu.CommandPending {
		t.Fatal("the update must stay pending")
	}
}

func TestConfigUpdateSecondChangeDeferredAndOtherComplete(t *testing.T) {
	e, s := newUCUEnv(t, amfctx.CMConnected, slice1)
	e.ue.NoteOtherCUCAck()
	e.change()
	e.complete(t) // answers the other command
	if !e.ue.UCUTimerRunning() {
		t.Fatal("the COMPLETE of another command ended T3555")
	}
	e.change()
	if s.withAllowed != 1 || e.h.sdmDeferralReason(e.ue) != "configuration_update" {
		t.Fatalf("second change not deferred: %d", s.withAllowed)
	}
}

func TestConfigUpdateIdle(t *testing.T) {
	e, s := newUCUEnv(t, amfctx.CMIdle, slice1)
	e.change()
	if s.plain+s.withAllowed != 0 || len(s.releaseCauses()) != 0 || len(e.ue.AllowedNSSAI) != 1 {
		t.Fatalf("idle: signalling sent or not stored: %v", e.ue.AllowedNSSAI)
	}
	if got := e.ue.SessionsOnRemovedSlices(); !slices.Equal(got, []uint8{2}) {
		t.Fatalf("sessions on removed slices: %v", got)
	}
	e.ue.SetCMState(amfctx.CMConnected)
	e.h.queueConfigUpdate(context.Background(), e.ue)
	barrier(e.ue)
	if s.withAllowed != 1 {
		t.Fatalf("command not delivered: %d", s.withAllowed)
	}
	e.complete(t)
	barrier(e.ue)
	// NAS only: no NG-RAN resources existed for the session.
	if len(s.n2Release) != 0 || s.plain != 1 {
		t.Fatalf("n2=%v plain=%d", s.n2Release, s.plain)
	}
	e.h.completeNetworkPDUSessionRelease(context.Background(), e.ue, 2, "RELEASE_COMPLETE")
	if !slices.Equal(s.releaseCauses(), []string{SMReleaseCauseSliceNotAvailable}) {
		t.Fatalf("causes=%v", s.releaseCauses())
	}
}

// The ACCEPT is untouched without a pending update and carries the NSSAIs with one.
func TestConfigUpdateInRegistrationAccept(t *testing.T) {
	e, _ := newUCUEnv(t, amfctx.CMIdle, slice1)
	plain := func() []byte {
		b, err := nas.EncodeRegistrationAccept(&nas.RegistrationAccept{RegistrationResult: 1})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ra := &nas.RegistrationAccept{RegistrationResult: 1}
	e.h.reg.ApplyConfigUpdateToAccept(e.ue, ra)
	if got, _ := nas.EncodeRegistrationAccept(ra); !bytes.Equal(got, plain()) {
		t.Fatalf("Accept changed without a pending update: %x", got)
	}
	e.change()
	e.h.reg.ApplyConfigUpdateToAccept(e.ue, ra)
	got, err := nas.EncodeRegistrationAccept(ra)
	want := append(plain(), 0x31, 0x05, 0x04, 0x01, 0x00, 0x00, 0x01, 0x91)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %x want %x", got, want)
	}
	dec, err := nas.DecodeRegistrationAccept(got)
	if err != nil || dec.NetworkSlicingIndication == nil || *dec.NetworkSlicingIndication != 1 {
		t.Fatalf("NSSCI not decoded: %+v %v", dec, err)
	}
	if cu, _ := e.ue.GetConfigUpdate(); !cu.InAccept {
		t.Fatal("not marked as carried by the Accept")
	}
}
