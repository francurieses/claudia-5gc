package nasmsg

// config_update_rework_test.go - the configuration update against registration,
// service request, de-registration and N2 release, and its recovery paths,
// driven through HandleNASMessage and HandleSDMChange.
// Ref: TS 24.501 §5.4.4.6, §5.5.1.2.4, §5.5.1.3.4, §5.5.1.3.5; TS 23.502 §4.2.4.2

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// lastOf returns the newest timer scheduled with duration d.
func (c *fakeClock) lastOf(d time.Duration) *fakeTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.timers) - 1; i >= 0; i-- {
		if c.timers[i].d == d {
			return c.timers[i]
		}
	}
	return nil
}

// cucCapture records every downlink PDU; fail breaks the N2 sends.
type cucCapture struct {
	*ucuSender
	fail bool
}

func (s *cucCapture) SendDownlinkNASTransport(ue *amfctx.UEContext, pdu []byte) error {
	if s.fail {
		return errors.New("write failed")
	}
	s.plain++
	return s.recSender.SendDownlinkNASTransport(ue, pdu)
}

func (s *cucCapture) SendDownlinkNASTransportWithAllowedNSSAI(ue *amfctx.UEContext, pdu []byte,
	_ []amfctx.SNSSAISubscribed) error {
	if s.fail {
		return errors.New("write failed")
	}
	s.withAllowed++
	return s.recSender.SendDownlinkNASTransport(ue, pdu)
}

func (s *cucCapture) SendInitialContextSetupRequest(ue *amfctx.UEContext, nasPDU []byte, _ [32]byte,
	_, _ byte, _, _ uint16, _ []ngap.PDUSessionSetupItemCxtReq) error {
	return s.recSender.SendDownlinkNASTransport(ue, nasPDU)
}

// phase3UDM answers the registration-time Get with the refreshed data.
type phase3UDM struct{ *refreshUDM }

func (u phase3UDM) GetAMSubscriptionData(ctx context.Context, supi string) (*procedures.UDMAMSubscription, error) {
	return u.FetchAMDataForUpdate(ctx, supi)
}

type cucEnv struct {
	*udmDeregEnv
	s    *cucCapture
	udm  *refreshUDM
	seen int
}

func newCUCEnv(t *testing.T, cm amfctx.CMState, rel19 bool, subscribed ...amfctx.SNSSAISubscribed) *cucEnv {
	t.Helper()
	e, s := newUCUEnv(t, cm, subscribed...)
	udm := &refreshUDM{sub: procedures.UDMAMSubscription{AllowedNSSAI: subscribed, DefaultNSSAI: subscribed,
		AMBRUplink: 1000, AMBRDownlink: 2000}}
	c := &cucCapture{ucuSender: s}
	reg := procedures.NewRegistrationHandler(e.mgr, &regAudAUSF{}, phase3UDM{udm}, nil, "nf", "001", "01", e.h.logger)
	reg.WithAMDataSpecLiteral(rel19)
	reg.WithNSSAASpecLiteral(rel19)
	e.h = NewHandler(c, reg, e.h.logger)
	e.h.SetTimerSchedulerForTest(e.clk.after)
	e.mgr.AssignGUTI(context.Background(), e.ue)
	return &cucEnv{udmDeregEnv: e, s: c, udm: udm}
}

func (e *cucEnv) uplink(t *testing.T, mt nas.MessageType, body ...byte) {
	t.Helper()
	pdu := buildULSecuredPDU(t, e.ue, mt, body)
	e.ue.EnqueueSerial(func() {
		if err := e.h.HandleNASMessage(context.Background(), e.ue, pdu); err != nil {
			t.Error(err)
		}
	})
	barrier(e.ue)
	barrier(e.ue)
}

// registration sends a REGISTRATION REQUEST (kind 1 initial, 2 mobility).
func (e *cucEnv) registration(t *testing.T, kind byte) {
	t.Helper()
	tmsi := e.ue.GUTI.TMSI
	body := []byte{0x10 | kind, 0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0x02, 0x00, 0x01,
		byte(tmsi >> 24), byte(tmsi >> 16), byte(tmsi >> 8), byte(tmsi), 0x2e, 0x02, 0xe0, 0x60}
	e.uplink(t, nas.MsgTypeRegistrationRequest, body...)
}

func (e *cucEnv) serviceRequest(t *testing.T) {
	t.Helper()
	e.uplink(t, nas.MsgTypeServiceRequest, srBody(nas.ServiceTypeSignalling)...)
}

// next returns the bodies of the messages of type mt sent since the last call.
func (e *cucEnv) next(t *testing.T, mt nas.MessageType) [][]byte {
	t.Helper()
	e.s.recSender.mu.Lock()
	defer e.s.recSender.mu.Unlock()
	var out [][]byte
	for _, pdu := range e.s.pdus[e.seen:] {
		if pdu[1] != byte(nas.SecurityHeaderPlainNAS) {
			pdu = decipherDLPDU(t, e.ue, uint32(pdu[6]), pdu)
		}
		if nas.MessageType(pdu[2]) == mt {
			out = append(out, pdu[3:])
		}
	}
	e.seen = len(e.s.pdus)
	return out
}

func (e *cucEnv) accept(t *testing.T) *nas.RegistrationAccept {
	t.Helper()
	b := e.next(t, nas.MsgTypeRegistrationAccept)
	if len(b) != 1 {
		t.Fatalf("%d REGISTRATION ACCEPT", len(b))
	}
	ra, err := nas.DecodeRegistrationAccept(b[0])
	if err != nil {
		t.Fatal(err)
	}
	return ra
}

func assertCarriesUpdate(t *testing.T, ra *nas.RegistrationAccept) {
	t.Helper()
	if ra.NetworkSlicingIndication == nil || *ra.NetworkSlicingIndication != 1 ||
		ra.ConfiguredNSSAI == nil || len(ra.ConfiguredNSSAI.SNSSAIs) != 1 ||
		ra.AllowedNSSAI == nil || len(ra.AllowedNSSAI.SNSSAIs) != 1 {
		t.Fatalf("NSSAIs missing: nssci=%v configured=%v allowed=%v",
			ra.NetworkSlicingIndication, ra.ConfiguredNSSAI, ra.AllowedNSSAI)
	}
}

func TestMobilityUpdateCarriesConfigUpdate(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cm    amfctx.CMState
		newN2 bool
	}{{"DL NAS Transport, T3555 running", amfctx.CMConnected, false}, {"with ICS", amfctx.CMIdle, true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCUCEnv(t, tc.cm, true, slice1)
			e.change()
			e.ue.SetCMState(amfctx.CMConnected)
			e.ue.NASOnNewN2Connection = tc.newN2
			e.next(t, nas.MsgTypeRegistrationAccept)
			e.registration(t, 2)
			assertCarriesUpdate(t, e.accept(t))
			if e.ue.UCUTimerRunning() {
				t.Fatal("T3555 survived the registration")
			}
			if cu, ok := e.ue.GetConfigUpdate(); !ok || !cu.InAccept {
				t.Fatal("update not pending until COMPLETE")
			}
			fire(e.ue, e.clk.last()) // T3550
			assertCarriesUpdate(t, e.accept(t))
			e.uplink(t, nas.MsgTypeRegistrationComplete)
			if _, ok := e.ue.GetConfigUpdate(); ok {
				t.Fatal("update still pending after COMPLETE")
			}
		})
	}
}

func TestInitialRegistrationKeepsConfigUpdate(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.change()
	e.registration(t, 1)
	if _, ok := e.ue.GetConfigUpdate(); !ok {
		t.Fatal("update dropped by the initial registration request")
	}
	if !slices.Equal(e.s.releaseCauses(), []string{SMReleaseCauseSliceNotAvailable}) {
		t.Fatalf("session on the removed slice not released: %v", e.s.releaseCauses())
	}
	e.next(t, nas.MsgTypeRegistrationAccept)
	e.ue.SetRegStage(amfctx.RegStageSMC)
	e.uplink(t, nas.MsgTypeSecurityModeComplete)
	assertCarriesUpdate(t, e.accept(t))
	e.uplink(t, nas.MsgTypeRegistrationComplete)
	if _, ok := e.ue.GetConfigUpdate(); ok {
		t.Fatal("update still pending after COMPLETE")
	}
}

// After a re-authentication nothing but the COMPLETE releases the sessions.
func TestReauthenticatedUpdateReleasesSessions(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.change()
	e.ue.StopUCUTimer()
	e.ue.SetLastRegRequest([]byte{1}, true)
	e.ue.SetRegStage(amfctx.RegStageSMC)
	e.uplink(t, nas.MsgTypeSecurityModeComplete)
	if len(e.s.n2Release) != 0 {
		t.Fatal("released before COMPLETE")
	}
	e.uplink(t, nas.MsgTypeRegistrationComplete)
	if !slices.Equal(e.s.n2Release, []uint8{2}) {
		t.Fatalf("release=%v", e.s.n2Release)
	}
}

func TestUpdateWithoutSubscriptionRejectsWithRejectedNSSAI(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMIdle, true)
	e.change()
	e.ue.SetCMState(amfctx.CMConnected)
	e.registration(t, 2)
	b := e.next(t, nas.MsgTypeRegistrationReject)
	// cause #62, Rejected NSSAI (IEI 0x69) with both removed slices
	if len(b) != 1 || b[0][0] != 62 || !bytes.Contains(b[0], []byte{0x69, 0x0a}) {
		t.Fatalf("REGISTRATION REJECT %x", b)
	}
}

func TestConfigUpdateSendFailureRetriedByT3555(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.s.fail = true
	e.change()
	if !e.ue.UCUTimerRunning() || e.s.withAllowed != 0 {
		t.Fatal("T3555 not armed after a send failure")
	}
	e.uplink(t, nas.MsgTypeConfigurationUpdateComplete) // cannot answer an unsent command
	if !e.ue.UCUTimerRunning() {
		t.Fatal("unsent command acknowledged")
	}
	fire(e.ue, e.clk.last()) // still failing
	e.s.fail = false
	fire(e.ue, e.clk.last())
	if e.s.withAllowed != 1 || !e.ue.UCUTimerRunning() {
		t.Fatalf("not redelivered: %d", e.s.withAllowed)
	}
	e.uplink(t, nas.MsgTypeConfigurationUpdateComplete)
	if _, ok := e.ue.GetConfigUpdate(); ok || !slices.Equal(e.s.n2Release, []uint8{2}) {
		t.Fatalf("not completed: %v", e.s.n2Release)
	}
}

func TestT3555FifthExpiryWithoutAllowedSliceReleasesAN(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice3)
	e.change()
	for range ConfigUpdateMaxRetransmissions + 1 {
		fire(e.ue, e.clk.lastOf(e.h.reg.NASTimers().T3555()))
	}
	cu, ok := e.ue.GetConfigUpdate()
	if !ok || !cu.AwaitRegistration || !cu.CommandPending || e.ue.UCUTimerRunning() ||
		!slices.Equal(e.s.ctxRelease, []int64{ngapCauseNasNormalRelease}) {
		t.Fatalf("cu=%+v release=%v", cu, e.s.ctxRelease)
	}
}

// A UE that comes back with a SERVICE REQUEST instead of a registration gets the
// command again, once, after the SERVICE ACCEPT.
func TestT3555AbandonedCommandRedeliveredOnServiceRequest(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice3)
	e.change()
	for range ConfigUpdateMaxRetransmissions + 1 {
		fire(e.ue, e.clk.lastOf(e.h.reg.NASTimers().T3555()))
	}
	e.next(t, nas.MsgTypeConfigurationUpdateCommand)
	if e.ue.UCUTimerRunning() {
		t.Fatal("command restarted while the UE stays connected")
	}
	e.ue.SetCMState(amfctx.CMIdle)
	e.ue.EnqueueSerial(e.ue.TakeN2ReleasedHook())
	barrier(e.ue)
	e.ue.SetCMState(amfctx.CMConnected)
	e.serviceRequest(t)
	e.s.recSender.mu.Lock()
	var types []nas.MessageType
	for i := e.seen; i < len(e.s.pdus); i++ {
		pdu := e.s.pdus[i]
		types = append(types, nas.MessageType(decipherDLPDU(t, e.ue, uint32(pdu[6]), pdu)[2]))
	}
	e.s.recSender.mu.Unlock()
	if !slices.Equal(types, []nas.MessageType{nas.MsgTypeServiceAccept, nas.MsgTypeConfigurationUpdateCommand}) {
		t.Fatalf("sent %v", types)
	}
	// registration requested, no Allowed NSSAI
	if b := e.next(t, nas.MsgTypeConfigurationUpdateCommand); len(b) != 1 ||
		hex.EncodeToString(b[0]) != "d39131050401000003" || !e.ue.UCUTimerRunning() {
		t.Fatalf("command %x", b)
	}
}

func TestT3555Collisions(t *testing.T) {
	t.Run("de-registration", func(t *testing.T) {
		e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
		e.change()
		e.uplink(t, nas.MsgTypeDeregistrationRequestUE, 0x09, 0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0x02, 0x00, 0x01,
			0x00, 0x00, 0x00, 0x01)
		if e.ue.UCUTimerRunning() || e.ue.ConfigUpdate != nil {
			t.Fatal("update survived the de-registration")
		}
	})
	t.Run("service request", func(t *testing.T) {
		e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
		e.change()
		e.serviceRequest(t)
		if !e.ue.UCUTimerRunning() || e.s.withAllowed != 1 {
			t.Fatalf("command duplicated or dropped: %d", e.s.withAllowed)
		}
	})
	t.Run("N2 release then redelivery", func(t *testing.T) {
		e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
		e.change()
		e.ue.SetCMState(amfctx.CMIdle)
		e.ue.EnqueueSerial(e.ue.TakeN2ReleasedHook())
		barrier(e.ue)
		if cu, ok := e.ue.GetConfigUpdate(); e.ue.UCUTimerRunning() || !ok || !cu.CommandPending {
			t.Fatal("not aborted and kept pending")
		}
		e.serviceRequest(t)
		if e.s.withAllowed != 2 || !e.ue.UCUTimerRunning() {
			t.Fatalf("not redelivered: %d", e.s.withAllowed)
		}
	})
}

func TestSecondChangeDeliveredAfterFirstComplete(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.change()
	e.udm.sub.AllowedNSSAI = []amfctx.SNSSAISubscribed{slice1, slice3}
	e.udm.sub.DefaultNSSAI = e.udm.sub.AllowedNSSAI
	e.change()
	deferred := e.clk.lastOf(SDMRefreshDeferralInterval)
	e.uplink(t, nas.MsgTypeConfigurationUpdateComplete)
	fire(e.ue, deferred)
	if e.s.withAllowed != 2 || !e.ue.UCUTimerRunning() {
		t.Fatalf("second command not sent: %d", e.s.withAllowed)
	}
}

func TestSDMRefreshStaleRetriedOnce(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.udm.err = errors.New("udm down")
	e.change()
	for range SDMRefreshAttempts - 1 {
		fire(e.ue, e.clk.last())
	}
	if !e.ue.AMDataStale() || e.udm.gets != SDMRefreshAttempts {
		t.Fatalf("stale=%v gets=%d", e.ue.AMDataStale(), e.udm.gets)
	}
	timers := e.clk.count()
	barrier(e.ue)
	if e.clk.count() != timers {
		t.Fatal("refresh loops while the UDM is down")
	}
	e.udm.err = nil
	e.ue.SetCMState(amfctx.CMIdle)
	e.serviceRequest(t)
	barrier(e.ue)
	if e.ue.TakePendingICS() != amfctx.ICSNone { // the refresh waits for the ICS
		fire(e.ue, e.clk.lastOf(SDMRefreshDeferralInterval))
	}
	if e.ue.AMDataStale() || e.udm.gets != SDMRefreshAttempts+1 {
		t.Fatalf("stale=%v gets=%d", e.ue.AMDataStale(), e.udm.gets)
	}
}

func TestSDMDeferralLimit(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.ue.SetRegStage(amfctx.RegStageAcceptSent)
	count := func() float64 {
		return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "FAILURE"))
	}
	before := count()
	e.change()
	for range SDMRefreshMaxDeferrals {
		fire(e.ue, e.clk.last())
	}
	if count() != before+1 || !e.ue.AMDataStale() || !e.ue.MarkSDMRefreshPending() {
		t.Fatalf("failures=%v stale=%v", count()-before, e.ue.AMDataStale())
	}
}

// gatedUDM runs during() inside the Get, i.e. between the two deferral checks.
type gatedUDM struct {
	*refreshUDM
	during func()
}

func (u gatedUDM) FetchAMDataForUpdate(ctx context.Context, supi string) (*procedures.UDMAMSubscription, error) {
	u.during()
	return u.refreshUDM.FetchAMDataForUpdate(ctx, supi)
}

func TestSDMStateChangeDuringGet(t *testing.T) {
	for _, removed := range []bool{false, true} {
		e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
		during := func() { e.ue.SetRegStage(amfctx.RegStageAcceptSent) }
		if removed {
			during = func() { e.mgr.Remove(context.Background(), e.ue) }
		}
		reg := procedures.NewRegistrationHandler(e.mgr, nil, gatedUDM{e.udm, during}, nil, "nf", "001", "01", e.h.logger)
		reg.WithAMDataSpecLiteral(true)
		e.h = NewHandler(e.s, reg, e.h.logger)
		e.h.SetTimerSchedulerForTest(e.clk.after)
		e.change()
		if len(e.ue.AllowedNSSAI) != 2 {
			t.Fatalf("removed=%v: applied despite the state change", removed)
		}
		if deferred := e.clk.liveOf(SDMRefreshDeferralInterval); deferred != map[bool]int{false: 1, true: 0}[removed] {
			t.Fatalf("removed=%v: deferred=%d", removed, deferred)
		}
	}
}

func TestDropPendingReleasesForgetsSliceCause(t *testing.T) {
	e := newCUCEnv(t, amfctx.CMConnected, true, slice1)
	e.change()
	e.uplink(t, nas.MsgTypeConfigurationUpdateComplete)
	key := pendingReleaseKey(e.ue.AMFUENGAPId, 2)
	if _, ok := e.h.releaseSBICause.Load(key); !ok {
		t.Fatal("no slice cause stored")
	}
	e.h.dropPendingReleases(e.ue, []uint8{2})
	if _, ok := e.h.releaseSBICause.Load(key); ok {
		t.Fatal("slice cause kept")
	}
}

// rel17 has no subscription-driven update: the Accept of a mobility update stays
// byte-identical whatever the UDM now holds. The 5G-TMSI is masked.
func TestRegistrationUpdateAcceptRel17Golden(t *testing.T) {
	encode := func(change bool) []byte {
		e := newCUCEnv(t, amfctx.CMConnected, false, slice1)
		if !change {
			e.udm.sub.AllowedNSSAI = []amfctx.SNSSAISubscribed{slice1, slice2}
		}
		e.registration(t, 2)
		b := e.next(t, nas.MsgTypeRegistrationAccept)
		if len(b) != 1 {
			t.Fatalf("%d REGISTRATION ACCEPT", len(b))
		}
		tmsi := e.ue.GUTI.TMSI
		return bytes.Replace(b[0], []byte{byte(tmsi >> 24), byte(tmsi >> 16), byte(tmsi >> 8), byte(tmsi)},
			[]byte{0, 0, 0, 0}, 1)
	}
	got := encode(true)
	if !bytes.Equal(got, encode(false)) || hex.EncodeToString(got) != goldenRel17UpdateAccept {
		t.Fatalf("rel17 Accept %x", got)
	}
}

const goldenRel17UpdateAccept = "010177000bf200f1100000000000000054070000f110000000150a0401000001040100000221020100"

// registrationRequesting sends a mobility update with a Requested NSSAI (SST 1,
// the given SD).
func (e *cucEnv) registrationRequesting(t *testing.T, sd byte) {
	t.Helper()
	tmsi := e.ue.GUTI.TMSI
	e.uplink(t, nas.MsgTypeRegistrationRequest, 0x12, 0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0x02, 0x00, 0x01,
		byte(tmsi>>24), byte(tmsi>>16), byte(tmsi>>8), byte(tmsi), 0x2e, 0x02, 0xe0, 0x60,
		0x2f, 0x05, 0x04, 0x01, 0x00, 0x00, sd)
}

// A registration update that leaves no Allowed NSSAI answers with a Pending
// NSSAI (NSSAA-capable UE) or REJECT #62, never with neither.
func TestUpdateWithoutAllowedNSSAI(t *testing.T) {
	nssaa := func(s amfctx.SNSSAISubscribed) amfctx.SNSSAISubscribed {
		s.SubjectToNSSAA = true
		return s
	}
	for _, tc := range []struct {
		name       string
		subscribed amfctx.SNSSAISubscribed
		noDefault  bool
		capable    bool
		requested  byte   // SD, 0: no Requested NSSAI
		pending    string // Pending NSSAI value of the ACCEPT, hex
		rejected   string // Rejected NSSAI IE of the REJECT, hex
	}{
		{name: "default subject to NSSAA", subscribed: nssaa(slice3), capable: true, pending: "0401000003"},
		{name: "requested not subscribed, default subject to NSSAA", subscribed: nssaa(slice3),
			capable: true, requested: 1, pending: "0401000003"},
		{name: "allowed slice now subject to NSSAA", subscribed: nssaa(slice1), capable: true, pending: "0401000001"},
		{name: "no NSSAA support", subscribed: nssaa(slice3), requested: 1, rejected: "69054001000001"},
		{name: "no NSSAA support, nothing requested", subscribed: nssaa(slice3),
			rejected: "690a40010000014001000002"},
		{name: "no usable default", subscribed: slice3, noDefault: true, capable: true,
			requested: 1, rejected: "69054001000001"},
		{name: "no usable default, nothing requested", subscribed: slice3, noDefault: true, capable: true,
			rejected: "690a40010000014001000002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCUCEnv(t, amfctx.CMIdle, true, tc.subscribed)
			e.h.reg.WithNSSAA(&nssaaScript{})
			e.ue.Capability5GMM = &nas.FiveGMMCapability{NSSAA: tc.capable}
			if tc.noDefault {
				e.udm.sub.DefaultNSSAI = nil
			}
			e.change()
			e.ue.SetCMState(amfctx.CMConnected)
			if tc.requested != 0 {
				e.registrationRequesting(t, tc.requested)
			} else {
				e.registration(t, 2)
			}
			if tc.rejected != "" {
				b := e.next(t, nas.MsgTypeRegistrationReject)
				if len(b) != 1 || hex.EncodeToString(b[0]) != "3e"+tc.rejected {
					t.Fatalf("REGISTRATION REJECT %x", b)
				}
				return
			}
			ra := e.accept(t)
			if ra.AllowedNSSAI != nil || ra.PendingNSSAI == nil || ra.RegistrationResult&0x10 == 0 {
				t.Fatalf("result=%#x allowed=%v pending=%v", ra.RegistrationResult, ra.AllowedNSSAI, ra.PendingNSSAI)
			}
			want, _ := hex.DecodeString(tc.pending)
			if got, _ := nas.DecodeNSSAI(want); !slices.Equal(ra.PendingNSSAI.SNSSAIs, got.SNSSAIs) {
				t.Fatalf("pending=%v", ra.PendingNSSAI)
			}
			if len(e.next(t, nas.MsgTypeNetworkSliceSpecificAuthCommand)) != 0 {
				t.Fatal("NSSAA before REGISTRATION COMPLETE")
			}
			e.uplink(t, nas.MsgTypeRegistrationComplete)
			if b := e.next(t, nas.MsgTypeNetworkSliceSpecificAuthCommand); len(b) != 1 {
				t.Fatalf("%d NSSAA COMMAND", len(b))
			}
		})
	}
}

// The ACCEPT after a re-authentication with a pending update runs the initial
// selection: Pending NSSAI, or REJECT #62, never neither.
func TestReauthenticatedUpdateWithoutAllowedNSSAI(t *testing.T) {
	for _, capable := range []bool{true, false} {
		t.Run(fmt.Sprintf("NSSAA support %v", capable), func(t *testing.T) {
			s3 := slice3
			s3.SubjectToNSSAA = true
			e := newCUCEnv(t, amfctx.CMConnected, true, s3)
			e.h.reg.WithNSSAA(&nssaaScript{})
			e.ue.Capability5GMM = &nas.FiveGMMCapability{NSSAA: capable}
			e.change()
			e.ue.StopUCUTimer()
			e.ue.SetLastRegRequest([]byte{1}, true)
			e.ue.SetRegStage(amfctx.RegStageSMC)
			e.next(t, nas.MsgTypeRegistrationAccept)
			e.uplink(t, nas.MsgTypeSecurityModeComplete)
			if !capable {
				if b := e.next(t, nas.MsgTypeRegistrationReject); len(b) != 1 || b[0][0] != 62 {
					t.Fatalf("REGISTRATION REJECT %x", b)
				}
				return
			}
			ra := e.accept(t)
			if ra.AllowedNSSAI != nil || ra.PendingNSSAI == nil || ra.RegistrationResult&0x10 == 0 {
				t.Fatalf("result=%#x allowed=%v pending=%v", ra.RegistrationResult, ra.AllowedNSSAI, ra.PendingNSSAI)
			}
		})
	}
}
