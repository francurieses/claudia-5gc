//go:build functional

// overload_control_steps_test.go — in-process godog steps for overload_control.feature
// (AMF-039: NGAP OVERLOAD START / STOP and NAS congestion back-off).
//
// The AMF is real end to end: ngap.Server (APER dispatch), nasmsg.Handler,
// procedures.RegistrationHandler and overload.Controller on a fake clock. The NGAP
// server is also the NAS sender, so every downlink PDU is read back from the fake
// gNB transports and decoded. AUSF and UDM are httptest servers behind HTTP fakes
// of the client interfaces (the production clients live in package main), so
// requests and connection attempts are both observable. The world has its own
// scenario initializer: several step texts differ in meaning from the shared ones.
//
// Ref: TS 38.413 §8.7.7, §8.7.8; TS 24.501 §5.3.9; docs/procedures/OverloadControl.md.
package features_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/free5gc/aper"
	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nea"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nia"
	"github.com/francurieses/claudia-5gc/shared/nas"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

const (
	ocSUPI    = "imsi-001010000000001"
	ocTimeout = 10 * time.Second

	ocStart = "OverloadStart"
	ocStop  = "OverloadStop"
)

// TestOverloadControlFeatures runs the AMF-039 feature strictly: an undefined or
// pending step fails the run.
func TestOverloadControlFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initOverloadControlSteps,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"overload_control.feature"},
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("overload_control.feature failed")
	}
}

var ocCauses = map[string]aper.Enumerated{
	"emergency":          ngapType.RRCEstablishmentCausePresentEmergency,
	"highPriorityAccess": ngapType.RRCEstablishmentCausePresentHighPriorityAccess,
	"mt-Access":          ngapType.RRCEstablishmentCausePresentMtAccess,
	"mo-Signalling":      ngapType.RRCEstablishmentCausePresentMoSignalling,
	"mps-PriorityAccess": ngapType.RRCEstablishmentCausePresentMpsPriorityAccess,
	"mcs-PriorityAccess": ngapType.RRCEstablishmentCausePresentMcsPriorityAccess,
	"notAvailable":       ngapType.RRCEstablishmentCausePresentNotAvailable,
	"mo-ExceptionData":   ngapType.RRCEstablishmentCausePresentMoExceptionData,
}

// ---- AUSF / UDM over httptest -------------------------------------------------

type ocPeer struct {
	srv             *httptest.Server
	client          *http.Client
	requests, dials atomic.Int64
}

func newOCPeer() *ocPeer {
	p := &ocPeer{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		p.requests.Add(1)
		rw.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(rw).Encode(map[string]string{})
	}))
	p.client = &http.Client{Timeout: ocTimeout, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			p.dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	return p
}

func (p *ocPeer) call(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.srv.URL+path, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("peer unreachable: %w", err)
	}
	return resp.Body.Close()
}

type ocAUSF struct{ *ocPeer }

func (a ocAUSF) InitiateAuth(ctx context.Context, _, _ string) (*procedures.AUSFInitResponse, error) {
	if err := a.call(ctx, "/nausf-auth/v1/ue-authentications"); err != nil {
		return nil, err
	}
	return &procedures.AUSFInitResponse{AuthCtxID: "auth-1", SUPI: ocSUPI}, nil
}
func (a ocAUSF) ResyncAuth(ctx context.Context, s, n string, _ [16]byte, _ []byte) (*procedures.AUSFInitResponse, error) {
	return a.InitiateAuth(ctx, s, n)
}
func (a ocAUSF) ConfirmAuth(context.Context, string, string) (*procedures.AUSFConfirmResponse, error) {
	return nil, errors.New("ocAUSF: confirm not used")
}

type ocUDM struct{ *ocPeer }

func (u ocUDM) RegisterAMF(ctx context.Context, _, _, _ string) error {
	return u.call(ctx, "/nudm-uecm/v1/registrations")
}
func (u ocUDM) GetAMSubscriptionData(ctx context.Context, _ string) (*procedures.UDMAMSubscription, error) {
	if err := u.call(ctx, "/nudm-sdm/v2/am-data"); err != nil {
		return nil, err
	}
	s := []amfctx.SNSSAISubscribed{{SST: 1}}
	return &procedures.UDMAMSubscription{AllowedNSSAI: s, DefaultNSSAI: s}, nil
}
func (u ocUDM) DeregisterUECM(ctx context.Context, _ string) error {
	return u.call(ctx, "/nudm-uecm/v1/deregistrations")
}

// ---- world --------------------------------------------------------------------

type ocWrite struct {
	raw  []byte
	ppid uint32
}

type ocGNB struct {
	name    string
	g       *amfngap.GNBContext
	id      uint32
	written []ocWrite // guarded by ocWorld.mu
	setupAt int       // index of the first write after the repeated NG SETUP REQUEST
}

type ocHandled struct {
	ue  *amfctx.UEContext
	err error
}

// ocNAS is the real NAS handler plus a completion signal per message.
type ocNAS struct {
	h    *nasmsg.Handler
	done chan ocHandled
}

func (n *ocNAS) HandleNASMessage(ctx context.Context, ue *amfctx.UEContext, pdu []byte) error {
	err := n.h.HandleNASMessage(ctx, ue, pdu)
	n.done <- ocHandled{ue, err}
	return err
}

type ocWorld struct {
	now  time.Time
	cfg  overload.Config
	mgr  *amfctx.Manager
	srv  *amfngap.Server
	nas  *ocNAS
	ausf *ocPeer
	udm  *ocPeer

	mu    sync.Mutex
	gnbs  map[string]*ocGNB
	loads int64 // RAN UE NGAP IDs of the background load

	// Latest exchange of the UE under test.
	ue      *amfctx.UEContext
	gnb     *ocGNB
	ranID   int64
	from    int // index of the first write of the exchange
	lastErr error
	keys    amfctx.SecurityContext // context of the pre-registered UE
}

func ocInt(v int) *int { return &v }

func (w *ocWorld) reset() {
	*w = ocWorld{
		now: time.Unix(1_000_000, 0), gnbs: map[string]*ocGNB{}, loads: 100000,
		ausf: newOCPeer(), udm: newOCPeer(),
	}
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	w.mgr = amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01", AMFRegionID: 2, AMFSetID: 1, AMFID: 1}, nil, nil, lg)
	w.srv = amfngap.NewServer("127.0.0.1:0", w.mgr, nil, amfngap.AMFConfig{
		Name: "5GC-AMF", MCC: "001", MNC: "01", RegionID: 2, SetID: 1, AMFID: 1,
		SNSSAIs: []amfctx.SNSSAISubscribed{{SST: 1}}, ServedTACs: []uint32{1},
	}, lg)
	reg := procedures.NewRegistrationHandler(w.mgr, ocAUSF{w.ausf}, ocUDM{w.udm}, nil, "nf", "001", "01", lg)
	reg.WithServedTACs([]uint32{1})
	h := nasmsg.NewHandler(w.srv, reg, lg)
	h.SetUEReachableHandler(w.srv.StopUETimers)
	w.nas = &ocNAS{h: h, done: make(chan ocHandled, 1)}
	w.srv.SetNASHandler(w.nas)
}

func (w *ocWorld) close() {
	if w.ausf != nil {
		w.ausf.srv.Close()
		w.udm.srv.Close()
	}
}

// install builds the controller from the current configuration and wires it into
// both layers, as cmd/amf does. Only used before any INITIAL UE MESSAGE.
func (w *ocWorld) install() error {
	c, err := overload.New(w.cfg,
		overload.WithClock(func() time.Time { return w.now }),
		overload.WithRandom(func(n int) int { return n - 1 }))
	if err != nil {
		return err
	}
	if (c == nil) != (w.cfg.StartThreshold == 0) {
		return fmt.Errorf("controller present = %v for start_threshold %d", c != nil, w.cfg.StartThreshold)
	}
	w.srv.WithOverloadControl(c)
	w.nas.h.WithOverloadControl(c)
	return nil
}

func (w *ocWorld) reconcile() { w.srv.ReconcileOverloadForTest(context.Background()) }

// ---- gNBs -----------------------------------------------------------------------

func (w *ocWorld) connect(name string) *ocGNB {
	n := len(w.gnbs) + 1
	o := &ocGNB{name: name, id: uint32(n)}
	o.g = &amfngap.GNBContext{
		Name: name, RANNode: amfngap.NewGlobalGNBForTest("001", "01", o.id, 32),
		UEs: map[int64]*amfctx.UEContext{}, IdleUEs: map[int64]*amfctx.UEContext{},
	}
	addr := fmt.Sprintf("172.30.7.%d:38412", n)
	o.g.SetTransportForTest(addr, func(b []byte, info *sctp.SndRcvInfo) (int, error) {
		var ppid uint32
		if info != nil {
			ppid = info.PPID
		}
		w.mu.Lock()
		o.written = append(o.written, ocWrite{append([]byte(nil), b...), ppid})
		w.mu.Unlock()
		return len(b), nil
	})
	w.srv.AddGNBForTest(addr, o.g)
	w.gnbs[name] = o
	return o
}

func (w *ocWorld) gnbByName(name string) (*ocGNB, error) {
	if o := w.gnbs[name]; o != nil {
		return o, nil
	}
	return nil, fmt.Errorf("unknown gNB %q", name)
}

func (w *ocWorld) writes(o *ocGNB) []ocWrite {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(o.written)
}

// ocName names an NGAP PDU written by the AMF.
func ocName(raw []byte) (string, *ngapType.NGAPPDU, error) {
	pdu, err := libngap.Decoder(raw)
	if err != nil {
		return "", nil, fmt.Errorf("decode NGAP PDU %x: %w", raw, err)
	}
	switch {
	case pdu.InitiatingMessage != nil:
		v := pdu.InitiatingMessage.Value
		switch {
		case v.OverloadStart != nil:
			return ocStart, pdu, nil
		case v.OverloadStop != nil:
			return ocStop, pdu, nil
		case v.DownlinkNASTransport != nil:
			return "DownlinkNASTransport", pdu, nil
		case v.UEContextReleaseCommand != nil:
			return "UEContextReleaseCommand", pdu, nil
		case v.InitialContextSetupRequest != nil:
			return "InitialContextSetupRequest", pdu, nil
		}
	case pdu.SuccessfulOutcome != nil && pdu.SuccessfulOutcome.Value.NGSetupResponse != nil:
		return "NGSetupResponse", pdu, nil
	}
	return "", pdu, fmt.Errorf("unexpected NGAP message written by the AMF: %x", raw)
}

func (w *ocWorld) names(o *ocGNB, from int) ([]string, error) {
	var out []string
	for _, p := range w.writes(o)[from:] {
		n, _, err := ocName(p.raw)
		if err != nil {
			return nil, err
		}
		if p.ppid != 60 {
			return nil, fmt.Errorf("%s to %s written with SCTP PPID %d, want 60", n, o.name, p.ppid)
		}
		out = append(out, n)
	}
	return out, nil
}

// all returns every message of kind written to any gNB, requiring at least one.
func (w *ocWorld) all(kind string) ([]ocWrite, error) {
	var out []ocWrite
	for _, o := range w.gnbs {
		for _, p := range w.writes(o) {
			n, _, err := ocName(p.raw)
			if err != nil {
				return nil, err
			}
			if n == kind {
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s was sent", kind)
	}
	return out, nil
}

func (w *ocWorld) count(name, kind string, want int) error {
	o, err := w.gnbByName(name)
	if err != nil {
		return err
	}
	names, err := w.names(o, 0)
	if err != nil {
		return err
	}
	got := 0
	for _, n := range names {
		if n == kind {
			got++
		}
	}
	if got != want {
		return fmt.Errorf("gNB %s received %d %s, want %d (all: %v)", name, got, kind, want, names)
	}
	return nil
}

func (w *ocWorld) ngSetup(o *ocGNB) error {
	plmn, err := ngsEncodePLMN("001", "01")
	if err != nil {
		return err
	}
	pdu, err := ngsBuildRequest(plmn, o.id, o.name, plmn, []uint32{1})
	if err != nil {
		return fmt.Errorf("encode NG SETUP REQUEST: %w", err)
	}
	w.srv.DispatchNGAPForTest(context.Background(), o.g, pdu)
	w.reconcile()
	for _, s := range w.srv.GNBSnapshots() {
		if s.RANNode.GNBID == o.id && string(s.State) == "NG_READY" {
			return nil
		}
	}
	return fmt.Errorf("gNB %s is not NG_READY after NG Setup", o.name)
}

// ---- INITIAL UE MESSAGE ---------------------------------------------------------

func ocInitialUEMessage(ranID int64, nasPDU []byte, cause aper.Enumerated, tmsi *uint32) ([]byte, error) {
	plmn := []byte{0x00, 0xF1, 0x10}
	reject := ngapType.Criticality{Value: ngapType.CriticalityPresentReject}
	ies := []ngapType.InitialUEMessageIEs{
		{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID}, Criticality: reject,
			Value: ngapType.InitialUEMessageIEsValue{Present: ngapType.InitialUEMessageIEsPresentRANUENGAPID,
				RANUENGAPID: &ngapType.RANUENGAPID{Value: ranID}}},
		{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDNASPDU}, Criticality: reject,
			Value: ngapType.InitialUEMessageIEsValue{Present: ngapType.InitialUEMessageIEsPresentNASPDU,
				NASPDU: &ngapType.NASPDU{Value: aper.OctetString(nasPDU)}}},
		{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDUserLocationInformation}, Criticality: reject,
			Value: ngapType.InitialUEMessageIEsValue{Present: ngapType.InitialUEMessageIEsPresentUserLocationInformation,
				UserLocationInformation: &ngapType.UserLocationInformation{
					Present: ngapType.UserLocationInformationPresentUserLocationInformationNR,
					UserLocationInformationNR: &ngapType.UserLocationInformationNR{
						NRCGI: ngapType.NRCGI{PLMNIdentity: ngapType.PLMNIdentity{Value: plmn},
							NRCellIdentity: ngapType.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}}},
						TAI: ngapType.TAI{PLMNIdentity: ngapType.PLMNIdentity{Value: plmn},
							TAC: ngapType.TAC{Value: aper.OctetString{0, 0, 1}}},
					}}}},
		{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRRCEstablishmentCause},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.InitialUEMessageIEsValue{Present: ngapType.InitialUEMessageIEsPresentRRCEstablishmentCause,
				RRCEstablishmentCause: &ngapType.RRCEstablishmentCause{Value: cause}}},
	}
	if tmsi != nil {
		t := *tmsi
		ies = append(ies, ngapType.InitialUEMessageIEs{
			Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDFiveGSTMSI}, Criticality: reject,
			Value: ngapType.InitialUEMessageIEsValue{Present: ngapType.InitialUEMessageIEsPresentFiveGSTMSI,
				FiveGSTMSI: &ngapType.FiveGSTMSI{
					AMFSetID:   ngapType.AMFSetID{Value: aper.BitString{Bytes: []byte{0x00, 0x40}, BitLength: 10}},
					AMFPointer: ngapType.AMFPointer{Value: aper.BitString{Bytes: []byte{0x04}, BitLength: 6}},
					FiveGTMSI: ngapType.FiveGTMSI{Value: aper.OctetString{
						byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}},
				}}})
	}
	return libngap.Encoder(ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeInitialUEMessage},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.InitiatingMessageValue{Present: ngapType.InitiatingMessagePresentInitialUEMessage,
				InitialUEMessage: &ngapType.InitialUEMessage{
					ProtocolIEs: ngapType.ProtocolIEContainerInitialUEMessageIEs{List: ies}}},
		},
	})
}

// deliver dispatches one INITIAL UE MESSAGE and waits for the NAS handler and the
// UE serial queue.
func (w *ocWorld) deliver(o *ocGNB, ranID int64, nasPDU []byte, cause aper.Enumerated, tmsi *uint32) (ocHandled, error) {
	pdu, err := ocInitialUEMessage(ranID, nasPDU, cause, tmsi)
	if err != nil {
		return ocHandled{}, fmt.Errorf("encode INITIAL UE MESSAGE: %w", err)
	}
	w.srv.DispatchNGAPForTest(context.Background(), o.g, pdu)
	select {
	case h := <-w.nas.done:
		barrier := make(chan struct{})
		h.ue.EnqueueSerial(func() { close(barrier) })
		select {
		case <-barrier:
		case <-time.After(ocTimeout):
			return h, errors.New("UE serial queue did not drain")
		}
		w.reconcile()
		return h, nil
	case <-time.After(ocTimeout):
		return ocHandled{}, errors.New("INITIAL UE MESSAGE never reached the NAS handler")
	}
}

// load delivers n INITIAL UE MESSAGEs that cause no SBI request and no downlink:
// a plain 5GMM STATUS from an unknown UE is discarded (TS 24.501 §4.4.4.3).
func (w *ocWorld) load(name string, n int) error {
	o, err := w.gnbByName(name)
	if err != nil {
		return err
	}
	before := len(w.writes(o))
	for range n {
		w.loads++
		if _, err := w.deliver(o, w.loads, []byte{0x7e, 0x00, 0x64, 0x6f},
			ngapType.RRCEstablishmentCausePresentMoSignalling, nil); err != nil {
			return err
		}
	}
	names, err := w.names(o, before)
	if err != nil {
		return err
	}
	for _, m := range names {
		if m != ocStart {
			return fmt.Errorf("background load made the AMF send %s", m)
		}
	}
	if a, u := w.ausf.requests.Load(), w.udm.requests.Load(); w.ue == nil && a+u != 0 {
		return fmt.Errorf("background load caused %d AUSF / %d UDM requests", a, u)
	}
	return nil
}

// send delivers a message of the UE under test on a new N2 connection.
func (w *ocWorld) send(gnb string, nasPDU []byte, cause string, tmsi *uint32) error {
	o, err := w.gnbByName(gnb)
	if err != nil {
		return err
	}
	c, ok := ocCauses[cause]
	if !ok {
		return fmt.Errorf("unknown RRC Establishment Cause %q", cause)
	}
	w.gnb, w.from, w.ranID = o, len(w.writes(o)), w.ranID+1
	h, err := w.deliver(o, w.ranID, nasPDU, c, tmsi)
	w.ue, w.lastErr = h.ue, h.err
	return err
}

func ocRegistration(regType byte) []byte {
	pdu := []byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeRegistrationRequest), 0x70 | regType}
	pdu = append(pdu, nsaSUCIIdentity()...)
	return append(pdu, 0x2e, 0x02, 0xa0, 0xa0) // UE security capability
}

// ---- pre-registered UE ----------------------------------------------------------

func (w *ocWorld) registeredIdleUE(supi string) error {
	ue := w.mgr.AllocateUEContext(900)
	w.mgr.SetSUPI(ue, supi)
	w.mgr.AssignGUTI(context.Background(), ue)
	w.keys = amfctx.SecurityContext{
		Active: true, IntegrityAlgID: 2, CipheringAlgID: 2,
		KAMF: bytes.Repeat([]byte{0x33}, 32), KNASint: bytes.Repeat([]byte{0x11}, 16),
		KNASenc: bytes.Repeat([]byte{0x22}, 16), UplinkCount: 5, DownlinkCount: 3,
	}
	ue.Lock()
	ue.State, ue.CMState = amfctx.GMMRegistered, amfctx.CMIdle
	ue.SecurityCtx = w.keys
	ue.TAI = amfctx.TAI{MCC: "001", MNC: "01", TAC: 1}
	ue.AllowedNSSAI = []amfctx.SNSSAISubscribed{{SST: 1}}
	ue.UESecCapEA[2], ue.UESecCapIA[2] = true, true
	ue.Unlock()
	w.ue = ue
	return nil
}

// gutiIdentity is the 5GS mobile identity IE (LV-E) with the UE's 5G-GUTI.
func ocGUTIIdentity(t uint32) []byte {
	return []byte{0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0x02, 0x00, 0x41,
		byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}
}

// sendProtected integrity protects the plain message with the UE's context and
// delivers it with the 5G-S-TMSI.
func (w *ocWorld) sendProtected(gnb, kind, cause string) error {
	ue := w.ue
	if ue == nil || ue.GUTI == nil {
		return errors.New("no pre-registered UE")
	}
	tmsi := ue.GUTI.TMSI
	var plain []byte
	switch kind {
	case "periodic REGISTRATION REQUEST":
		plain = append([]byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeRegistrationRequest), 0x03},
			ocGUTIIdentity(tmsi)...)
	case "SERVICE REQUEST":
		plain = buildServiceRequest(nas.ServiceTypeSignalling, tmsi, nil)
	case "DEREGISTRATION REQUEST, not switch off":
		plain = append([]byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeDeregistrationRequestUE), 0x01},
			ocGUTIIdentity(tmsi)...)
	default:
		return fmt.Errorf("unknown request %q", kind)
	}
	pdu, err := protectUL(ue, plain)
	if err != nil {
		return err
	}
	return w.send(gnb, pdu, cause, &tmsi)
}

// ---- downlink -------------------------------------------------------------------

type ocDL struct {
	raw       []byte // as sent on N1
	plain     []byte // after verification and deciphering
	protected bool
	amfID     int64
}

// downlink returns the NAS PDUs of the latest exchange of the UE.
func (w *ocWorld) downlink() ([]ocDL, error) {
	if w.gnb == nil {
		return nil, errors.New("the UE sent nothing")
	}
	var out []ocDL
	for _, p := range w.writes(w.gnb)[w.from:] {
		_, pdu, err := ocName(p.raw)
		if err != nil {
			return nil, err
		}
		var raws [][]byte
		var amfID, ranID int64
		if m := pdu.InitiatingMessage; m != nil && m.Value.DownlinkNASTransport != nil {
			for _, ie := range m.Value.DownlinkNASTransport.ProtocolIEs.List {
				switch {
				case ie.Value.NASPDU != nil:
					raws = append(raws, ie.Value.NASPDU.Value)
				case ie.Value.AMFUENGAPID != nil:
					amfID = ie.Value.AMFUENGAPID.Value
				case ie.Value.RANUENGAPID != nil:
					ranID = ie.Value.RANUENGAPID.Value
				}
			}
		} else if m != nil && m.Value.InitialContextSetupRequest != nil {
			for _, ie := range m.Value.InitialContextSetupRequest.ProtocolIEs.List {
				switch {
				case ie.Value.NASPDU != nil:
					raws = append(raws, ie.Value.NASPDU.Value)
				case ie.Value.AMFUENGAPID != nil:
					amfID = ie.Value.AMFUENGAPID.Value
				case ie.Value.RANUENGAPID != nil:
					ranID = ie.Value.RANUENGAPID.Value
				}
			}
		}
		if ranID != w.ranID {
			continue
		}
		for _, raw := range raws {
			d := ocDL{raw: raw, plain: raw, amfID: amfID}
			if len(raw) > 7 && raw[1] != byte(nas.SecurityHeaderPlainNAS) {
				count := uint32(raw[6])
				mac, err := nia.NIA2(w.keys.KNASint, count, 0x01, 0x01, raw[6:])
				if err != nil || !bytes.Equal(mac, raw[2:6]) {
					return nil, fmt.Errorf("DL NAS PDU %x: MAC does not verify (%v)", raw, err)
				}
				if raw[1] != byte(nas.SecurityHeaderIntegrityProtectedAndCiphered) {
					return nil, fmt.Errorf("DL NAS PDU %x: security header type %d", raw, raw[1])
				}
				if d.plain, err = nea.NEA2(w.keys.KNASenc, count, 0x01, 0x01, raw[7:]); err != nil {
					return nil, err
				}
				d.protected = true
			}
			if len(d.plain) < 3 {
				return nil, fmt.Errorf("short DL NAS PDU %x", raw)
			}
			out = append(out, d)
		}
	}
	return out, nil
}

func (w *ocWorld) one(msgType nas.MessageType) (ocDL, error) {
	dl, err := w.downlink()
	if err != nil {
		return ocDL{}, err
	}
	var seen []string
	for _, d := range dl {
		if d.plain[2] == byte(msgType) {
			return d, nil
		}
		seen = append(seen, hex.EncodeToString(d.plain))
	}
	return ocDL{}, fmt.Errorf("no DL NAS message %#02x, got %v (handler error: %v)", byte(msgType), seen, w.lastErr)
}

func (w *ocWorld) noReject(only22 bool) error {
	dl, err := w.downlink()
	if err != nil {
		return err
	}
	for _, d := range dl {
		reg := d.plain[2] == byte(nas.MsgTypeRegistrationReject)
		svc := d.plain[2] == 0x4d // SERVICE REJECT, TS 24.501 §8.2.18
		is22 := len(d.plain) > 3 && d.plain[3] == byte(nas.CauseCongestion)
		if (only22 && (reg || svc) && is22) || (!only22 && reg) {
			return fmt.Errorf("the UE received a reject: %x", d.plain)
		}
	}
	return nil
}

func (w *ocWorld) reject(protected bool, cause int) error {
	d, err := w.one(nas.MsgTypeRegistrationReject)
	if err != nil {
		return err
	}
	dl, err := w.downlink()
	if err != nil {
		return err
	}
	if len(dl) != 1 {
		return fmt.Errorf("%d DL NAS messages, want only the REGISTRATION REJECT", len(dl))
	}
	if d.protected != protected {
		return fmt.Errorf("REGISTRATION REJECT %x protected = %v, want %v", d.raw, d.protected, protected)
	}
	if d.plain[0] != nas.PDMobilityManagement || d.plain[1] != 0 || int(d.plain[3]) != cause {
		return fmt.Errorf("REGISTRATION REJECT %x, want 5GMM cause %d", d.plain, cause)
	}
	return nil
}

func (w *ocWorld) t3346(lo, hi int) error {
	d, err := w.one(nas.MsgTypeRegistrationReject)
	if err != nil {
		return err
	}
	if len(d.plain) != 7 || d.plain[4] != 0x5F || d.plain[5] != 1 {
		return fmt.Errorf("REGISTRATION REJECT %x carries no T3346 value IE (IEI 0x5F, length 1)", d.plain)
	}
	// GPRS timer 2, TS 24.008 §10.5.7.4.
	unit, ok := map[byte]int{0: 2, 1: 60, 2: 360}[d.plain[6]>>5]
	if !ok {
		return fmt.Errorf("T3346 octet %#02x is deactivated or reserved", d.plain[6])
	}
	secs := unit * int(d.plain[6]&0x1f)
	if secs < lo || secs > hi || secs%60 != 0 {
		return fmt.Errorf("T3346 = %d s, want whole minutes in [%d, %d]", secs, lo, hi)
	}
	return nil
}

// releaseCommand asserts the UE CONTEXT RELEASE COMMAND of the latest exchange
// and returns its AMF UE NGAP ID.
func (w *ocWorld) releaseCommand() (int64, error) {
	d, err := w.one(nas.MsgTypeRegistrationReject)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range w.writes(w.gnb)[w.from:] {
		_, pdu, err := ocName(p.raw)
		if err != nil {
			return 0, err
		}
		m := pdu.InitiatingMessage
		if m == nil || m.Value.UEContextReleaseCommand == nil {
			continue
		}
		n++
		var idsOK, causeOK bool
		for _, ie := range m.Value.UEContextReleaseCommand.ProtocolIEs.List {
			if ids := ie.Value.UENGAPIDs; ids != nil && ids.UENGAPIDPair != nil {
				idsOK = ids.UENGAPIDPair.AMFUENGAPID.Value == d.amfID && ids.UENGAPIDPair.RANUENGAPID.Value == w.ranID
			}
			if c := ie.Value.Cause; c != nil {
				causeOK = c.Present == ngapType.CausePresentNas && c.Nas.Value == ngapType.CauseNasPresentNormalRelease
			}
		}
		if !idsOK || !causeOK {
			return 0, fmt.Errorf("UE CONTEXT RELEASE COMMAND: ids ok=%v, Cause nas normal-release=%v", idsOK, causeOK)
		}
	}
	if n != 1 {
		return 0, fmt.Errorf("%d UE CONTEXT RELEASE COMMAND, want 1", n)
	}
	return d.amfID, nil
}

func (w *ocWorld) releaseComplete() (int64, error) {
	amfID, err := w.releaseCommand()
	if err != nil {
		return 0, err
	}
	pdu, err := buildReleaseComplete(amfID, w.ranID)
	if err != nil {
		return 0, err
	}
	w.srv.DispatchNGAPForTest(context.Background(), w.gnb.g, pdu)
	if !w.srv.WaitUESerialForTest(amfID) {
		return 0, errors.New("UE serial queue did not drain")
	}
	return amfID, nil
}

// ---- NGAP overload assertions ---------------------------------------------------

func (w *ocWorld) overloadHeader(kind string, code int64, crit string, ppid int) error {
	msgs, err := w.all(kind)
	if err != nil {
		return err
	}
	for _, p := range msgs {
		_, pdu, err := ocName(p.raw)
		if err != nil {
			return err
		}
		m := pdu.InitiatingMessage
		if m == nil {
			return fmt.Errorf("%s is not an initiatingMessage", kind)
		}
		if m.ProcedureCode.Value != code || ocCriticality(m.Criticality) != crit || int(p.ppid) != ppid {
			return fmt.Errorf("%s: procedure %d criticality %s PPID %d, want %d %s %d",
				kind, m.ProcedureCode.Value, ocCriticality(m.Criticality), p.ppid, code, crit, ppid)
		}
	}
	return nil
}

func ocCriticality(c ngapType.Criticality) string {
	switch c.Value {
	case ngapType.CriticalityPresentReject:
		return "reject"
	case ngapType.CriticalityPresentIgnore:
		return "ignore"
	}
	return "notify"
}

func (w *ocWorld) startIEs(table *godog.Table) error {
	var want []string
	for _, r := range table.Rows[1:] {
		want = append(want, r.Cells[0].Value+"|"+r.Cells[1].Value+"|"+r.Cells[2].Value)
	}
	msgs, err := w.all(ocStart)
	if err != nil {
		return err
	}
	actions := []string{"reject-non-emergency-mo-dt", "reject-rrc-cr-signalling",
		"permit-emergency-and-mt-only", "permit-high-priority-and-mt-only"}
	for _, p := range msgs {
		_, pdu, err := ocName(p.raw)
		if err != nil {
			return err
		}
		var got []string
		for _, ie := range pdu.InitiatingMessage.Value.OverloadStart.ProtocolIEs.List {
			value := "unexpected IE"
			if r := ie.Value.AMFOverloadResponse; r != nil && r.OverloadAction != nil &&
				int(r.OverloadAction.Value) < len(actions) {
				value = "AMF Overload Response: Overload Action " + actions[r.OverloadAction.Value]
			}
			if r := ie.Value.AMFTrafficLoadReductionIndication; r != nil {
				value = "AMF Traffic Load Reduction Indication: " + strconv.FormatInt(r.Value, 10)
			}
			got = append(got, strconv.FormatInt(ie.Id.Value, 10)+"|"+ocCriticality(ie.Criticality)+"|"+value)
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("OVERLOAD START IEs = %v, want %v", got, want)
		}
	}
	return nil
}

func (w *ocWorld) bytesAre(kind, want string) error {
	msgs, err := w.all(kind)
	if err != nil {
		return err
	}
	exp, err := hex.DecodeString(strings.ReplaceAll(want, " ", ""))
	if err != nil {
		return err
	}
	for _, p := range msgs {
		if !bytes.Equal(p.raw, exp) {
			return fmt.Errorf("%s bytes = %x, want %x", kind, p.raw, exp)
		}
	}
	return nil
}

// ---- step bindings --------------------------------------------------------------

func initOverloadControlSteps(sc *godog.ScenarioContext) {
	w := &ocWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		w.reset()
		return ctx, nil
	})
	sc.After(func(ctx context.Context, _ *godog.Scenario, err error) (context.Context, error) {
		w.close()
		return ctx, nil
	})

	// Configuration.
	sc.Step(`^overload control is configured with start_threshold (\d+), stop_threshold (\d+), window_secs (\d+), stop_hold_secs (\d+), t3346_min_secs (\d+) and t3346_max_secs (\d+)$`,
		func(start, stop, window, hold, lo, hi int) error {
			w.cfg = overload.Config{StartThreshold: start, StopThreshold: stop, WindowSecs: ocInt(window),
				StopHoldSecs: ocInt(hold), T3346MinSecs: ocInt(lo), T3346MaxSecs: ocInt(hi)}
			return w.install()
		})
	sc.Step(`^the Overload Action is "([^"]+)" and the traffic load reduction percentage is (\d+)$`,
		func(action string, pct int) error {
			w.cfg.OverloadAction, w.cfg.TrafficLoadReductionPercent = &action, pct
			return w.install()
		})
	sc.Step(`^the traffic load reduction percentage is (\d+)$`, func(pct int) error {
		w.cfg.TrafficLoadReductionPercent = pct
		return w.install()
	})
	sc.Step(`^overload control is left at its default configuration with start_threshold (\d+)$`, func(start int) error {
		if start != 0 {
			return fmt.Errorf("the default start_threshold is 0, not %d", start)
		}
		w.cfg = overload.Config{}
		return w.install()
	})

	// gNBs.
	sc.Step(`^a gNB named "([^"]+)" is NG_READY$`, func(name string) error { return w.ngSetup(w.connect(name)) })
	sc.Step(`^a gNB named "([^"]+)" has an SCTP association without NG Setup$`, func(name string) error {
		w.connect(name)
		w.reconcile()
		return nil
	})
	sc.Step(`^a gNB named "([^"]+)" completes NG Setup$`, func(name string) error { return w.ngSetup(w.connect(name)) })
	sc.Step(`^gNB "([^"]+)" sends NG SETUP REQUEST again on the same association$`, func(name string) error {
		o, err := w.gnbByName(name)
		if err != nil {
			return err
		}
		o.setupAt = len(w.writes(o))
		return w.ngSetup(o)
	})
	sc.Step(`^the messages sent to gNB "([^"]+)" since that NG SETUP REQUEST are NG SETUP RESPONSE then OVERLOAD START$`,
		func(name string) error {
			o, err := w.gnbByName(name)
			if err != nil {
				return err
			}
			names, err := w.names(o, o.setupAt)
			if err != nil {
				return err
			}
			if !slices.Equal(names, []string{"NGSetupResponse", ocStart}) {
				return fmt.Errorf("messages since the repeated NG SETUP REQUEST = %v", names)
			}
			return nil
		})
	sc.Step(`^gNB "([^"]+)" receives an NG SETUP RESPONSE followed by exactly 1 OVERLOAD START$`, func(name string) error {
		o, err := w.gnbByName(name)
		if err != nil {
			return err
		}
		names, err := w.names(o, 0)
		if err != nil {
			return err
		}
		if !slices.Equal(names, []string{"NGSetupResponse", ocStart}) {
			return fmt.Errorf("gNB %s received %v", name, names)
		}
		return nil
	})

	// Load and time.
	sc.Step(`^gNB "([^"]+)" delivers (\d+) INITIAL UE MESSAGEs within 1 second$`, w.load)
	sc.Step(`^(\d+) seconds pass$`, func(n int) error {
		for range n {
			w.now = w.now.Add(time.Second)
			w.srv.TickOverloadForTest(context.Background())
		}
		return nil
	})

	// OVERLOAD START / STOP.
	sc.Step(`^no OVERLOAD START or OVERLOAD STOP is sent to any gNB$`, func() error {
		for name := range w.gnbs {
			if err := errors.Join(w.count(name, ocStart, 0), w.count(name, ocStop, 0)); err != nil {
				return err
			}
		}
		return nil
	})
	sc.Step(`^no OVERLOAD STOP is sent to any gNB$`, func() error {
		for name := range w.gnbs {
			if err := w.count(name, ocStop, 0); err != nil {
				return err
			}
		}
		return nil
	})
	sc.Step(`^gNB "([^"]+)" receives exactly (\d+) OVERLOAD START$`,
		func(name string, n int) error { return w.count(name, ocStart, n) })
	sc.Step(`^gNB "([^"]+)" receives exactly (\d+) OVERLOAD STOP$`,
		func(name string, n int) error { return w.count(name, ocStop, n) })
	sc.Step(`^gNB "([^"]+)" receives no OVERLOAD START$`,
		func(name string) error { return w.count(name, ocStart, 0) })
	sc.Step(`^gNB "([^"]+)" receives no OVERLOAD STOP$`,
		func(name string) error { return w.count(name, ocStop, 0) })
	sc.Step(`^the OVERLOAD START is an initiatingMessage with procedure code (\d+), criticality "([^"]+)" and SCTP PPID (\d+)$`,
		func(code int, crit string, ppid int) error { return w.overloadHeader(ocStart, int64(code), crit, ppid) })
	sc.Step(`^the OVERLOAD STOP is an initiatingMessage with procedure code (\d+), criticality "([^"]+)" and SCTP PPID (\d+)$`,
		func(code int, crit string, ppid int) error { return w.overloadHeader(ocStop, int64(code), crit, ppid) })
	sc.Step(`^the OVERLOAD START IE list is exactly:$`, w.startIEs)
	sc.Step(`^the OVERLOAD STOP IE container is present and empty$`, func() error {
		msgs, err := w.all(ocStop)
		if err != nil {
			return err
		}
		for _, p := range msgs {
			_, pdu, err := ocName(p.raw)
			if err != nil {
				return err
			}
			if n := len(pdu.InitiatingMessage.Value.OverloadStop.ProtocolIEs.List); n != 0 {
				return fmt.Errorf("OVERLOAD STOP has %d IEs", n)
			}
		}
		return nil
	})
	sc.Step(`^the OVERLOAD START APER bytes are "([0-9A-F ]+)"$`, func(s string) error { return w.bytesAre(ocStart, s) })
	sc.Step(`^the OVERLOAD STOP APER bytes are "([0-9A-F ]+)"$`, func(s string) error { return w.bytesAre(ocStop, s) })

	// UE uplink.
	sc.Step(`^UE "([^"]+)" sends an (initial|emergency) REGISTRATION REQUEST with SUCI and RRC Establishment Cause "([^"]+)" via gNB "([^"]+)"$`,
		func(supi, kind, cause, gnb string) error {
			if supi != ocSUPI {
				return fmt.Errorf("unexpected SUPI %q", supi)
			}
			regType := byte(nas.RegistrationTypeInitial)
			if kind == "emergency" {
				regType = byte(nas.RegistrationTypeEmergency)
			}
			return w.send(gnb, ocRegistration(regType), cause, nil)
		})
	sc.Step(`^UE "([^"]+)" is 5GMM-REGISTERED and CM-IDLE with an active NAS security context$`, w.registeredIdleUE)
	sc.Step(`^UE "[^"]+" sends an integrity protected periodic REGISTRATION REQUEST with RRC Establishment Cause "([^"]+)" via gNB "([^"]+)"$`,
		func(cause, gnb string) error { return w.sendProtected(gnb, "periodic REGISTRATION REQUEST", cause) })
	sc.Step(`^UE "[^"]+" sends an integrity protected (SERVICE REQUEST|DEREGISTRATION REQUEST, not switch off) via gNB "([^"]+)"$`,
		func(kind, gnb string) error {
			cause := "mo-Signalling"
			return w.sendProtected(gnb, kind, cause)
		})

	// UE downlink.
	sc.Step(`^UE "[^"]+" receives an AUTHENTICATION REQUEST$`, func() error {
		if _, err := w.one(nas.MsgTypeAuthenticationRequest); err != nil {
			return err
		}
		if n := w.ausf.requests.Load(); n != 1 {
			return fmt.Errorf("AUSF got %d requests, want 1", n)
		}
		return nil
	})
	sc.Step(`^UE "[^"]+" receives no REGISTRATION REJECT$`, func() error { return w.noReject(false) })
	sc.Step(`^UE "[^"]+" receives no REGISTRATION REJECT with 5GMM cause 22$`, func() error { return w.noReject(true) })
	sc.Step(`^UE "[^"]+" receives no reject with 5GMM cause 22$`, func() error { return w.noReject(true) })
	sc.Step(`^UE "[^"]+" receives a plain REGISTRATION REJECT with 5GMM cause (\d+)$`,
		func(cause int) error { return w.reject(false, cause) })
	sc.Step(`^UE "[^"]+" receives an integrity protected and ciphered REGISTRATION REJECT with 5GMM cause (\d+)$`,
		func(cause int) error { return w.reject(true, cause) })
	sc.Step(`^the REGISTRATION REJECT carries T3346 \(IEI 0x5F\) between (\d+) and (\d+) seconds in a whole number of minutes$`, w.t3346)
	sc.Step(`^UE "[^"]+" receives a SERVICE ACCEPT$`, func() error {
		_, err := w.one(nas.MsgTypeServiceAccept)
		return err
	})
	sc.Step(`^UE "[^"]+" receives a DEREGISTRATION ACCEPT$`, func() error {
		if _, err := w.one(nas.MsgTypeDeregistrationAcceptUE); err != nil {
			return err
		}
		w.ue.Lock()
		defer w.ue.Unlock()
		if w.ue.State != amfctx.GMMDeregistered {
			return fmt.Errorf("5GMM state %v after DEREGISTRATION, want DEREGISTERED", w.ue.State)
		}
		return nil
	})
	sc.Step(`^the emergency REGISTRATION REQUEST reaches normal registration handling$`, func() error {
		if n := w.ausf.requests.Load(); n != 1 {
			return fmt.Errorf("AUSF got %d requests, want 1 (handler error: %v)", n, w.lastErr)
		}
		_, err := w.one(nas.MsgTypeAuthenticationRequest)
		return err
	})

	// SBI and context.
	sc.Step(`^the AUSF and the UDM receive no request$`, func() error {
		if a, u := w.ausf.requests.Load(), w.udm.requests.Load(); a+u != 0 {
			return fmt.Errorf("AUSF got %d and UDM %d requests", a, u)
		}
		if a, u := w.ausf.dials.Load(), w.udm.dials.Load(); a+u != 0 {
			return fmt.Errorf("AUSF dialled %d and UDM %d times", a, u)
		}
		return nil
	})
	sc.Step(`^the AUSF is unreachable$`, func() error {
		w.ausf.srv.Close()
		return nil
	})
	sc.Step(`^no connection to the AUSF is attempted$`, func() error {
		if n := w.ausf.dials.Load(); n != 0 {
			return fmt.Errorf("%d connection attempts to the AUSF", n)
		}
		return nil
	})
	sc.Step(`^the AMF sends UE CONTEXT RELEASE COMMAND with Cause nas "normal-release" for that UE$`, func() error {
		_, err := w.releaseCommand()
		return err
	})
	sc.Step(`^after UE CONTEXT RELEASE COMPLETE the AMF holds no UE context for that registration$`, func() error {
		amfID, err := w.releaseCommand()
		if err != nil {
			return err
		}
		if _, ok := w.mgr.GetByNGAPId(amfID); !ok {
			return errors.New("the context was removed before UE CONTEXT RELEASE COMPLETE")
		}
		if _, err := w.releaseComplete(); err != nil {
			return err
		}
		if _, ok := w.mgr.GetByNGAPId(amfID); ok {
			return fmt.Errorf("UE context %d still held", amfID)
		}
		return nil
	})
	sc.Step(`^after UE CONTEXT RELEASE COMPLETE the UE "([^"]+)" is CM-IDLE, RM-REGISTERED and keeps its NAS security context$`,
		func(supi string) error {
			amfID, err := w.releaseComplete()
			if err != nil {
				return err
			}
			ue, ok := w.mgr.GetByNGAPId(amfID)
			if !ok {
				return errors.New("UE context was removed")
			}
			if bySUPI, ok := w.mgr.GetBySUPI(supi); !ok || bySUPI != ue {
				return errors.New("SUPI no longer resolves to the context")
			}
			ue.Lock()
			defer ue.Unlock()
			s := ue.SecurityCtx
			if ue.CMState != amfctx.CMIdle || ue.State != amfctx.GMMRegistered {
				return fmt.Errorf("CM state %v, 5GMM state %v", ue.CMState, ue.State)
			}
			if !s.Active || !bytes.Equal(s.KAMF, w.keys.KAMF) || !bytes.Equal(s.KNASint, w.keys.KNASint) ||
				!bytes.Equal(s.KNASenc, w.keys.KNASenc) {
				return errors.New("NAS security context changed")
			}
			return nil
		})
}
