//go:build functional

// sdm_modification_notification_steps_test.go -- in-process godog steps for the
// @sdm-notify scenarios of sdm_modification_notification.feature (AMF-038;
// TS 29.503 §5.2.2.5.2; TS 23.502 §4.2.4.2, §4.5.1; TS 24.501 §5.4.4, §5.5.2.3;
// TS 38.413 §8.3.4).
//
// The notification is POSTed to the real inbound SBI server, wired to the real
// NAS handler, whose N2 side is the real *ngap.Server in front of fake SCTP
// gNBs: every assertion on NGAP / NAS decodes the bytes written to the gNB.
// UDM and SMF are in-process doubles that record calls. NAS timers run on the
// virtual clock ndClock; only the UE Context Modification guard (no exported
// seam) and the T3592 release guard run in real time, polled with a deadline.
//
// The sender exposes the optional NGAP capabilities that cmd/amf's
// NGAPSenderWithSMF forwards.
package features_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/free5gc/aper"
	"github.com/ishidawataru/sctp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	amfsbi "github.com/francurieses/claudia-5gc/nf/amf/internal/sbi"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/timercfg"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nea"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nia"
	"github.com/francurieses/claudia-5gc/shared/nas"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
)

const (
	sdmSUPI    = "imsi-001010000000001"
	sdmSubID   = "sdm-1"
	sdmSrcAddr = "10.0.0.1:38412"
	sdmTgtAddr = "10.0.0.2:38412"
	sdmWait    = 8 * time.Second // above the 5 s UE Context Modification guard
	sdmT3555   = 100 * time.Millisecond
)

// ---- UDM double ------------------------------------------------------------

type sdmUDM struct {
	mu    sync.Mutex
	sub   procedures.UDMAMSubscription
	gets  []string
	uecm  []string
	calls []string
}

func (u *sdmUDM) rec(c string) { u.calls = append(u.calls, c) }

func (u *sdmUDM) RegisterAMF(_ context.Context, supi, _, _ string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rec("uecm-register " + supi)
	return nil
}
func (u *sdmUDM) GetAMSubscriptionData(_ context.Context, supi string) (*procedures.UDMAMSubscription, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rec("sdm-get " + supi)
	c := u.sub
	return &c, nil
}
func (u *sdmUDM) FetchAMDataForUpdate(_ context.Context, supi string) (*procedures.UDMAMSubscription, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rec("sdm-refetch " + supi)
	u.gets = append(u.gets, supi)
	c := u.sub
	return &c, nil
}
func (u *sdmUDM) DeregisterUECM(_ context.Context, supi string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rec("uecm-deregister " + supi)
	u.uecm = append(u.uecm, supi)
	return nil
}
func (u *sdmUDM) SubscribeAMData(context.Context, string) (string, error) { return "sdm-new", nil }
func (u *sdmUDM) UnsubscribeSDM(_ context.Context, _, id string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rec("sdm-unsubscribe " + id)
	return nil
}

// ---- sender ----------------------------------------------------------------

// sdmN2 is the part of *ngap.Server that cmd/amf's NGAPSenderWithSMF forwards.
type sdmN2 interface {
	nasmsg.Sender
	nasmsg.SubscriptionN2
	HasN2Association(*amfctx.UEContext) bool
	N2UEReattached(context.Context, *amfctx.UEContext)
	SendPaging(*amfctx.UEContext) error
}

type sdmSMFRelease struct{ ref, cause string }

type sdmSender struct {
	sdmN2
	mu       sync.Mutex
	released []sdmSMFRelease
	activate []string
	creates  int
	paged    int
}

func (s *sdmSender) SendPaging(ue *amfctx.UEContext) error {
	s.mu.Lock()
	s.paged++
	s.mu.Unlock()
	return s.sdmN2.SendPaging(ue)
}

func (s *sdmSender) ReleaseSMContext(_ context.Context, ref string, d nasmsg.SMContextReleaseData) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released = append(s.released, sdmSMFRelease{ref, d.Cause})
	return nil
}

func (s *sdmSender) ActivateSMContext(_ context.Context, ref string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activate = append(s.activate, ref)
	return []byte{0x01, 0x02, 0x03}, nil
}

func (s *sdmSender) CallSMF(context.Context, string, string, uint8, []byte, amfctx.SNSSAISubscribed) (string, []byte, []byte, features.Set, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.creates++
	return "", nil, nil, features.Set{}, fmt.Errorf("unexpected CreateSMContext")
}

func (s *sdmSender) releases() []sdmSMFRelease {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.released)
}

func (s *sdmSender) smfCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.released) + len(s.activate) + s.creates
}

// SendDownlinkNASTransportWithAllowedNSSAI forwards the capability, as the
// production sender does (compile-time asserted in cmd/amf).
func (s *sdmSender) SendDownlinkNASTransportWithAllowedNSSAI(ue *amfctx.UEContext, pdu []byte,
	allowed []amfctx.SNSSAISubscribed) error {
	return s.sdmN2.(nasmsg.AllowedNSSAISender).SendDownlinkNASTransportWithAllowedNSSAI(ue, pdu, allowed)
}

// ---- world -----------------------------------------------------------------

type sdmWrite struct {
	gnb string
	raw []byte
}

type sdmNAS struct {
	write   int // index of the NGAP PDU that carried it
	proc    int64
	sqn     byte
	sht     byte
	inner   []byte // plain 5GMM message
	allowed []string
}

func (m sdmNAS) msgType() nas.MessageType { return nas.MessageType(m.inner[2]) }

type sdmWorld struct {
	mgr    *amfctx.Manager
	ue     *amfctx.UEContext
	udm    *sdmUDM
	srv    *amfngap.Server
	gnb    *amfngap.GNBContext
	tgt    *amfngap.GNBContext
	h      *nasmsg.Handler
	reg    *procedures.RegistrationHandler
	sender *sdmSender
	sbi    *amfsbi.Server
	ts     *httptest.Server
	clk    *ndClock
	timers *timercfg.Store
	logs   *tcLockedBuf

	mu     sync.Mutex
	writes []sdmWrite

	before   map[string]float64
	answers  []sdmAnswer
	gate     chan struct{}
	baseline int // writes before the step under test
	smfBase  int
	snapshot string
	lastBody []byte
	target   *amfctx.UEContext // UE of the NAS assertions
}

type sdmAnswer struct {
	status int
	ctype  string
	body   string
}

var sdmW = &sdmWorld{}

var sdmProcedures = []string{"SdmModificationNotification", "UEContextModification", "UEConfigurationUpdate"}

func sdmCounter(proc, result string) float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("AMF", proc, result))
}

func sdmSlice(s string) amfctx.SNSSAISubscribed {
	sst, sd, _ := strings.Cut(strings.TrimSpace(s), "-")
	n, _ := strconv.ParseUint(sst, 16, 8)
	return amfctx.SNSSAISubscribed{SST: uint8(n), SD: sd}
}

func sdmSlices(list string) []amfctx.SNSSAISubscribed {
	var out []amfctx.SNSSAISubscribed
	for _, s := range strings.Split(list, ",") {
		out = append(out, sdmSlice(s))
	}
	return out
}

func sdmSliceString(s amfctx.SNSSAISubscribed) string { return fmt.Sprintf("%02x-%s", s.SST, s.SD) }

func sdmKbps(s string) uint64 {
	f := strings.Fields(s)
	v, _ := strconv.ParseUint(f[0], 10, 64)
	switch f[1] {
	case "Mbps":
		return v * 1000
	case "Gbps":
		return v * 1_000_000
	}
	return v
}

func (w *sdmWorld) profile(name string) (*capability.Profile, error) {
	return capability.NewProfile(capability.ReleaseConfig{Profile: name}, func(string) string { return "" })
}

func (w *sdmWorld) newGNB(name, addr string, id byte) *amfngap.GNBContext {
	g := &amfngap.GNBContext{Name: name, GlobalGNBID: []byte{0, 0, id},
		UEs: map[int64]*amfctx.UEContext{}, IdleUEs: map[int64]*amfctx.UEContext{}}
	g.SetTransportForTest(addr, func(pdu []byte, _ *sctp.SndRcvInfo) (int, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.writes = append(w.writes, sdmWrite{gnb: addr, raw: bytes.Clone(pdu)})
		return len(pdu), nil
	})
	w.srv.AddGNBForTest(addr, g)
	w.srv.CompleteNGSetupForTest(g)
	return g
}

func (w *sdmWorld) secureContext(ue *amfctx.UEContext) {
	ue.RawUESecCap = []byte{0xe0, 0x60, 0x00, 0x00}
	ue.SecurityCtx = amfctx.SecurityContext{
		Active: true, NGKSI: 1, IntegrityAlgID: 2, CipheringAlgID: 2,
		KNASint: bytes.Repeat([]byte{0x11}, 16),
		KNASenc: bytes.Repeat([]byte{0x22}, 16),
		KAMF:    bytes.Repeat([]byte{0x33}, 32),
	}
	ue.UESecCapEA[2], ue.UESecCapIA[2] = true, true
}

func (w *sdmWorld) reset() error {
	w.close()
	*w = sdmWorld{udm: &sdmUDM{}, clk: &ndClock{}, logs: &tcLockedBuf{}, timers: timercfg.New(timercfg.Values{}),
		before: map[string]float64{}}
	for _, p := range sdmProcedures {
		for _, r := range []string{"OK", "REJECT", "FAILURE"} {
			w.before[p+"/"+r] = sdmCounter(p, r)
		}
	}
	lg := slog.New(slog.NewJSONHandler(w.logs, nil))
	w.mgr = amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01", AMFRegionID: 2, AMFID: 1}, nil, nil, lg)
	w.srv = amfngap.NewServer("", w.mgr, nil, amfngap.AMFConfig{MCC: "001", MNC: "01"}, lg)

	ue := w.mgr.AllocateUEContext(1)
	w.mgr.SetSUPI(ue, sdmSUPI)
	w.mgr.AssignGUTI(context.Background(), ue)
	w.secureContext(ue)
	ue.RANUENGAPId = 1
	ue.GNBAddr = sdmSrcAddr
	ue.CMState = amfctx.CMConnected
	ue.TAI = amfctx.TAI{MCC: "001", MNC: "01", TAC: 1}
	ue.TransitionTo(amfctx.GMMRegistered)
	ue.SetKgNB([32]byte{1})
	ue.SetSDMSubscriptionID(sdmSubID)
	both := sdmSlices("01-000001, 01-000002")
	ue.AllowedNSSAI, ue.SubscribedNSSAI, ue.DefaultNSSAI = slices.Clone(both), slices.Clone(both), slices.Clone(both)
	ue.SubscribedAMBR.UL, ue.SubscribedAMBR.DL = 1_000_000, 2_000_000
	ue.UEAMBRSentToRAN = true
	ue.AMData = &amfctx.AMData{}
	w.ue, w.target = ue, ue
	w.gnb = w.newGNB("gnb-serving", sdmSrcAddr, 1)
	w.gnb.UEs[1] = ue

	w.udm.sub = procedures.UDMAMSubscription{AllowedNSSAI: both, DefaultNSSAI: both,
		AMBRUplink: 1_000_000, AMBRDownlink: 2_000_000}

	w.reg = procedures.NewRegistrationHandler(w.mgr, nil, w.udm, nil, "test-amf", "001", "01", lg)
	w.reg.WithAMDataSpecLiteral(true)
	w.reg.WithNSSAASpecLiteral(true)
	w.reg.WithTimerStore(w.timers)
	w.sender = &sdmSender{sdmN2: w.srv}
	w.h = nasmsg.NewHandler(w.sender, w.reg, lg)
	w.h.SetPager(w.sender)
	w.h.SetReleaseGuardsForTest(time.Hour, time.Hour)
	w.h.SetTimerSchedulerForTest(func(d time.Duration, f func()) amfctx.TimerStopper {
		// timercfg has one-second granularity: a configured T3555 of 1 s
		// stands for the 100 ms of the scenario on the virtual clock.
		if w.timers.Effective().T3555Secs == 1 && d == time.Second {
			d = sdmT3555
		}
		return w.clk.after(d, f)
	})
	w.srv.SetNASHandler(w.h)

	var err error
	if w.sbi, err = amfsbi.New(amfsbi.Config{Address: "127.0.0.1:0"}, w.mgr, lg); err != nil {
		return err
	}
	p, err := w.profile("rel19")
	if err != nil {
		return err
	}
	w.sbi.SetProfile(p)
	w.sbi.SetSDMChangeHandler(w.h.HandleSDMChange)
	w.ts = httptest.NewServer(w.sbi.HTTPHandler())
	return nil
}

func (w *sdmWorld) close() {
	if w.gate != nil {
		close(w.gate)
		w.gate = nil
	}
	if w.ts != nil {
		w.ts.Close()
		w.ts = nil
	}
}

// settle drains the serial queue of ue, including work queued by queued work.
func (w *sdmWorld) settle(ue *amfctx.UEContext) error {
	for range 4 {
		if err := ndBarrier(ue); err != nil {
			return err
		}
	}
	return nil
}

func (w *sdmWorld) poll(what string, ok func() bool) error {
	deadline := time.Now().Add(sdmWait)
	for !ok() {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", what)
		}
		<-time.After(5 * time.Millisecond)
	}
	return w.settle(w.target)
}

// ---- NGAP / NAS decoding ---------------------------------------------------

type sdmPDU struct {
	proc int64
	gnb  string
	init *ngapType.InitiatingMessage
}

func (w *sdmWorld) pdus() ([]sdmPDU, error) {
	w.mu.Lock()
	writes := slices.Clone(w.writes)
	w.mu.Unlock()
	var out []sdmPDU
	for _, wr := range writes {
		p, err := libngap.Decoder(wr.raw)
		if err != nil {
			return nil, fmt.Errorf("undecodable NGAP PDU %x: %w", wr.raw, err)
		}
		d := sdmPDU{proc: -1, gnb: wr.gnb, init: p.InitiatingMessage}
		switch {
		case p.InitiatingMessage != nil:
			d.proc = p.InitiatingMessage.ProcedureCode.Value
		case p.UnsuccessfulOutcome != nil:
			d.proc = p.UnsuccessfulOutcome.ProcedureCode.Value
		case p.SuccessfulOutcome != nil:
			d.proc = p.SuccessfulOutcome.ProcedureCode.Value
		}
		out = append(out, d)
	}
	return out, nil
}

func (w *sdmWorld) ofProc(code int64) ([]sdmPDU, error) {
	all, err := w.pdus()
	if err != nil {
		return nil, err
	}
	var out []sdmPDU
	for _, p := range all {
		if p.proc == code {
			out = append(out, p)
		}
	}
	return out, nil
}

// nasOf returns the NAS PDU of an NGAP message and its Allowed NSSAI IE (for a
// DOWNLINK NAS TRANSPORT).
func sdmNASOf(m *ngapType.InitiatingMessage) (pdu []byte, allowed []string) {
	v := m.Value
	switch {
	case v.DownlinkNASTransport != nil:
		for _, ie := range v.DownlinkNASTransport.ProtocolIEs.List {
			if ie.Value.NASPDU != nil {
				pdu = ie.Value.NASPDU.Value
			}
			if ie.Value.AllowedNSSAI != nil {
				for _, it := range ie.Value.AllowedNSSAI.List {
					s := amfctx.SNSSAISubscribed{SST: it.SNSSAI.SST.Value[0]}
					if it.SNSSAI.SD != nil {
						s.SD = fmt.Sprintf("%x", []byte(it.SNSSAI.SD.Value))
					}
					allowed = append(allowed, sdmSliceString(s))
				}
			}
		}
	case v.InitialContextSetupRequest != nil:
		for _, ie := range v.InitialContextSetupRequest.ProtocolIEs.List {
			if ie.Value.NASPDU != nil {
				pdu = ie.Value.NASPDU.Value
			}
		}
	case v.PDUSessionResourceReleaseCommand != nil:
		for _, ie := range v.PDUSessionResourceReleaseCommand.ProtocolIEs.List {
			if ie.Value.NASPDU != nil {
				pdu = ie.Value.NASPDU.Value
			}
		}
	}
	return pdu, allowed
}

// nasMsgs decodes every downlink NAS message, verifying NIA2 and deciphering.
func (w *sdmWorld) nasMsgs() ([]sdmNAS, error) {
	all, err := w.pdus()
	if err != nil {
		return nil, err
	}
	var out []sdmNAS
	for i, p := range all {
		if p.init == nil {
			continue
		}
		pdu, allowed := sdmNASOf(p.init)
		if len(pdu) < 3 {
			continue
		}
		m := sdmNAS{write: i, proc: p.proc, sht: pdu[1] & 0x0f, inner: pdu, allowed: allowed}
		if m.sht != 0 {
			if len(pdu) < 10 {
				return nil, fmt.Errorf("short protected NAS PDU %x", pdu)
			}
			sc := w.target.SecurityCtx
			m.sqn = pdu[6]
			ok, err := nia.Verify(sc.KNASint, uint32(pdu[6]), 0x01, 0x01, pdu[6:], pdu[2:6])
			if err != nil || !ok {
				return nil, fmt.Errorf("NAS-MAC invalid on %x (%v)", pdu, err)
			}
			m.inner = pdu[7:]
			if m.sht == 2 {
				if m.inner, err = nea.NEA2(sc.KNASenc, uint32(pdu[6]), 0x01, 0x01, pdu[7:]); err != nil {
					return nil, err
				}
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func (w *sdmWorld) nasOfType(t nas.MessageType) ([]sdmNAS, error) {
	all, err := w.nasMsgs()
	if err != nil {
		return nil, err
	}
	var out []sdmNAS
	for _, m := range all {
		if m.inner[0] == nas.PDMobilityManagement && m.msgType() == t {
			out = append(out, m)
		}
	}
	return out, nil
}

// sdmIEs splits the optional IEs of a 5GMM message body: IEIs with the high
// bit set are one-octet IEs, 0x7x are TLV-E, the others TLV.
func sdmIEs(b []byte) (map[byte][]byte, error) {
	out := map[byte][]byte{}
	for len(b) > 0 {
		iei := b[0]
		if iei&0x80 != 0 {
			out[iei&0xf0] = []byte{iei}
			b = b[1:]
			continue
		}
		hdr, n := 2, 0
		if iei&0xf0 == 0x70 {
			hdr = 3
			if len(b) >= 3 {
				n = int(b[1])<<8 | int(b[2])
			}
		} else if len(b) >= 2 {
			n = int(b[1])
		}
		if len(b) < hdr+n {
			return nil, fmt.Errorf("truncated IE 0x%02x", iei)
		}
		out[iei] = b[hdr : hdr+n]
		b = b[hdr+n:]
	}
	return out, nil
}

func sdmNSSAIValue(v []byte) string {
	var out []string
	for len(v) > 1 && len(v) >= 1+int(v[0]) {
		s := amfctx.SNSSAISubscribed{SST: v[1]}
		if v[0] >= 4 {
			s.SD = fmt.Sprintf("%x", v[2:5])
		}
		out = append(out, sdmSliceString(s))
		v = v[1+int(v[0]):]
	}
	return strings.Join(out, ", ")
}

// command returns the IEs of the first CONFIGURATION UPDATE COMMAND.
func (w *sdmWorld) command() (map[byte][]byte, sdmNAS, error) {
	cmds, err := w.nasOfType(nas.MsgTypeConfigurationUpdateCommand)
	if err != nil {
		return nil, sdmNAS{}, err
	}
	if len(cmds) == 0 {
		return nil, sdmNAS{}, fmt.Errorf("no CONFIGURATION UPDATE COMMAND sent to the gNB")
	}
	ies, err := sdmIEs(cmds[0].inner[3:])
	return ies, cmds[0], err
}

// ---- uplink ----------------------------------------------------------------

func (w *sdmWorld) uplinkPDU(ue *amfctx.UEContext, plain []byte) ([]byte, error) {
	sc := ue.SecurityCtx
	count := sc.UplinkCount
	ciphered, err := nea.NEA2(sc.KNASenc, count, 0x01, 0x00, plain)
	if err != nil {
		return nil, err
	}
	in := append([]byte{byte(count)}, ciphered...)
	mac, err := nia.NIA2(sc.KNASint, count, 0x01, 0x00, in)
	if err != nil {
		return nil, err
	}
	pdu := append([]byte{nas.PDMobilityManagement, byte(nas.SecurityHeaderIntegrityProtectedAndCiphered)}, mac...)
	return append(pdu, in...), nil
}

// uplink sends a protected NAS message in UPLINK NAS TRANSPORT.
func (w *sdmWorld) uplink(ue *amfctx.UEContext, plain []byte) error {
	pdu, err := w.uplinkPDU(ue, plain)
	if err != nil {
		return err
	}
	w.srv.HandleUplinkNASTransportForTest(context.Background(), w.gnb,
		&amfngap.UplinkNASTransport{AMFUENGAPId: ue.AMFUENGAPId, RANUENGAPId: ue.RANUENGAPId, NASPdu: pdu})
	return w.settle(ue)
}

func (w *sdmWorld) uplinkMM(t nas.MessageType, body ...byte) error {
	return w.uplink(w.ue, append([]byte{nas.PDMobilityManagement, 0x00, byte(t)}, body...))
}

// uplinkSM sends a 5GSM message in UL NAS TRANSPORT (TS 24.501 §8.2.10).
func (w *sdmWorld) uplinkSM(psi byte, sm []byte, tail ...byte) error {
	body := append([]byte{0x01, byte(len(sm) >> 8), byte(len(sm))}, sm...)
	body = append(body, 0x12, psi)
	return w.uplinkMM(nas.MsgTypeULNASTransport, append(body, tail...)...)
}

// initialUE sends an INITIAL UE MESSAGE carrying a NAS PDU and the 5G-S-TMSI.
func (w *sdmWorld) initialUE(plain []byte) error {
	ue := w.ue
	if ue.GUTI == nil {
		return fmt.Errorf("UE has no 5G-GUTI")
	}
	nasPDU, err := protectUL(ue, plain)
	if err != nil {
		return err
	}
	id := w.mgr.AMFID
	t := ue.GUTI.TMSI
	plmn := ngapType.PLMNIdentity{Value: aper.OctetString{0x00, 0xf1, 0x10}}
	msg := &ngapType.InitialUEMessage{}
	add := func(ie int64, v ngapType.InitialUEMessageIEsValue) {
		msg.ProtocolIEs.List = append(msg.ProtocolIEs.List, ngapType.InitialUEMessageIEs{
			Id:          ngapType.ProtocolIEID{Value: ie},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject}, Value: v})
	}
	add(ngapType.ProtocolIEIDRANUENGAPID, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: 9}})
	add(ngapType.ProtocolIEIDNASPDU, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentNASPDU, NASPDU: &ngapType.NASPDU{Value: nasPDU}})
	add(ngapType.ProtocolIEIDUserLocationInformation, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentUserLocationInformation,
		UserLocationInformation: &ngapType.UserLocationInformation{
			Present: ngapType.UserLocationInformationPresentUserLocationInformationNR,
			UserLocationInformationNR: &ngapType.UserLocationInformationNR{
				NRCGI: ngapType.NRCGI{PLMNIdentity: plmn,
					NRCellIdentity: ngapType.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}}},
				TAI: ngapType.TAI{PLMNIdentity: plmn, TAC: ngapType.TAC{Value: aper.OctetString{0, 0, 1}}},
			}}})
	add(ngapType.ProtocolIEIDRRCEstablishmentCause, ngapType.InitialUEMessageIEsValue{
		Present:               ngapType.InitialUEMessageIEsPresentRRCEstablishmentCause,
		RRCEstablishmentCause: &ngapType.RRCEstablishmentCause{Value: ngapType.RRCEstablishmentCausePresentMoSignalling}})
	add(ngapType.ProtocolIEIDFiveGSTMSI, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentFiveGSTMSI,
		FiveGSTMSI: &ngapType.FiveGSTMSI{
			AMFSetID:   ngapType.AMFSetID{Value: aper.BitString{Bytes: []byte{byte(id.AMFSetID >> 2), byte(id.AMFSetID&3) << 6}, BitLength: 10}},
			AMFPointer: ngapType.AMFPointer{Value: aper.BitString{Bytes: []byte{id.AMFID << 2}, BitLength: 6}},
			FiveGTMSI:  ngapType.FiveGTMSI{Value: aper.OctetString{byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}},
		}})
	b, err := libngap.Encoder(ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeInitialUEMessage},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value:         ngapType.InitiatingMessageValue{Present: ngapType.InitiatingMessagePresentInitialUEMessage, InitialUEMessage: msg},
		},
	})
	if err != nil {
		return fmt.Errorf("encode INITIAL UE MESSAGE: %w", err)
	}
	w.srv.DispatchNGAPForTest(context.Background(), w.gnb, b)
	return w.settle(ue)
}

// ---- Given -----------------------------------------------------------------

func (w *sdmWorld) set(f func()) {
	w.udm.mu.Lock()
	defer w.udm.mu.Unlock()
	f()
}

func (w *sdmWorld) udmAMBR(ul, dl string) error {
	w.set(func() { w.udm.sub.AMBRUplink, w.udm.sub.AMBRDownlink = sdmKbps(ul), sdmKbps(dl) })
	return nil
}

func (w *sdmWorld) udmSlices(list string) error {
	l := sdmSlices(list)
	w.set(func() { w.udm.sub.DefaultNSSAI, w.udm.sub.AllowedNSSAI = l, l })
	return nil
}

func (w *sdmWorld) udmNoNSSAI() error {
	w.set(func() { w.udm.sub.DefaultNSSAI, w.udm.sub.AllowedNSSAI = nil, nil })
	return nil
}

func (w *sdmWorld) restrict(attr, list string) error {
	var v []string
	if err := json.Unmarshal([]byte(list), &v); err != nil {
		return fmt.Errorf("list %q: %w", list, err)
	}
	var err error
	w.set(func() {
		switch attr {
		case "ratRestrictions":
			w.udm.sub.RATRestrictions = v
		case "primaryRatRestrictions":
			w.udm.sub.PrimaryRATRestrictions = &v
		case "allowedRATs":
			w.udm.sub.AllowedRATs = &v
		case "coreNetworkTypeRestrictions":
			w.udm.sub.CoreNetworkTypeRestrictions = v
		default:
			err = fmt.Errorf("unknown attribute %q", attr)
		}
	})
	return err
}

func (w *sdmWorld) udmSlicesAndRestriction(list, attr, values string) error {
	if err := w.udmSlices(list); err != nil {
		return err
	}
	return w.restrict(attr, values)
}

func (w *sdmWorld) idle() error {
	w.ue.Lock()
	w.ue.CMState, w.ue.GNBAddr, w.ue.UEAMBRSentToRAN = amfctx.CMIdle, "", false
	w.ue.Unlock()
	delete(w.gnb.UEs, 1)
	return nil
}

func (w *sdmWorld) addSession(psi int, slice string) {
	w.ue.Lock()
	defer w.ue.Unlock()
	w.ue.PDUSessions[uint8(psi)] = &amfctx.PDUSession{PDUSessionID: uint8(psi), DNN: "internet",
		SNSSAI: sdmSlice(slice), SMFInstanceID: ntsrRef(psi), N2SmTransfer: []byte{1, 2, 3}}
}

func (w *sdmWorld) sessionOn(psi int, slice string) error {
	w.addSession(psi, slice)
	return nil
}

func (w *sdmWorld) twoSessions(a int, sa string, b int, sb string) error {
	w.addSession(a, sa)
	w.addSession(b, sb)
	return nil
}

func (w *sdmWorld) busyQueue() error {
	gate := make(chan struct{})
	w.gate = gate
	w.ue.EnqueueSerial(func() { <-gate })
	return nil
}

func (w *sdmWorld) releaseQueue() error {
	close(w.gate)
	w.gate = nil
	return w.settle(w.ue)
}

func (w *sdmWorld) handoverPending() error {
	w.tgt = w.newGNB("gnb-target", sdmTgtAddr, 2)
	w.addSession(1, "01-000001")
	w.srv.HandleHandoverRequiredForTest(context.Background(), w.gnb, &amfngap.HandoverRequiredMsg{
		AMFUENGAPId: w.ue.AMFUENGAPId, RANUENGAPId: w.ue.RANUENGAPId,
		TargetGlobalRANNodeID: w.tgt.GlobalGNBID, SourceToTargetTransparentContainer: []byte{9},
	})
	if err := w.settle(w.ue); err != nil {
		return err
	}
	if !w.srv.HasPendingN2HandoverForTest(w.ue.AMFUENGAPId) {
		return fmt.Errorf("the N2 handover is not pending")
	}
	req, err := w.ofProc(ngapType.ProcedureCodeHandoverResourceAllocation)
	if err != nil || len(req) != 1 || req[0].gnb != sdmTgtAddr {
		return fmt.Errorf("no HANDOVER REQUEST at the target gNB (%d, %v)", len(req), err)
	}
	return nil
}

// endHandover: the target answers HANDOVER FAILURE (TS 38.413 §8.4.2.3); the UE
// stays on the source gNB, and the deferred refresh's re-check fires.
func (w *sdmWorld) endHandover() error {
	b, err := amfngap.BuildHandoverFailureForTest(w.ue.AMFUENGAPId, &ngapType.Cause{
		Present: ngapType.CausePresentMisc, Misc: &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}}, nil)
	if err != nil {
		return err
	}
	w.srv.DispatchNGAPForTest(context.Background(), w.tgt, b)
	if err := w.poll("the end of the handover", func() bool {
		return !w.srv.HasPendingN2HandoverForTest(w.ue.AMFUENGAPId)
	}); err != nil {
		return err
	}
	if err := w.clk.advance(nasmsg.SDMRefreshDeferralInterval, w.ue); err != nil {
		return err
	}
	return w.settle(w.ue)
}

func (w *sdmWorld) removeUE() error {
	w.mgr.Remove(context.Background(), w.ue)
	if err := w.settle(w.ue); err != nil {
		return err
	}
	// Messages caused by the removal itself (handover abort) are not the refresh's.
	w.mu.Lock()
	w.baseline = len(w.writes)
	w.mu.Unlock()
	w.smfBase = w.sender.smfCalls()
	return nil
}

func (w *sdmWorld) rel17() error {
	p, err := w.profile("rel17")
	if err != nil {
		return err
	}
	w.sbi.SetProfile(p)
	w.reg.WithAMDataSpecLiteral(false)
	w.reg.WithNSSAASpecLiteral(false)
	w.ue.AMData = nil
	w.snapshot = w.contextDump()
	return nil
}

func (w *sdmWorld) contextDump() string {
	ue := w.ue
	ue.Lock()
	defer ue.Unlock()
	return fmt.Sprintf("%v %v %v %v %v %v %q %v %v", ue.State, ue.AllowedNSSAI, ue.SubscribedNSSAI,
		ue.DefaultNSSAI, ue.SubscribedAMBR, ue.AMData, ue.GPSI, ue.UEAMBRSentToRAN, ue.ConfigUpdate)
}

func (w *sdmWorld) t3555Configured() error {
	w.timers.Set(timercfg.Values{T3555Secs: 1})
	w.h.SetReleaseGuardsForTest(time.Hour, 100*time.Millisecond)
	return nil
}

// ---- When: notifications ---------------------------------------------------

func (w *sdmWorld) post(body []byte) error {
	w.lastBody = body
	req, err := http.NewRequest(http.MethodPost, w.ts.URL+amfsbi.UDMSDMCallbackPath, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: ndWait}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	w.answers = append(w.answers, sdmAnswer{resp.StatusCode, resp.Header.Get("Content-Type"), string(raw)})
	if w.gate != nil {
		return nil
	}
	return w.settle(w.ue)
}

func sdmResource(supi, resource string) string {
	return "https://udm.5gc.local:8003/nudm-sdm/v2/" + supi + "/" + resource
}

func sdmBody(shape, op, path, supi, resource, subID string) []byte {
	body := map[string]any{}
	if subID != "" {
		body["subscriptionId"] = subID
	}
	switch shape {
	case "resourceChanges":
		if resource != "am-data" {
			path = sdmResource(supi, resource)
		}
		body["resourceChanges"] = []any{map[string]any{"changeType": op, "resourcePath": path}}
	default:
		c := map[string]any{"op": op, "path": path}
		if op == "ADD" || op == "REPLACE" {
			c["newValue"] = map[string]any{}
		}
		if op == "MOVE" {
			c["from"] = path
		}
		body["notifyItems"] = []any{map[string]any{"resourceId": sdmResource(supi, resource), "changes": []any{c}}}
	}
	raw, _ := json.Marshal(body)
	return raw
}

func (w *sdmWorld) notify(op, path string) error {
	return w.post(sdmBody("notifyItems", op, path, sdmSUPI, "am-data", sdmSubID))
}

func (w *sdmWorld) notifyShape(op, shape string) error {
	return w.post(sdmBody(shape, op, "/subscribedUeAmbr", sdmSUPI, "am-data", sdmSubID))
}

func (w *sdmWorld) notifyPathShape(op, path, shape string) error {
	return w.post(sdmBody(shape, op, path, sdmSUPI, "am-data", sdmSubID))
}

func (w *sdmWorld) notifyResource(op, resource string) error {
	return w.post(sdmBody("notifyItems", op, "/x", sdmSUPI, resource, sdmSubID))
}

func (w *sdmWorld) notifyAgain() error { return w.post(w.lastBody) }

func (w *sdmWorld) notifyTen() error {
	for range 10 {
		if err := w.notify("REPLACE", "/subscribedUeAmbr"); err != nil {
			return err
		}
	}
	return nil
}

func (w *sdmWorld) notifyTarget(target string) error {
	supi, sub := sdmSUPI, sdmSubID
	switch target {
	case "an unknown subscriptionId":
		sub = "sdm-unknown"
	case `the current subscriptionId and the SUPI "imsi-001010000000009"`:
		supi = "imsi-001010000000009"
	case `no subscriptionId and the unknown SUPI "imsi-001010000000009"`:
		supi, sub = "imsi-001010000000009", ""
	default:
		return fmt.Errorf("unknown target %q", target)
	}
	return w.post(sdmBody("notifyItems", "REPLACE", "/nssai", supi, "am-data", sub))
}

func (w *sdmWorld) notifyDefect(defect string) error {
	item := func(change string) string {
		return `{"subscriptionId":"sdm-1","notifyItems":[{"resourceId":"` + sdmResource(sdmSUPI, "am-data") +
			`","changes":[` + change + `]}]}`
	}
	bodies := map[string]string{
		"truncated JSON": `{"notifyItems":[`,
		`neither "notifyItems" nor "resourceChanges"`: `{"subscriptionId":"sdm-1"}`,
		`a notify item without "resourceId"`:          `{"subscriptionId":"sdm-1","notifyItems":[{"changes":[{"op":"REMOVE","path":"/nssai"}]}]}`,
		`a change without "op"`:                       item(`{"path":"/nssai","newValue":{}}`),
		`a change without "path"`:                     item(`{"op":"REPLACE","newValue":{}}`),
		`a "MOVE" change without "from"`:              item(`{"op":"MOVE","path":"/nssai"}`),
		`an "ADD" change without the "newValue" key`:  item(`{"op":"ADD","path":"/nssai"}`),
	}
	b, ok := bodies[defect]
	if !ok {
		return fmt.Errorf("unknown defect %q", defect)
	}
	return w.post([]byte(b))
}

// ---- When: gNB -------------------------------------------------------------

func (w *sdmWorld) answerModification(failed bool) error {
	if err := w.poll("a UE CONTEXT MODIFICATION REQUEST", func() bool {
		l, _ := w.ofProc(ngapType.ProcedureCodeUEContextModification)
		return len(l) > 0
	}); err != nil {
		return err
	}
	ignore := ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore}
	reject := ngapType.Criticality{Value: ngapType.CriticalityPresentReject}
	code := ngapType.ProcedureCode{Value: ngapType.ProcedureCodeUEContextModification}
	amfID := &ngapType.AMFUENGAPID{Value: w.ue.AMFUENGAPId}
	ran := &ngapType.RANUENGAPID{Value: w.ue.RANUENGAPId}
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome,
		SuccessfulOutcome: &ngapType.SuccessfulOutcome{ProcedureCode: code, Criticality: reject,
			Value: ngapType.SuccessfulOutcomeValue{
				Present: ngapType.SuccessfulOutcomePresentUEContextModificationResponse,
				UEContextModificationResponse: &ngapType.UEContextModificationResponse{
					ProtocolIEs: ngapType.ProtocolIEContainerUEContextModificationResponseIEs{List: []ngapType.UEContextModificationResponseIEs{
						{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFUENGAPID}, Criticality: ignore,
							Value: ngapType.UEContextModificationResponseIEsValue{Present: ngapType.UEContextModificationResponseIEsPresentAMFUENGAPID, AMFUENGAPID: amfID}},
						{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID}, Criticality: ignore,
							Value: ngapType.UEContextModificationResponseIEsValue{Present: ngapType.UEContextModificationResponseIEsPresentRANUENGAPID, RANUENGAPID: ran}},
					}}}}}}
	if failed {
		pdu = ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentUnsuccessfulOutcome,
			UnsuccessfulOutcome: &ngapType.UnsuccessfulOutcome{ProcedureCode: code, Criticality: reject,
				Value: ngapType.UnsuccessfulOutcomeValue{
					Present: ngapType.UnsuccessfulOutcomePresentUEContextModificationFailure,
					UEContextModificationFailure: &ngapType.UEContextModificationFailure{
						ProtocolIEs: ngapType.ProtocolIEContainerUEContextModificationFailureIEs{List: []ngapType.UEContextModificationFailureIEs{
							{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFUENGAPID}, Criticality: ignore,
								Value: ngapType.UEContextModificationFailureIEsValue{Present: ngapType.UEContextModificationFailureIEsPresentAMFUENGAPID, AMFUENGAPID: amfID}},
							{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID}, Criticality: ignore,
								Value: ngapType.UEContextModificationFailureIEsValue{Present: ngapType.UEContextModificationFailureIEsPresentRANUENGAPID, RANUENGAPID: ran}},
							{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDCause}, Criticality: ignore,
								Value: ngapType.UEContextModificationFailureIEsValue{Present: ngapType.UEContextModificationFailureIEsPresentCause,
									Cause: &ngapType.Cause{Present: ngapType.CausePresentRadioNetwork, RadioNetwork: &ngapType.CauseRadioNetwork{}}}},
						}}}}}}
	}
	b, err := libngap.Encoder(pdu)
	if err != nil {
		return err
	}
	w.srv.DispatchNGAPForTest(context.Background(), w.gnb, b)
	return w.settle(w.ue)
}

func (w *sdmWorld) gnbResponse() error { return w.answerModification(false) }

func (w *sdmWorld) gnbOutcome(outcome string) error {
	if outcome == "answers UE CONTEXT MODIFICATION FAILURE" {
		return w.answerModification(true)
	}
	if outcome != "does not answer before the supervision timer" {
		return fmt.Errorf("unknown outcome %q", outcome)
	}
	return w.poll("the supervision expiry", func() bool {
		return sdmCounter("UEContextModification", "FAILURE") > w.before["UEContextModification/FAILURE"]
	})
}

func (w *sdmWorld) releaseComplete() error {
	b, err := buildReleaseComplete(w.ue.AMFUENGAPId, w.ue.RANUENGAPId)
	if err != nil {
		return err
	}
	w.srv.DispatchNGAPForTest(context.Background(), w.gnb, b)
	return w.settle(w.ue)
}

// ---- When: UE --------------------------------------------------------------

func (w *sdmWorld) nextResourceSetup() error {
	if err := w.sender.SendPDUSessionResourceSetupRequest(w.ue, 1, []byte{0x7e}, []byte{1, 2, 3}); err != nil {
		return err
	}
	return nil
}

func (w *sdmWorld) serviceRequestSession() error {
	w.addSession(1, "01-000001")
	return w.initialUE(buildServiceRequest(1, w.ue.GUTI.TMSI, []uint8{1}))
}

func (w *sdmWorld) serviceRequestULDS(psi int) error {
	return w.initialUE(buildServiceRequest(1, w.ue.GUTI.TMSI, []uint8{uint8(psi)}))
}

func (w *sdmWorld) mobilityRegistration() error {
	t := w.ue.GUTI.TMSI
	body := []byte{0x12, 0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0x02, 0x00, 0x01,
		byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}
	return w.initialUE(append([]byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeRegistrationRequest)}, body...))
}

func (w *sdmWorld) registrationCompleteUE() error {
	return w.uplinkMM(nas.MsgTypeRegistrationComplete)
}

func (w *sdmWorld) cucComplete() error {
	return w.uplinkMM(nas.MsgTypeConfigurationUpdateComplete)
}

func (w *sdmWorld) releaseSessionComplete(psi int) error {
	return w.uplinkSM(byte(psi), []byte{nas.PDGroupSessionManagement, byte(psi), 0x00,
		byte(nas.MsgTypePDUSessionReleaseComplete)})
}

func (w *sdmWorld) neverCompletes() error { return nil }

func (w *sdmWorld) establishmentRejected() error {
	before := 0
	if l, err := w.nasOfType(nas.MsgTypeDLNASTransport); err == nil {
		before = len(l)
	} else {
		return err
	}
	sm := []byte{nas.PDGroupSessionManagement, 3, 1, byte(nas.MsgTypePDUSessionEstablishmentRequest), 0xff, 0xff}
	if err := w.uplinkSM(3, sm, 0x81, 0x22, 0x04, 0x01, 0x00, 0x00, 0x01); err != nil {
		return err
	}
	l, err := w.nasOfType(nas.MsgTypeDLNASTransport)
	if err != nil {
		return err
	}
	if len(l) != before+1 || !bytes.Contains(l[len(l)-1].inner, sm) || !bytes.Contains(l[len(l)-1].inner, []byte{0x58, 90}) {
		return fmt.Errorf("want the request returned in DL NAS TRANSPORT with 5GMM cause 90, got %d messages", len(l)-before)
	}
	if w.sender.creates != 0 {
		return fmt.Errorf("the AMF asked the SMF to create an SM context")
	}
	return nil
}

func (w *sdmWorld) udm2(supi, attr, values string) error {
	if supi != "imsi-001010000000002" {
		return fmt.Errorf("unexpected SUPI %q", supi)
	}
	return w.restrict(attr, values)
}

// initialRegistration runs the last leg of a non-emergency initial registration
// (SECURITY MODE COMPLETE -> Nudm), where am-data is read (TS 23.502 §4.2.2.2.2 step 14).
func (w *sdmWorld) initialRegistration(supi string) error {
	ue := w.mgr.AllocateUEContext(2)
	w.mgr.SetSUPI(ue, supi)
	w.secureContext(ue)
	ue.RANUENGAPId, ue.GNBAddr, ue.CMState = 2, sdmSrcAddr, amfctx.CMConnected
	ue.TAI = amfctx.TAI{MCC: "001", MNC: "01", TAC: 1}
	ue.RegistrationType = byte(nas.RegistrationTypeInitial)
	ue.TransitionTo(amfctx.GMMCommonProcedureInitiated)
	ue.SetRegStage(amfctx.RegStageSMC)
	w.gnb.UEs[2] = ue
	w.target = ue
	return w.uplink(ue, []byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeSecurityModeComplete)})
}

// ---- Then ------------------------------------------------------------------

func (w *sdmWorld) answered(a sdmAnswer) error {
	if a.status != http.StatusNoContent || a.body != "" {
		return fmt.Errorf("callback answer %d %q, want 204 with an empty body", a.status, a.body)
	}
	return nil
}

func (w *sdmWorld) answer204() error {
	if len(w.answers) != 1 {
		return fmt.Errorf("%d answers", len(w.answers))
	}
	return w.answered(w.answers[0])
}

func (w *sdmWorld) allAnswers(n int) error {
	if len(w.answers) != n {
		return fmt.Errorf("%d answers, want %d", len(w.answers), n)
	}
	for _, a := range w.answers {
		if a.status != http.StatusNoContent {
			return fmt.Errorf("callback answer %d %q", a.status, a.body)
		}
	}
	return nil
}

func (w *sdmWorld) both204() error { return w.allAnswers(2) }

func (w *sdmWorld) problem(status int, ctype, cause string) error {
	if len(w.answers) != 1 {
		return fmt.Errorf("%d answers", len(w.answers))
	}
	a := w.answers[0]
	var pd amfsbi.ProblemDetails
	if err := json.Unmarshal([]byte(a.body), &pd); err != nil {
		return fmt.Errorf("body is not ProblemDetails: %q", a.body)
	}
	if a.status != status || a.ctype != ctype || pd.Cause != cause {
		return fmt.Errorf("answer %d %q cause %q, want %d %q %q", a.status, a.ctype, pd.Cause, status, ctype, cause)
	}
	return nil
}

func (w *sdmWorld) gets() []string {
	w.udm.mu.Lock()
	defer w.udm.mu.Unlock()
	return slices.Clone(w.udm.gets)
}

func (w *sdmWorld) oneGet(supi string) error {
	if g := w.gets(); len(g) != 1 || g[0] != supi {
		return fmt.Errorf("Nudm_SDM_Get for am-data = %v, want exactly [%s]", g, supi)
	}
	return nil
}

func (w *sdmWorld) noGet() error {
	if g := w.gets(); len(g) != 0 {
		return fmt.Errorf("Nudm_SDM_Get sent: %v", g)
	}
	return nil
}

// modification returns the single UE CONTEXT MODIFICATION REQUEST.
func (w *sdmWorld) modification() (ids []int64, ul, dl int64, gnb string, err error) {
	l, err := w.ofProc(ngapType.ProcedureCodeUEContextModification)
	if err != nil {
		return nil, 0, 0, "", err
	}
	if len(l) != 1 || l[0].init == nil || l[0].init.Value.UEContextModificationRequest == nil {
		return nil, 0, 0, "", fmt.Errorf("gNB received %d UE CONTEXT MODIFICATION REQUESTs, want exactly 1", len(l))
	}
	for _, ie := range l[0].init.Value.UEContextModificationRequest.ProtocolIEs.List {
		ids = append(ids, ie.Id.Value)
		if v := ie.Value.AMFUENGAPID; v != nil && v.Value != w.ue.AMFUENGAPId {
			return nil, 0, 0, "", fmt.Errorf("AMF UE NGAP ID %d", v.Value)
		}
		if v := ie.Value.RANUENGAPID; v != nil && v.Value != w.ue.RANUENGAPId {
			return nil, 0, 0, "", fmt.Errorf("RAN UE NGAP ID %d", v.Value)
		}
		if a := ie.Value.UEAggregateMaximumBitRate; a != nil {
			ul, dl = a.UEAggregateMaximumBitRateUL.Value, a.UEAggregateMaximumBitRateDL.Value
		}
	}
	return ids, ul, dl, l[0].gnb, nil
}

func (w *sdmWorld) modificationCode(code int) error {
	if code != 40 {
		return fmt.Errorf("unexpected procedure code %d", code)
	}
	_, _, _, _, err := w.modification()
	return err
}

func (w *sdmWorld) modificationIEs() error {
	ids, _, _, _, err := w.modification()
	if err != nil {
		return err
	}
	want := []int64{ngapType.ProtocolIEIDAMFUENGAPID, ngapType.ProtocolIEIDRANUENGAPID,
		ngapType.ProtocolIEIDUEAggregateMaximumBitRate}
	if !slices.Equal(ids, want) {
		return fmt.Errorf("IE ids %v, want %v", ids, want)
	}
	return nil
}

func (w *sdmWorld) modificationAMBR(ulWant, dlWant int64) error {
	_, ul, dl, _, err := w.modification()
	if err != nil {
		return err
	}
	if ul != ulWant || dl != dlWant {
		return fmt.Errorf("UE-AMBR %d/%d bit/s, want %d/%d", ul, dl, ulWant, dlWant)
	}
	return nil
}

func (w *sdmWorld) servingModification(ul, dl int64) error {
	if err := w.modificationAMBR(ul, dl); err != nil {
		return err
	}
	_, _, _, gnb, err := w.modification()
	if err != nil {
		return err
	}
	if gnb != w.ue.GNBAddr {
		return fmt.Errorf("request sent to %s, the UE is served by %s", gnb, w.ue.GNBAddr)
	}
	return nil
}

func (w *sdmWorld) contextAMBR(ul, dl, sent string) error {
	w.ue.Lock()
	defer w.ue.Unlock()
	if w.ue.SubscribedAMBR.UL != sdmKbps(ul) || w.ue.SubscribedAMBR.DL != sdmKbps(dl) ||
		w.ue.UEAMBRSentToRAN != (sent == "sent") {
		return fmt.Errorf("context UE-AMBR %d/%d kbps sentToRAN=%v", w.ue.SubscribedAMBR.UL,
			w.ue.SubscribedAMBR.DL, w.ue.UEAMBRSentToRAN)
	}
	return nil
}

func (w *sdmWorld) noSecondModification() error {
	if err := w.settle(w.ue); err != nil {
		return err
	}
	_, _, _, _, err := w.modification()
	return err
}

func (w *sdmWorld) exactlyModifications(n int) error {
	l, err := w.ofProc(ngapType.ProcedureCodeUEContextModification)
	if err != nil {
		return err
	}
	if len(l) != n {
		return fmt.Errorf("%d UE CONTEXT MODIFICATION REQUESTs, want %d", len(l), n)
	}
	return nil
}

func (w *sdmWorld) setupAMBR(ulWant, dlWant int64) error {
	l, err := w.ofProc(ngapType.ProcedureCodePDUSessionResourceSetup)
	if err != nil {
		return err
	}
	if len(l) != 1 || l[0].init == nil {
		return fmt.Errorf("%d PDU SESSION RESOURCE SETUP REQUESTs, want 1", len(l))
	}
	for _, ie := range l[0].init.Value.PDUSessionResourceSetupRequest.ProtocolIEs.List {
		if a := ie.Value.UEAggregateMaximumBitRate; a != nil {
			if a.UEAggregateMaximumBitRateUL.Value != ulWant || a.UEAggregateMaximumBitRateDL.Value != dlWant {
				return fmt.Errorf("UE-AMBR %d/%d", a.UEAggregateMaximumBitRateUL.Value, a.UEAggregateMaximumBitRateDL.Value)
			}
			return nil
		}
	}
	return fmt.Errorf("PDU SESSION RESOURCE SETUP REQUEST has no UE-AMBR IE")
}

func (w *sdmWorld) icsAMBR(ulWant, dlWant int64) error {
	l, err := w.ofProc(ngapType.ProcedureCodeInitialContextSetup)
	if err != nil {
		return err
	}
	if len(l) != 1 || l[0].init == nil {
		return fmt.Errorf("%d INITIAL CONTEXT SETUP REQUESTs, want 1", len(l))
	}
	for _, ie := range l[0].init.Value.InitialContextSetupRequest.ProtocolIEs.List {
		if a := ie.Value.UEAggregateMaximumBitRate; a != nil {
			if a.UEAggregateMaximumBitRateUL.Value != ulWant || a.UEAggregateMaximumBitRateDL.Value != dlWant {
				return fmt.Errorf("UE-AMBR %d/%d", a.UEAggregateMaximumBitRateUL.Value, a.UEAggregateMaximumBitRateDL.Value)
			}
			return nil
		}
	}
	return fmt.Errorf("INITIAL CONTEXT SETUP REQUEST has no UE-AMBR IE")
}

func (w *sdmWorld) noNAS() error {
	l, err := w.nasMsgs()
	if err != nil {
		return err
	}
	if len(l) != 0 {
		return fmt.Errorf("the UE received %d NAS messages, first %x", len(l), l[0].inner)
	}
	return nil
}

func (w *sdmWorld) counted(n int, proc, result string) error {
	if got := sdmCounter(proc, result) - w.before[proc+"/"+result]; got != float64(n) {
		return fmt.Errorf("%s/%s counted %v times, want %d", proc, result, got, n)
	}
	return nil
}

func (w *sdmWorld) noPagingNoModification() error {
	for _, code := range []int64{ngapType.ProcedureCodePaging, ngapType.ProcedureCodeUEContextModification} {
		l, err := w.ofProc(code)
		if err != nil {
			return err
		}
		if len(l) != 0 {
			return fmt.Errorf("NGAP procedure %d sent %d times", code, len(l))
		}
	}
	if w.sender.paged != 0 {
		return fmt.Errorf("paging requested")
	}
	return nil
}

func (w *sdmWorld) securityHeader(sht int) error {
	_, m, err := w.command()
	if err != nil {
		return err
	}
	if int(m.sht) != sht {
		return fmt.Errorf("security header type %d", m.sht)
	}
	return nil
}

func (w *sdmWorld) indications(cui, nsi string) error {
	ies, _, err := w.command()
	if err != nil {
		return err
	}
	got := func(k byte) string { return fmt.Sprintf("%X", ies[k]) }
	if got(0xd0) != cui || got(0x90) != nsi {
		return fmt.Errorf("Configuration update indication %s, Network slicing indication %s", got(0xd0), got(0x90))
	}
	return nil
}

func (w *sdmWorld) indicationsWithCUI(nsi string, cui string) error { return w.indications(cui, nsi) }

func (w *sdmWorld) commandNSSAI(allowed, configured string) error {
	ies, _, err := w.command()
	if err != nil {
		return err
	}
	if a, c := sdmNSSAIValue(ies[0x15]), sdmNSSAIValue(ies[0x31]); a != allowed || c != configured {
		return fmt.Errorf("Allowed %q Configured %q, want %q / %q", a, c, allowed, configured)
	}
	return nil
}

func (w *sdmWorld) commandConfiguredOnly(configured string) error {
	ies, _, err := w.command()
	if err != nil {
		return err
	}
	if _, ok := ies[0x15]; ok || sdmNSSAIValue(ies[0x31]) != configured {
		return fmt.Errorf("Allowed present=%v Configured %q", ok, sdmNSSAIValue(ies[0x31]))
	}
	return nil
}

func (w *sdmWorld) commandAllowedAndCUI(allowed, cui string) error {
	ies, _, err := w.command()
	if err != nil {
		return err
	}
	if a, c := sdmNSSAIValue(ies[0x15]), fmt.Sprintf("%X", ies[0xd0]); a != allowed || c != cui {
		return fmt.Errorf("Allowed %q indication %s", a, c)
	}
	return nil
}

func (w *sdmWorld) noRejectedNSSAI() error {
	ies, _, err := w.command()
	if err != nil {
		return err
	}
	for _, k := range []byte{0x11, 0x68} {
		if _, ok := ies[k]; ok {
			return fmt.Errorf("command carries IE 0x%02x", k)
		}
	}
	return nil
}

func (w *sdmWorld) transportAllowed(want string) error {
	_, m, err := w.command()
	if err != nil {
		return err
	}
	if got := strings.Join(m.allowed, ", "); m.proc != ngapType.ProcedureCodeDownlinkNASTransport || got != want {
		return fmt.Errorf("NGAP procedure %d Allowed NSSAI IE %q, want DOWNLINK NAS TRANSPORT with %q", m.proc, got, want)
	}
	return nil
}

func (w *sdmWorld) transportNoAllowed() error {
	_, m, err := w.command()
	if err != nil {
		return err
	}
	if m.proc != ngapType.ProcedureCodeDownlinkNASTransport || m.allowed != nil {
		return fmt.Errorf("procedure %d Allowed NSSAI IE %v", m.proc, m.allowed)
	}
	return nil
}

func (w *sdmWorld) t3555Running() error {
	if !w.ue.UCUTimerRunning() {
		return fmt.Errorf("T3555 is not running")
	}
	return nil
}

func (w *sdmWorld) t3555Stopped() error {
	if w.ue.UCUTimerRunning() {
		return fmt.Errorf("T3555 is still running")
	}
	return nil
}

func (w *sdmWorld) noReleaseAtAll() error {
	for _, code := range []int64{ngapType.ProcedureCodePDUSessionResourceRelease, ngapType.ProcedureCodeUEContextRelease} {
		l, err := w.ofProc(code)
		if err != nil {
			return err
		}
		if len(l) != 0 {
			return fmt.Errorf("NGAP procedure %d sent", code)
		}
	}
	if r := w.sender.releases(); len(r) != 0 {
		return fmt.Errorf("SM contexts released: %v", r)
	}
	return nil
}

func (w *sdmWorld) noSessionReleaseYet() error {
	l, err := w.ofProc(ngapType.ProcedureCodePDUSessionResourceRelease)
	if err != nil {
		return err
	}
	if len(l) != 0 || len(w.sender.releases()) != 0 {
		return fmt.Errorf("%d release commands, SMF releases %v before the COMPLETE", len(l), w.sender.releases())
	}
	return nil
}

func (w *sdmWorld) noSMReleaseYet() error {
	if r := w.sender.releases(); len(r) != 0 {
		return fmt.Errorf("SM contexts released: %v", r)
	}
	return nil
}

func (w *sdmWorld) releaseCommandFor(psi, cause int) error {
	l, err := w.nasOfType(nas.MsgTypeDLNASTransport)
	if err != nil {
		return err
	}
	var got []string
	for _, m := range l {
		b := m.inner
		if len(b) >= 11 && b[6] == nas.PDGroupSessionManagement && b[9] == byte(nas.MsgTypePDUSessionReleaseCommand) {
			got = append(got, fmt.Sprintf("%d/%d", b[7], b[10]))
		}
	}
	if want := fmt.Sprintf("%d/%d", psi, cause); len(got) != 1 || got[0] != want {
		return fmt.Errorf("PDU SESSION RELEASE COMMANDs (psi/cause) = %v, want [%s]", got, want)
	}
	return nil
}

func (w *sdmWorld) oneSMRelease(psi int, cause string) error {
	want := sdmSMFRelease{ntsrRef(psi), cause}
	_ = w.poll("the SM context release", func() bool { return len(w.sender.releases()) > 0 })
	if r := w.sender.releases(); len(r) != 1 || r[0] != want {
		return fmt.Errorf("SM context releases = %v, want [%v]", r, want)
	}
	return nil
}

func (w *sdmWorld) sessionKept(psi int) error {
	w.ue.Lock()
	defer w.ue.Unlock()
	if _, ok := w.ue.PDUSessions[uint8(psi)]; !ok {
		return fmt.Errorf("PDU session %d is gone", psi)
	}
	return nil
}

func (w *sdmWorld) nasKept() error {
	l, err := w.ofProc(ngapType.ProcedureCodeUEContextRelease)
	if err != nil {
		return err
	}
	cmds, err := w.nasOfType(nas.MsgTypeConfigurationUpdateCommand)
	if err != nil {
		return err
	}
	if len(l) != 0 || len(cmds) != 1 || w.ue.CMState != amfctx.CMConnected {
		return fmt.Errorf("release commands %d, CONFIGURATION UPDATE COMMANDs %d, CM %v", len(l), len(cmds), w.ue.CMState)
	}
	ies, _, err := w.command()
	if err != nil {
		return err
	}
	if v := ies[0xd0]; len(v) != 1 || v[0]&0x02 != 0 {
		return fmt.Errorf("registration requested: %X", v)
	}
	return nil
}

func (w *sdmWorld) contextAllowedEmpty() error { return w.contextAllowed("") }

func (w *sdmWorld) contextAllowed(want string) error {
	w.ue.Lock()
	defer w.ue.Unlock()
	var got []string
	for _, s := range w.ue.AllowedNSSAI {
		got = append(got, sdmSliceString(s))
	}
	if strings.Join(got, ", ") != want {
		return fmt.Errorf("Allowed NSSAI %v, want %q", got, want)
	}
	return nil
}

func (w *sdmWorld) contextReleaseCommand(cause string) error {
	if cause != "normal-release" {
		return fmt.Errorf("unexpected cause %q", cause)
	}
	l, err := w.ofProc(ngapType.ProcedureCodeUEContextRelease)
	if err != nil {
		return err
	}
	if len(l) != 1 || l[0].init == nil {
		return fmt.Errorf("%d UE CONTEXT RELEASE COMMANDs", len(l))
	}
	for _, ie := range l[0].init.Value.UEContextReleaseCommand.ProtocolIEs.List {
		if c := ie.Value.Cause; c != nil {
			if c.Present != ngapType.CausePresentNas || c.Nas == nil || c.Nas.Value != ngapType.CauseNasPresentNormalRelease {
				return fmt.Errorf("cause %+v", c)
			}
			return nil
		}
	}
	return fmt.Errorf("no Cause IE")
}

func (w *sdmWorld) dereg(cause int) (*nas.DeregistrationRequestNW, error) {
	l, err := w.nasOfType(nas.MsgTypeDeregistrationRequestNW)
	if err != nil {
		return nil, err
	}
	if len(l) != 1 {
		return nil, fmt.Errorf("%d DEREGISTRATION REQUESTs, want 1", len(l))
	}
	req, err := nas.DecodeDeregistrationRequestNW(l[0].inner[3:])
	if err != nil {
		return nil, err
	}
	if int(req.Cause5GMM) != cause || req.ReregistrationRequired || req.AccessType != 1 || l[0].sht != 2 {
		return nil, fmt.Errorf("cause %d rereg %v access %d SHT %d", req.Cause5GMM, req.ReregistrationRequired,
			req.AccessType, l[0].sht)
	}
	return req, nil
}

func (w *sdmWorld) deregWithCause(cause int) error {
	_, err := w.dereg(cause)
	return err
}

func (w *sdmWorld) rejectedList(list, cause string) error {
	if cause != "not available in the current PLMN or SNPN" {
		return fmt.Errorf("unexpected cause text %q", cause)
	}
	req, err := w.dereg(62)
	if err != nil {
		return err
	}
	var got []string
	for _, r := range req.RejectedNSSAI {
		if r.Cause != nas.RejectedCauseNotAvailableInPLMN {
			return fmt.Errorf("rejected cause %d", r.Cause)
		}
		got = append(got, fmt.Sprintf("%02x-%06x", r.SNSSAI.SST, r.SNSSAI.SD))
	}
	if strings.Join(got, ", ") != list {
		return fmt.Errorf("Rejected NSSAI %v, want %q", got, list)
	}
	return nil
}

func (w *sdmWorld) noCommand() error {
	l, err := w.nasOfType(nas.MsgTypeConfigurationUpdateCommand)
	if err != nil {
		return err
	}
	if len(l) != 0 {
		return fmt.Errorf("%d CONFIGURATION UPDATE COMMANDs", len(l))
	}
	return nil
}

func (w *sdmWorld) commandsWithIncreasingCount(n int) error {
	for i := 1; i < n; i++ {
		if err := w.clk.advance(sdmT3555, w.ue); err != nil {
			return err
		}
	}
	return w.commandCount(n)
}

func (w *sdmWorld) commandCount(n int) error {
	l, err := w.nasOfType(nas.MsgTypeConfigurationUpdateCommand)
	if err != nil {
		return err
	}
	if len(l) != n {
		return fmt.Errorf("%d CONFIGURATION UPDATE COMMANDs, want %d", len(l), n)
	}
	for i := 1; i < len(l); i++ {
		if l[i].sqn <= l[i-1].sqn || !bytes.Equal(l[i].inner, l[0].inner) {
			return fmt.Errorf("transmission %d: COUNT %d after %d, content %x", i, l[i].sqn, l[i-1].sqn, l[i].inner)
		}
	}
	return nil
}

func (w *sdmWorld) noSixth() error {
	for range 3 {
		if err := w.clk.advance(sdmT3555, w.ue); err != nil {
			return err
		}
	}
	if err := w.commandCount(5); err != nil {
		return err
	}
	return w.t3555Stopped()
}

func (w *sdmWorld) stillPending() error {
	if cu, ok := w.ue.GetConfigUpdate(); !ok || !cu.CommandPending {
		return fmt.Errorf("configuration update not pending: %+v %v", cu, ok)
	}
	return nil
}

func (w *sdmWorld) noPagingNoRelease() error {
	if err := w.noPagingNoModification(); err != nil {
		return err
	}
	return w.noSMReleaseYet()
}

func (w *sdmWorld) notReactivated(psi int) error {
	w.sender.mu.Lock()
	activated := slices.Contains(w.sender.activate, ntsrRef(psi))
	w.sender.mu.Unlock()
	if activated {
		return fmt.Errorf("the SMF was asked to activate PDU session %d", psi)
	}
	l, err := w.ofProc(ngapType.ProcedureCodeInitialContextSetup)
	if err != nil || len(l) != 1 {
		return fmt.Errorf("%d INITIAL CONTEXT SETUP REQUESTs (%v), want 1", len(l), err)
	}
	for _, ie := range l[0].init.Value.InitialContextSetupRequest.ProtocolIEs.List {
		if ie.Value.PDUSessionResourceSetupListCxtReq != nil {
			return fmt.Errorf("the ICS sets up PDU session resources")
		}
	}
	return nil
}

func (w *sdmWorld) acceptBeforeCommand() error {
	a, err := w.nasOfType(nas.MsgTypeServiceAccept)
	if err != nil {
		return err
	}
	_, c, err := w.command()
	if err != nil {
		return err
	}
	if len(a) != 1 || a[0].write >= c.write || a[0].sqn >= c.sqn {
		return fmt.Errorf("SERVICE ACCEPT (%d) does not precede the command (write %d)", len(a), c.write)
	}
	return nil
}

func (w *sdmWorld) sessionReleasedAtSMF(psi int, cause string) error {
	if err := w.releaseCommandFor(psi, 36); err != nil {
		return err
	}
	if err := w.releaseSessionComplete(psi); err != nil {
		return err
	}
	return w.oneSMRelease(psi, cause)
}

func (w *sdmWorld) accept() (map[byte][]byte, error) {
	l, err := w.nasOfType(nas.MsgTypeRegistrationAccept)
	if err != nil {
		return nil, err
	}
	if len(l) != 1 {
		return nil, fmt.Errorf("%d REGISTRATION ACCEPTs, want 1", len(l))
	}
	b := l[0].inner[3:]
	return sdmIEs(b[1+int(b[0]):]) // 5GS registration result LV
}

func (w *sdmWorld) acceptNSSAI(allowed, configured, nsi string) error {
	ies, err := w.accept()
	if err != nil {
		return err
	}
	a, c, n := sdmNSSAIValue(ies[0x15]), sdmNSSAIValue(ies[0x31]), fmt.Sprintf("%X", ies[0x90])
	if a != allowed || c != configured || n != nsi {
		return fmt.Errorf("Accept Allowed %q Configured %q NSI %s", a, c, n)
	}
	return nil
}

func (w *sdmWorld) pendingUntilComplete() error { return w.stillPending() }

func (w *sdmWorld) notPending() error {
	if cu, ok := w.ue.GetConfigUpdate(); ok {
		return fmt.Errorf("configuration update still pending: %+v", cu)
	}
	return nil
}

func (w *sdmWorld) uecmDeregistration() error {
	w.udm.mu.Lock()
	defer w.udm.mu.Unlock()
	if !slices.Equal(w.udm.uecm, []string{sdmSUPI}) {
		return fmt.Errorf("Nudm_UECM_Deregistration = %v", w.udm.uecm)
	}
	return nil
}

func (w *sdmWorld) noModification() error { return w.exactlyModifications(0) }

func (w *sdmWorld) noPagingNoDereg() error {
	if err := w.noPagingNoModification(); err != nil {
		return err
	}
	l, err := w.nasMsgs()
	if err != nil || len(l) != 0 {
		return fmt.Errorf("%d NAS messages sent (%v)", len(l), err)
	}
	return nil
}

func (w *sdmWorld) deregistered() error {
	w.ue.Lock()
	defer w.ue.Unlock()
	if w.ue.State != amfctx.GMMDeregistered {
		return fmt.Errorf("5GMM state %v", w.ue.State)
	}
	return nil
}

func (w *sdmWorld) registered() error {
	w.ue.Lock()
	defer w.ue.Unlock()
	if w.ue.State != amfctx.GMMRegistered {
		return fmt.Errorf("5GMM state %v", w.ue.State)
	}
	return nil
}

func (w *sdmWorld) registrationReject(cause int) error {
	l, err := w.nasOfType(nas.MsgTypeRegistrationReject)
	if err != nil {
		return err
	}
	if len(l) != 1 || len(l[0].inner) < 4 || int(l[0].inner[3]) != cause {
		return fmt.Errorf("%d REGISTRATION REJECTs, want one with cause %d", len(l), cause)
	}
	if a, _ := w.nasOfType(nas.MsgTypeRegistrationAccept); len(a) != 0 {
		return fmt.Errorf("a REGISTRATION ACCEPT was sent too")
	}
	return nil
}

func (w *sdmWorld) rolledBack() error {
	w.udm.mu.Lock()
	defer w.udm.mu.Unlock()
	if !slices.Equal(w.udm.uecm, []string{"imsi-001010000000002"}) {
		return fmt.Errorf("UECM deregistrations = %v; calls %v", w.udm.uecm, w.udm.calls)
	}
	return nil
}

func (w *sdmWorld) nothingSent() error {
	w.mu.Lock()
	n := len(w.writes)
	w.mu.Unlock()
	if n != 0 || w.sender.smfCalls() != 0 {
		return fmt.Errorf("%d NGAP messages and %d SMF requests sent", n, w.sender.smfCalls())
	}
	return nil
}

// storedData asserts the stored restriction, after checking the refresh ran.
func (w *sdmWorld) stored(attr string, want []string) error {
	if err := w.oneGet(sdmSUPI); err != nil {
		return err
	}
	w.ue.Lock()
	defer w.ue.Unlock()
	if w.ue.AMData == nil {
		return fmt.Errorf("no am-data stored")
	}
	got := w.ue.AMData.RATRestrictions
	if attr == "cn" {
		got = w.ue.AMData.CoreNetworkTypeRestrictions
	}
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("stored %s restriction %v, want %v", attr, got, want)
	}
	return nil
}

func (w *sdmWorld) storesRAT(v string) error { return w.stored("rat", []string{v}) }
func (w *sdmWorld) storesCN(v string) error  { return w.stored("cn", []string{v}) }
func (w *sdmWorld) noCN(string) error        { return w.stored("cn", nil) }

func (w *sdmWorld) pendingNothing() error {
	if err := w.noGet(); err != nil {
		return err
	}
	// The re-check of the deferred refresh fires while the handover is pending.
	if err := w.clk.advance(nasmsg.SDMRefreshDeferralInterval, w.ue); err != nil {
		return err
	}
	if !w.srv.HasPendingN2HandoverForTest(w.ue.AMFUENGAPId) {
		return fmt.Errorf("handover no longer pending")
	}
	if err := w.noGet(); err != nil {
		return err
	}
	return w.noModification()
}

func (w *sdmWorld) nothingAfterRemoval() error {
	for range nasmsg.SDMRefreshMaxDeferrals + 1 {
		if err := w.clk.advance(nasmsg.SDMRefreshDeferralInterval, w.ue); err != nil {
			return err
		}
	}
	if err := w.settle(w.ue); err != nil {
		return err
	}
	if err := w.noGet(); err != nil {
		return err
	}
	w.mu.Lock()
	n := len(w.writes)
	w.mu.Unlock()
	if n != w.baseline || w.sender.smfCalls() != w.smfBase {
		return fmt.Errorf("after the removal: %d NGAP messages, %d SMF requests", n-w.baseline, w.sender.smfCalls()-w.smfBase)
	}
	return nil
}

func (w *sdmWorld) noNGAPNorNAS() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.writes) != 0 {
		return fmt.Errorf("%d NGAP messages sent", len(w.writes))
	}
	return nil
}

func (w *sdmWorld) noRequests() error {
	w.udm.mu.Lock()
	defer w.udm.mu.Unlock()
	if len(w.udm.calls) != 0 || w.sender.smfCalls() != 0 {
		return fmt.Errorf("UDM calls %v, %d SMF requests", w.udm.calls, w.sender.smfCalls())
	}
	return nil
}

func (w *sdmWorld) unchanged() error {
	if got := w.contextDump(); got != w.snapshot {
		return fmt.Errorf("UE context changed:\n%s\n%s", w.snapshot, got)
	}
	return nil
}

// ---- wiring ----------------------------------------------------------------

func initSDMNotifySteps(sc *godog.ScenarioContext) {
	w := sdmW
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		return ctx, w.reset()
	})
	sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		w.close()
		// A recovered panic on a UE serial queue would otherwise let "sends
		// nothing" steps pass.
		if strings.Contains(w.logs.String(), "panic recovered") {
			return ctx, fmt.Errorf("a panic was recovered during the scenario")
		}
		return ctx, nil
	})

	const q = `"([^"]*)"`
	ambr := `uplink (\d+) bit/s and downlink (\d+) bit/s`

	sc.Step(`^the UDM now returns subscribedUeAmbr uplink `+q+` downlink `+q+`$`, w.udmAMBR)
	sc.Step(`^the UDM now returns default S-NSSAIs `+q+`$`, w.udmSlices)
	sc.Step(`^the UDM now returns default S-NSSAIs `+q+` and (\w+) (\[.*\])$`, w.udmSlicesAndRestriction)
	sc.Step(`^the UDM now returns am-data without the "nssai" attribute in a valid 200 answer$`, w.udmNoNSSAI)
	sc.Step(`^the UDM now returns am-data with (\w+) (\[.*\])$`, w.restrict)
	sc.Step(`^the UDM returns am-data with (\w+) (\[.*\]) for `+q+`$`, func(attr, v, supi string) error {
		return w.udm2(supi, attr, v)
	})
	sc.Step(`^the SDM-notified UE is CM-IDLE$`, w.idle)
	sc.Step(`^the UE has PDU session (\d+) on slice (\S+)$`, w.sessionOn)
	sc.Step(`^the UE has PDU session (\d+) on slice (\S+) and PDU session (\d+) on slice (\S+)$`, w.twoSessions)
	sc.Step(`^T3555 is configured as 100 ms$`, w.t3555Configured)
	sc.Step(`^the serial queue of the UE is busy$`, w.busyQueue)
	sc.Step(`^the queue is released$`, w.releaseQueue)
	sc.Step(`^an N2 handover of the UE is pending$`, w.handoverPending)
	sc.Step(`^the N2 handover ends$`, w.endHandover)
	sc.Step(`^the UE is removed from the AMF before the handover ends$`, w.removeUE)
	sc.Step(`^the AMF runs release profile "rel17"$`, w.rel17)

	sc.Step(`^the UDM notifies an? (ADD|REPLACE|REMOVE|MOVE) (?:of|on) `+q+` for the current SDM subscription$`, w.notify)
	sc.Step(`^the UDM notifies operation `+q+` in body shape `+q+` for am-data$`, w.notifyShape)
	sc.Step(`^the UDM notifies a (REPLACE) of `+q+` in body shape `+q+`$`, w.notifyPathShape)
	sc.Step(`^the UDM notifies a (REPLACE) on the `+q+` resource for the current SDM subscription$`, w.notifyResource)
	sc.Step(`^the UDM sends the identical notification again$`, w.notifyAgain)
	sc.Step(`^the UDM sends 10 am-data notifications before the queue is released$`, w.notifyTen)
	sc.Step(`^the UDM sends an am-data notification with (.+)$`, w.notifyTarget)
	sc.Step(`^the UDM POSTs the SDM notification with (.+)$`, w.notifyDefect)

	sc.Step(`^the gNB answers UE CONTEXT MODIFICATION RESPONSE$`, w.gnbResponse)
	sc.Step(`^the gNB (.+) to the UE CONTEXT MODIFICATION REQUEST$`, w.gnbOutcome)
	sc.Step(`^the gNB sends UE CONTEXT RELEASE COMPLETE$`, w.releaseComplete)

	sc.Step(`^the next PDU session resource setup is performed for the UE$`, w.nextResourceSetup)
	sc.Step(`^the UE sends a SERVICE REQUEST that re-activates a PDU session$`, w.serviceRequestSession)
	sc.Step(`^the UE sends a SERVICE REQUEST with uplink data status for PDU session (\d+)$`, w.serviceRequestULDS)
	sc.Step(`^the UE sends a mobility registration updating REGISTRATION REQUEST$`, w.mobilityRegistration)
	sc.Step(`^the UE sends REGISTRATION COMPLETE$`, w.registrationCompleteUE)
	sc.Step(`^the UE sends CONFIGURATION UPDATE COMPLETE$`, w.cucComplete)
	sc.Step(`^the UE never sends CONFIGURATION UPDATE COMPLETE$`, w.neverCompletes)
	sc.Step(`^the UE sends PDU SESSION RELEASE COMPLETE for PDU session (\d+)$`, w.releaseSessionComplete)
	sc.Step(`^a PDU SESSION ESTABLISHMENT REQUEST from the UE is rejected$`, w.establishmentRejected)
	sc.Step(`^UE `+q+` performs a non-emergency initial registration$`, w.initialRegistration)

	sc.Step(`^the SDM callback answer is 204 with an empty body$`, w.answer204)
	sc.Step(`^both SDM callback answers are 204$`, w.both204)
	sc.Step(`^all (\d+) SDM callback answers are 204$`, w.allAnswers)
	sc.Step(`^the SDM callback answer is (\d+) `+q+` with cause `+q+`$`, w.problem)
	sc.Step(`^the AMF sends one Nudm_SDM_Get for am-data of `+q+`$`, w.oneGet)
	sc.Step(`^the AMF sends no Nudm_SDM_Get$`, w.noGet)
	sc.Step(`^the AMF sends exactly 1 Nudm_SDM_Get and exactly 1 UE CONTEXT MODIFICATION REQUEST$`, func() error {
		if err := w.oneGet(sdmSUPI); err != nil {
			return err
		}
		return w.exactlyModifications(1)
	})

	sc.Step(`^the gNB receives one UE CONTEXT MODIFICATION REQUEST with procedure code (\d+)$`, w.modificationCode)
	sc.Step(`^that request has exactly the IEs AMF UE NGAP ID, RAN UE NGAP ID and UE Aggregate Maximum Bit Rate in this order$`, w.modificationIEs)
	sc.Step(`^the UE Aggregate Maximum Bit Rate is `+ambr+`$`, w.modificationAMBR)
	sc.Step(`^the gNB receives one UE CONTEXT MODIFICATION REQUEST with `+ambr+`$`, w.modificationAMBR)
	sc.Step(`^the gNB serving the UE receives one UE CONTEXT MODIFICATION REQUEST with `+ambr+`$`, w.servingModification)
	sc.Step(`^the UE context holds UE-AMBR uplink `+q+` downlink `+q+` and marks it (sent|not sent) to the RAN$`, w.contextAMBR)
	sc.Step(`^the AMF sends no second UE CONTEXT MODIFICATION REQUEST$`, w.noSecondModification)
	sc.Step(`^the gNB has received exactly (\d+) UE CONTEXT MODIFICATION REQUEST$`, w.exactlyModifications)
	sc.Step(`^no UE CONTEXT MODIFICATION REQUEST is sent$`, w.noModification)
	sc.Step(`^the PDU SESSION RESOURCE SETUP REQUEST carries UE-AMBR `+ambr+`$`, w.setupAMBR)
	sc.Step(`^the INITIAL CONTEXT SETUP REQUEST carries UE-AMBR `+ambr+`$`, w.icsAMBR)
	sc.Step(`^the UE receives no NAS message$`, w.noNAS)
	sc.Step(`^the AMF counts (\d+) `+q+` procedure with result `+q+`$`, w.counted)
	sc.Step(`^no PAGING and no UE CONTEXT MODIFICATION REQUEST is sent$`, w.noPagingNoModification)

	sc.Step(`^the UE receives a CONFIGURATION UPDATE COMMAND with security header type (\d+)$`, w.securityHeader)
	sc.Step(`^the command has Configuration update indication octet `+q+` and Network slicing indication octet `+q+`$`, w.indications)
	sc.Step(`^the command has Allowed NSSAI `+q+` and Configured NSSAI `+q+`$`, w.commandNSSAI)
	sc.Step(`^the command has Configured NSSAI `+q+` and no Allowed NSSAI IE$`, w.commandConfiguredOnly)
	sc.Step(`^the command has Allowed NSSAI `+q+` and Configuration update indication octet `+q+`$`, w.commandAllowedAndCUI)
	sc.Step(`^the command has no Rejected NSSAI IE$`, w.noRejectedNSSAI)
	sc.Step(`^the DOWNLINK NAS TRANSPORT carries the Allowed NSSAI IE `+q+`$`, w.transportAllowed)
	sc.Step(`^the DOWNLINK NAS TRANSPORT has no Allowed NSSAI IE$`, w.transportNoAllowed)
	sc.Step(`^T3555 is running$`, w.t3555Running)
	sc.Step(`^T3555 is stopped$`, w.t3555Stopped)
	sc.Step(`^no PDU session is released and no UE CONTEXT RELEASE COMMAND is sent$`, w.noReleaseAtAll)
	sc.Step(`^no PDU SESSION RESOURCE RELEASE COMMAND and no SM context release has been sent yet$`, w.noSessionReleaseYet)
	sc.Step(`^no SM context release has been sent yet$`, w.noSMReleaseYet)
	sc.Step(`^the UE receives PDU SESSION RELEASE COMMAND for PDU session (\d+) with 5GSM cause (\d+)$`, w.releaseCommandFor)
	sc.Step(`^the SMF receives one SM context release for PDU session (\d+) with cause `+q+`$`, w.oneSMRelease)
	sc.Step(`^PDU session (\d+) is kept$`, w.sessionKept)
	sc.Step(`^the NAS signalling connection is kept and no registration is requested$`, w.nasKept)
	sc.Step(`^the UE context Allowed NSSAI is empty$`, w.contextAllowedEmpty)
	sc.Step(`^the UE context Allowed NSSAI is `+q+`$`, w.contextAllowed)
	sc.Step(`^the gNB receives UE CONTEXT RELEASE COMMAND with cause nas `+q+`$`, w.contextReleaseCommand)
	sc.Step(`^the UE receives DEREGISTRATION REQUEST for 3GPP access with 5GMM cause (\d+) and "re-registration not required"$`, w.deregWithCause)
	sc.Step(`^the Rejected NSSAI lists `+q+` with cause `+q+`$`, w.rejectedList)
	sc.Step(`^the UE receives no CONFIGURATION UPDATE COMMAND$`, w.noCommand)
	sc.Step(`^the UE receives the CONFIGURATION UPDATE COMMAND (\d+) times with strictly increasing downlink NAS COUNT$`, w.commandsWithIncreasingCount)
	sc.Step(`^no sixth CONFIGURATION UPDATE COMMAND is sent after the fifth expiry$`, w.noSixth)
	sc.Step(`^the UE context still has the configuration update pending$`, w.stillPending)
	sc.Step(`^no PAGING is sent and no SM context release is sent$`, w.noPagingNoRelease)
	sc.Step(`^the user plane of PDU session (\d+) is not re-activated$`, w.notReactivated)
	sc.Step(`^the SERVICE ACCEPT is sent before the CONFIGURATION UPDATE COMMAND$`, w.acceptBeforeCommand)
	sc.Step(`^PDU session (\d+) is released with cause `+q+` at the SMF$`, w.sessionReleasedAtSMF)
	sc.Step(`^the REGISTRATION ACCEPT has Allowed NSSAI `+q+`, Configured NSSAI `+q+` and Network slicing indication octet `+q+`$`, w.acceptNSSAI)
	sc.Step(`^the configuration update stays pending until REGISTRATION COMPLETE$`, w.pendingUntilComplete)
	sc.Step(`^the configuration update is no longer pending$`, w.notPending)
	sc.Step(`^no separate CONFIGURATION UPDATE COMMAND is sent$`, w.noCommand)

	sc.Step(`^the UDM receives Nudm_UECM_Deregistration for the AMF registration$`, w.uecmDeregistration)
	sc.Step(`^no PAGING and no DEREGISTRATION REQUEST is sent$`, w.noPagingNoDereg)
	sc.Step(`^the UE is 5GMM-DEREGISTERED in the AMF$`, w.deregistered)
	sc.Step(`^the UE receives REGISTRATION REJECT with 5GMM cause (\d+)$`, w.registrationReject)
	sc.Step(`^the AMF rolls back its UDM registration$`, w.rolledBack)
	sc.Step(`^the UE stays 5GMM-REGISTERED$`, w.registered)
	sc.Step(`^the AMF sends no NGAP or NAS message and no SM context request$`, w.nothingSent)
	sc.Step(`^the UE context stores the RAT restriction `+q+`$`, w.storesRAT)
	sc.Step(`^the UE context stores the core network type restriction `+q+`$`, w.storesCN)
	sc.Step(`^the UE context has no core network type restriction `+q+`$`, w.noCN)

	sc.Step(`^while the handover is pending the AMF sends no Nudm_SDM_Get and no UE CONTEXT MODIFICATION REQUEST$`, w.pendingNothing)
	sc.Step(`^the AMF sends no Nudm_SDM_Get, no NGAP or NAS message and no SM context request$`, w.nothingAfterRemoval)
	sc.Step(`^the AMF sends no NGAP or NAS message$`, w.noNGAPNorNAS)
	sc.Step(`^the AMF sends no request to the UDM or the SMF$`, w.noRequests)
	sc.Step(`^the UE context is unchanged$`, w.unchanged)
}

// TestSDMNotifyFeatures runs the @sdm-notify scenarios strictly. The
// @sdm-notify-get ones run in cmd/amf (TestSDMNotifyGetFeatures).
func TestSDMNotifyFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initSDMNotifySteps,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"sdm_modification_notification.feature"},
			Tags:     "@sdm-notify",
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
