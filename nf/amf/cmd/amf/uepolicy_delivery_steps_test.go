//go:build functional

package main

// uepolicy_delivery_steps_test.go - godog steps of
// ../../tests/features/ue_policy_delivery.feature (@ue-policy): the AMF relaying
// the UE policy container between PCF and UE.
//
// The whole feature runs here, in one strict runner
// (TestUEPolicyDeliveryFeatures): the association scenarios need HTTPPCFClient,
// declared in package main, and the feature carries only one tag.
//
// Real: inbound SBI server, NAS handler, registration procedures, HTTPPCFClient,
// push-policies handler, NRF client, NAS security. Faked: PCF and NRF
// (httptest), gNB (e2eGNB captures every DL NAS PDU, which the UE side verifies,
// deciphers and decodes), paging, AUSF, UDM, SMF.
//
// Ref: TS 23.502 §4.2.4.3, §4.16.11; TS 29.518 §5.2.2.3; TS 29.525 §4.2.2;
// TS 24.501 §5.4.5; docs/procedures/UEPolicyDelivery.md §4, §6-§8.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/mgmt"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	amfsbi "github.com/francurieses/claudia-5gc/nf/amf/internal/sbi"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/crypto/kdf"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nea"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nia"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/nrf"
	sharedsbi "github.com/francurieses/claudia-5gc/shared/sbi"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
)

const (
	uepSUPIValue  = "imsi-001010000000001"
	uepNFID       = "00000000-0000-4001-8000-0000000000a1"
	uepAPIRoot    = "https://amf.test:8001"
	uepGuard      = 300 * time.Millisecond // short test paging guard
	uepWait       = 5 * time.Second
	uepNotifyPath = "/cb"
	uepFailPath   = "/fail"
)

var (
	uepFirst  = []byte{0x80, 0x01, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	uepSecond = []byte{0x81, 0x01, 0x00, 0x02, 0xca, 0xfe}
	uepUplink = map[string][]byte{
		"MANAGE UE POLICY COMPLETE": {0x80, 0x02},
		"MANAGE UE POLICY COMMAND REJECT": {0x80, 0x03, 0x00, 0x09,
			0x01, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0x01, 0x6f},
		"an unknown message type": {0x80, 0x7f, 0x01},
	}
)

// TestUEPolicyDeliveryFeatures runs ue_policy_delivery.feature strictly.
func TestUEPolicyDeliveryFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initUEPolicySteps,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/ue_policy_delivery.feature"},
			Tags:     "@ue-policy",
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("ue_policy_delivery.feature failed")
	}
}

// uepGNB is the mock gNB plus the SMF call of a Service Request.
type uepGNB struct{ *e2eGNB }

func (uepGNB) ActivateSMContext(context.Context, string) ([]byte, error) { return []byte{0x01}, nil }

type uepPagerFake struct {
	mu sync.Mutex
	n  int
}

func (p *uepPagerFake) SendPaging(*amfctx.UEContext) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.n++
	return nil
}

func (p *uepPagerFake) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

type uepAUSF struct{}

func (uepAUSF) InitiateAuth(context.Context, string, string) (*procedures.AUSFInitResponse, error) {
	return &procedures.AUSFInitResponse{AuthCtxID: "auth-1", SUPI: uepSUPIValue}, nil
}
func (uepAUSF) ResyncAuth(context.Context, string, string, [16]byte, []byte) (*procedures.AUSFInitResponse, error) {
	return &procedures.AUSFInitResponse{AuthCtxID: "auth-2"}, nil
}
func (uepAUSF) ConfirmAuth(context.Context, string, string) (*procedures.AUSFConfirmResponse, error) {
	return &procedures.AUSFConfirmResponse{SUPI: uepSUPIValue, KAUSF: bytes.Repeat([]byte{0x44}, 32)}, nil
}

type uepUDM struct{ e2eUDM }

func (*uepUDM) GetAMSubscriptionData(context.Context, string) (*procedures.UDMAMSubscription, error) {
	s := []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}
	return &procedures.UDMAMSubscription{AllowedNSSAI: s, DefaultNSSAI: s}, nil
}

type uepReq struct {
	path, contentType string
	body              []byte
}

// uepPCF is the mock PCF: Create plus the two AMF-facing callbacks.
type uepPCF struct {
	mu           sync.Mutex
	reqs         []uepReq
	createStatus int    // != 0: every Create is answered with it
	uePolicy     []byte // returned in the 201
	reject400    bool   // 400 to a Create with servingPlmn
	notifyStatus int
}

func (p *uepPCF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reqs = append(p.reqs, uepReq{r.URL.Path, r.Header.Get("Content-Type"), body})
	switch {
	case r.URL.Path == uePolicyCollection:
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		switch {
		case p.createStatus != 0:
			w.WriteHeader(p.createStatus)
		case p.reject400 && m["servingPlmn"] != nil:
			w.WriteHeader(http.StatusBadRequest)
		default:
			rsp := map[string]any{"suppFeat": "0"}
			if p.uePolicy != nil {
				rsp["uePolicy"] = base64.StdEncoding.EncodeToString(p.uePolicy)
			}
			w.Header().Set("Location", uePolicyCollection+"/p1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rsp)
		}
	case r.URL.Path == uepNotifyPath && p.notifyStatus != 0:
		w.WriteHeader(p.notifyStatus)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (p *uepPCF) on(path string) []uepReq {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []uepReq
	for _, r := range p.reqs {
		if r.path == path {
			out = append(out, r)
		}
	}
	return out
}

// uepMsg is one DL NAS message as the UE decoded it.
type uepMsg struct {
	mt    nas.MessageType
	plain []byte
}

type uepAnswer struct {
	status   int
	location string
	body     []byte
}

type uepWorld struct {
	profile string
	built   bool

	mgr   *amfctx.Manager
	srv   *amfsbi.Server
	sbi   *httptest.Server
	h     *nasmsg.Handler
	reg   *procedures.RegistrationHandler
	gnb   uepGNB
	pager *uepPagerFake
	pcf   *uepPCF
	pcfS  *httptest.Server
	pcfC  *HTTPPCFClient
	log   *e2eBuf
	ue    *amfctx.UEContext

	dl     []uepMsg
	mark   int // DL messages received before the action under test
	pages  int // pagings before the action under test
	ans    uepAnswer
	subID  string
	nrfID  string // nfInstanceId the mock NRF received
	lastUL []byte // last uplink UE policy container
}

func (w *uepWorld) close() {
	if w.sbi != nil {
		w.sbi.Close()
	}
	if w.pcfS != nil {
		w.pcfS.Close()
	}
}

// build wires the AMF as cmd/amf/main.go does.
func (w *uepWorld) build() error {
	if w.built {
		return nil
	}
	p, err := capability.NewProfile(capability.ReleaseConfig{Profile: w.profile}, func(string) string { return "" })
	if err != nil {
		return err
	}
	w.log, w.gnb, w.pager = &e2eBuf{}, uepGNB{&e2eGNB{}}, &uepPagerFake{}
	logger := newE2ELogger(w.log)
	w.pcfS = httptest.NewTLSServer(w.pcf)
	w.mgr = amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01", AMFRegionID: 2, AMFID: 1}, nil, nil, nil)
	w.reg = procedures.NewRegistrationHandler(w.mgr, uepAUSF{}, &uepUDM{}, nil, uepNFID, "001", "01", logger)
	w.reg.WithAMDataSpecLiteral(features.SpecLiteral(p))
	w.pcfC = &HTTPPCFClient{address: strings.TrimPrefix(w.pcfS.URL, "https://"), client: w.pcfS.Client()}
	w.pcfC.SetSelf(uepNFID, uepAPIRoot, "001", "01", 2, 0, 1)
	w.h = nasmsg.NewHandler(w.gnb, w.reg, logger)
	w.h.SetPager(w.pager)
	w.h.SetReleaseGuardsForTest(uepGuard, 0)
	w.srv, err = amfsbi.New(amfsbi.Config{Address: "127.0.0.1:0"}, w.mgr, logger)
	if err != nil {
		return err
	}
	w.srv.SetProfile(p)
	w.srv.SetPager(w.pager)
	w.srv.SetUEPolicyDeliverer(w.h)
	w.srv.SetCallbackClient(w.pcfS.Client())
	w.h.SetUEPolicyNotifier(w.srv)
	w.sbi = httptest.NewTLSServer(w.srv.HTTPHandler())
	w.built = true
	return nil
}

// run executes f on the UE serial queue and waits; also a barrier for queued work.
func (w *uepWorld) run(f func()) error {
	done := make(chan struct{})
	w.ue.EnqueueSerial(func() { defer close(done); f() })
	select {
	case <-done:
		return nil
	case <-time.After(uepWait):
		return fmt.Errorf("UE serial queue blocked")
	}
}

func (w *uepWorld) drain() error {
	if w.ue == nil {
		return nil
	}
	return w.run(func() {})
}

func uepEventually(what string, cond func() bool) error {
	deadline := time.Now().Add(uepWait)
	for !cond() {
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// stays polls cond over d and fails as soon as it stops holding.
func uepStays(what string, d time.Duration, cond func() bool) error {
	deadline := time.Now().Add(d)
	for {
		if !cond() {
			return fmt.Errorf("%s", what)
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// seed creates a 5GMM-REGISTERED, CM-CONNECTED UE with a NIA2/NEA2 context.
func (w *uepWorld) seed() error {
	if err := w.build(); err != nil {
		return err
	}
	if w.ue != nil {
		return nil
	}
	ue := w.mgr.AllocateUEContext(1)
	w.mgr.SetSUPI(ue, uepSUPIValue)
	w.mgr.AssignGUTI(context.Background(), ue)
	w.mgr.ConfirmGUTI(ue)
	ue.RANUENGAPId = 1
	kamf := bytes.Repeat([]byte{0xA5}, 32)
	ue.SecurityCtx = amfctx.SecurityContext{Active: true, IntegrityAlgID: 2, CipheringAlgID: 2,
		KAMF: kamf, KNASint: kdf.KNASint(kamf, 2), KNASenc: kdf.KNASenc(kamf, 2)}
	ue.UESecCapEA[2], ue.UESecCapIA[2] = true, true
	s := []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}
	ue.SubscribedNSSAI, ue.DefaultNSSAI, ue.AllowedNSSAI = s, s, s
	ue.State = amfctx.GMMRegistered
	ue.CMState = amfctx.CMConnected
	w.ue = ue
	return nil
}

// ---- UE side ---------------------------------------------------------------

// received decodes every DL NAS PDU the gNB got, as the UE does (MAC check and
// deciphering), and returns all messages so far.
func (w *uepWorld) received() ([]uepMsg, error) {
	if w.ue == nil {
		if n := w.gnb.unread(); n != 0 {
			return nil, fmt.Errorf("%d DL NAS PDUs sent without a UE", n)
		}
		return nil, nil
	}
	var sc amfctx.SecurityContext
	if err := w.run(func() { sc = w.ue.SecurityCtx }); err != nil {
		return nil, err
	}
	for {
		it, ok := w.gnb.next()
		if !ok {
			return w.dl, nil
		}
		p := it.pdu
		if len(p) < 3 {
			return nil, fmt.Errorf("short DL NAS PDU % x", p)
		}
		inner := p
		if sht := nas.SecurityHeaderType(p[1] & 0x0f); sht != nas.SecurityHeaderPlainNAS {
			if len(p) < 10 {
				return nil, fmt.Errorf("short protected DL NAS PDU % x", p)
			}
			count := uint32(p[6])
			valid, err := nia.Verify(sc.KNASint, count, 0x01, 0x01, p[6:], p[2:6])
			if err != nil || !valid {
				return nil, fmt.Errorf("DL NAS MAC invalid (count %d, err %v)", count, err)
			}
			inner = p[7:]
			if (sht == nas.SecurityHeaderIntegrityProtectedAndCiphered || sht == 4) && sc.CipheringAlgID != 0 {
				if inner, err = nea.NEA2(sc.KNASenc, count, 0x01, 0x01, inner); err != nil {
					return nil, err
				}
			}
		}
		if len(inner) < 3 {
			return nil, fmt.Errorf("short DL NAS message % x", inner)
		}
		w.dl = append(w.dl, uepMsg{nas.MessageType(inner[2]), append([]byte(nil), inner...)})
	}
}

func (w *uepWorld) since(mt nas.MessageType) ([]uepMsg, error) {
	all, err := w.received()
	if err != nil {
		return nil, err
	}
	var out []uepMsg
	for _, m := range all[w.mark:] {
		if m.mt == mt {
			out = append(out, m)
		}
	}
	return out, nil
}

// uepContainerOf decodes a DL NAS TRANSPORT (TS 24.501 §8.2.11): payload
// container type, LV-E container, optional IEs.
func uepContainerOf(m uepMsg) (pct byte, container, rest []byte, err error) {
	b := m.plain
	if len(b) < 6 {
		return 0, nil, nil, fmt.Errorf("DL NAS TRANSPORT too short: % x", b)
	}
	n := int(b[4])<<8 | int(b[5])
	if len(b) < 6+n {
		return 0, nil, nil, fmt.Errorf("payload container length %d exceeds the message % x", n, b)
	}
	return b[3] & 0x0f, b[6 : 6+n], b[6+n:], nil
}

// oneDL waits for a DL NAS TRANSPORT and requires exactly one, of type 0x05.
func (w *uepWorld) oneDL() (container, rest []byte, err error) {
	var got []uepMsg
	var derr error
	if err := uepEventually("a DL NAS TRANSPORT", func() bool {
		got, derr = w.since(nas.MsgTypeDLNASTransport)
		return derr != nil || len(got) > 0
	}); err != nil {
		return nil, nil, err
	}
	if derr != nil {
		return nil, nil, derr
	}
	if err := w.drain(); err != nil {
		return nil, nil, err
	}
	if got, err = w.since(nas.MsgTypeDLNASTransport); err != nil {
		return nil, nil, err
	}
	if len(got) != 1 {
		return nil, nil, fmt.Errorf("DL NAS TRANSPORT count = %d, want exactly 1", len(got))
	}
	pct, container, rest, err := uepContainerOf(got[0])
	if err == nil && pct != 0x05 {
		err = fmt.Errorf("payload container type = %#x, want 0x05", pct)
	}
	return container, rest, err
}

// ul protects (SHT 1 integrity only, 2 also ciphered) and delivers a UL message.
func (w *uepWorld) ul(sht nas.SecurityHeaderType, mt nas.MessageType, body []byte) error {
	var herr, perr error
	err := w.run(func() {
		sc := &w.ue.SecurityCtx
		count := sc.UplinkCount
		payload := append([]byte{nas.PDMobilityManagement, 0x00, byte(mt)}, body...)
		if sht == nas.SecurityHeaderIntegrityProtectedAndCiphered && sc.CipheringAlgID != 0 {
			if payload, perr = nea.NEA2(sc.KNASenc, count, 0x01, 0x00, payload); perr != nil {
				return
			}
		}
		in := append([]byte{byte(count)}, payload...)
		mac, err := nia.NIA2(sc.KNASint, count, 0x01, 0x00, in)
		if err != nil {
			perr = err
			return
		}
		pdu := append([]byte{nas.PDMobilityManagement, byte(sht)}, mac...)
		// A CM-IDLE UE comes back in an INITIAL UE MESSAGE: do what
		// ngap.Server does before it hands the NAS PDU over (AMF-UE context
		// CM-CONNECTED, timers stopped, "new N2 connection" for this message).
		w.ue.Lock()
		newN2 := w.ue.CMState == amfctx.CMIdle
		if newN2 {
			w.ue.CMState = amfctx.CMConnected
			w.ue.NASOnNewN2Connection = true
			w.ue.StopAllTimers()
		}
		w.ue.Unlock()
		herr = w.h.HandleNASMessage(context.Background(), w.ue, append(pdu, in...))
		if newN2 {
			w.ue.Lock()
			w.ue.NASOnNewN2Connection = false
			w.ue.Unlock()
		}
	})
	for _, e := range []error{err, perr, herr} {
		if e != nil {
			return fmt.Errorf("UL NAS %#x: %w", byte(mt), e)
		}
	}
	return nil
}

func (w *uepWorld) plainUL(pdu []byte) error {
	var herr error
	if err := w.run(func() { herr = w.h.HandleNASMessage(context.Background(), w.ue, pdu) }); err != nil {
		return err
	}
	return herr
}

func (w *uepWorld) expect(mt nas.MessageType) error {
	msgs, err := w.received()
	if err != nil {
		return err
	}
	if len(msgs) == 0 || msgs[len(msgs)-1].mt != mt {
		return fmt.Errorf("last DL NAS message is not %#x (got %d messages)", byte(mt), len(msgs))
	}
	return nil
}

// registerToAccept runs an initial registration up to the REGISTRATION ACCEPT.
func (w *uepWorld) registerToAccept() error {
	if err := w.build(); err != nil {
		return err
	}
	ue := w.mgr.AllocateUEContext(1)
	ue.RANUENGAPId = 1
	ue.GNBAddr = "10.0.0.1:38412"
	ue.CMState = amfctx.CMConnected
	w.ue = ue
	suci := []byte{0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}
	req := append([]byte{0x7e, 0x00, 0x41, 0x71, 0x00, byte(len(suci))}, suci...)
	if err := w.plainUL(append(req, 0x2e, 0x02, 0xa0, 0xa0)); err != nil {
		return err
	}
	if err := w.expect(nas.MsgTypeAuthenticationRequest); err != nil {
		return err
	}
	if err := w.plainUL(append([]byte{0x7e, 0x00, 0x57, 0x2d, 0x10}, make([]byte, 16)...)); err != nil {
		return err
	}
	if err := w.expect(nas.MsgTypeSecurityModeCommand); err != nil {
		return err
	}
	if err := w.ul(nas.SecurityHeaderIntegrityProtectedAndCiphered, nas.MsgTypeSecurityModeComplete, nil); err != nil {
		return err
	}
	return w.expect(nas.MsgTypeRegistrationAccept)
}

func (w *uepWorld) registrationComplete() error {
	return w.ul(nas.SecurityHeaderIntegrityProtectedAndCiphered, nas.MsgTypeRegistrationComplete, nil)
}

func (w *uepWorld) register() error {
	if err := w.build(); err != nil {
		return err
	}
	w.reg.WithPCF(w.pcfC)
	if err := w.registerToAccept(); err != nil {
		return err
	}
	return w.registrationComplete()
}

func (w *uepWorld) sendUplinkContainer(c []byte) error {
	w.lastUL = c
	body := append([]byte{0x05, byte(len(c) >> 8), byte(len(c))}, c...)
	return w.ul(nas.SecurityHeaderIntegrityProtectedAndCiphered, nas.MsgTypeULNASTransport, body)
}

// comeBack returns the CM-IDLE UE with a Service Request or a mobility
// registration.
func (w *uepWorld) comeBack(how string) error {
	g := w.ue.GUTI
	if g == nil {
		return fmt.Errorf("UE has no 5G-GUTI")
	}
	t := []byte{byte(g.TMSI >> 24), byte(g.TMSI >> 16), byte(g.TMSI >> 8), byte(g.TMSI)}
	if how == "Service Request" {
		body := append([]byte{byte(nas.ServiceTypeSignalling << 4), 0x00, 0x07, 0xF4, 0x00, 0x41}, t...)
		return w.ul(nas.SecurityHeaderIntegrityProtected, nas.MsgTypeServiceRequest, body)
	}
	guti := append([]byte{0xF2, 0x00, 0xF1, 0x10, 0x02, 0x00, 0x41}, t...)
	body := append([]byte{byte(nas.RegistrationTypeMobility), 0x00, byte(len(guti))}, guti...)
	if err := w.ul(nas.SecurityHeaderIntegrityProtected, nas.MsgTypeRegistrationRequest, body); err != nil {
		return err
	}
	if w.ue.RegStage() == amfctx.RegStageAcceptSent {
		return w.registrationComplete()
	}
	return nil
}

// ---- SBI side ----------------------------------------------------------------

func (w *uepWorld) call(method, path, ct string, body []byte) error {
	if err := w.build(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), uepWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, w.sbi.URL+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := w.sbi.Client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	w.ans = uepAnswer{resp.StatusCode, resp.Header.Get("Location"), raw}
	return err
}

func uepPath(ue string) string { return "/namf-comm/v1/ue-contexts/" + ue + "/n1-n2-messages" }

// beforeAction marks what the UE and the gNB have received so far.
func (w *uepWorld) beforeAction() error {
	if err := w.build(); err != nil {
		return err
	}
	if err := w.drain(); err != nil {
		return err
	}
	all, err := w.received()
	w.mark, w.pages = len(all), w.pager.count()
	return err
}

func (w *uepWorld) updp(container []byte) (string, []byte, error) {
	root, err := json.Marshal(map[string]any{
		"n1MessageContainer": map[string]any{"n1MessageClass": "UPDP",
			"n1MessageContent": map[string]string{"contentId": "n1msg"}},
		"n1n2FailureTxfNotifURI": w.pcfS.URL + uepFailPath,
	})
	if err != nil {
		return "", nil, err
	}
	return sharedsbi.EncodeRelated("", []sharedsbi.RelatedPart{
		{ContentType: "application/json", Body: root},
		{ContentType: "application/vnd.3gpp.5gnas", ContentID: "n1msg", Body: container},
	})
}

func (w *uepWorld) transfer(container []byte) error {
	if err := w.build(); err != nil {
		return err
	}
	ct, body, err := w.updp(container)
	if err != nil {
		return err
	}
	return w.call(http.MethodPost, uepPath(uepSUPIValue), ct, body)
}

// send is the "PCF sends a UPDP transfer" action on a registered UE, unless the
// scenario chose another UE state or ran a registration before.
func (w *uepWorld) send(container []byte) error {
	if err := w.beforeAction(); err != nil {
		return err
	}
	return w.transfer(container)
}

func (w *uepWorld) answer(status int) error {
	if w.ans.status != status {
		return fmt.Errorf("status = %d body = %s, want %d", w.ans.status, w.ans.body, status)
	}
	return nil
}

func (w *uepWorld) answerCause(status int, cause string) error {
	if err := w.answer(status); err != nil {
		return err
	}
	var r struct {
		Cause string `json:"cause"`
	}
	if err := json.Unmarshal(w.ans.body, &r); err != nil || r.Cause != cause {
		return fmt.Errorf("cause = %q (body %s), want %q", r.Cause, w.ans.body, cause)
	}
	return nil
}

// answerError: 404 is a ProblemDetails; the others are N1N2MessageTransferError
// (TS 29.518 §6.1.6.2.x; docs/procedures/UEPolicyDelivery.md §7).
func (w *uepWorld) answerError(status int, cause string) error {
	if status == http.StatusNotFound {
		return w.answerCause(status, cause)
	}
	if err := w.answer(status); err != nil {
		return err
	}
	var r struct {
		Error struct {
			Cause string `json:"cause"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.ans.body, &r); err != nil || r.Error.Cause != cause {
		return fmt.Errorf("error.cause = %q (body %s), want %q", r.Error.Cause, w.ans.body, cause)
	}
	return nil
}

func (w *uepWorld) subscribe(ue, class, callback string) error {
	if err := w.build(); err != nil {
		return err
	}
	m := map[string]string{}
	if class != "" {
		m["n1MessageClass"] = class
	}
	if callback != "" {
		m["n1NotifyCallbackUri"] = callback
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return w.call(http.MethodPost, uepPath(ue)+"/subscriptions", "application/json", b)
}

func (w *uepWorld) subscribed() error {
	if err := w.seed(); err != nil {
		return err
	}
	if err := w.subscribe(uepSUPIValue, "UPDP", w.pcfS.URL+uepNotifyPath); err != nil {
		return err
	}
	if err := w.answer(http.StatusCreated); err != nil {
		return err
	}
	var r struct {
		ID string `json:"n1n2NotifySubscriptionId"`
	}
	if err := json.Unmarshal(w.ans.body, &r); err != nil || r.ID == "" {
		return fmt.Errorf("no n1n2NotifySubscriptionId in %s", w.ans.body)
	}
	w.subID = r.ID
	return nil
}

func (w *uepWorld) logged(msg string) bool {
	for _, l := range strings.Split(w.log.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == msg && m["procedure"] == "UEPolicyDelivery" {
			return true
		}
	}
	return false
}

func (w *uepWorld) noRequest(path string, d time.Duration) error {
	return uepStays("the PCF received a request on "+path, d, func() bool { return len(w.pcf.on(path)) == 0 })
}

func (w *uepWorld) creates() []map[string]any {
	var out []map[string]any
	for _, r := range w.pcf.on(uePolicyCollection) {
		var m map[string]any
		_ = json.Unmarshal(r.body, &m)
		out = append(out, m)
	}
	return out
}

// ---- steps -------------------------------------------------------------------

func initUEPolicySteps(sc *godog.ScenarioContext) {
	var w *uepWorld
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		w = &uepWorld{profile: "rel19", pcf: &uepPCF{}}
		return ctx, nil
	})
	sc.After(func(ctx context.Context, _ *godog.Scenario, serr error) (context.Context, error) {
		if serr != nil && w.log != nil {
			fmt.Println("AMF log (tail):", e2eTail(w.log.String(), 3000))
		}
		w.close()
		return ctx, nil
	})
	seeded := func(f func() error) func() error {
		return func() error {
			if err := w.seed(); err != nil {
				return err
			}
			return f()
		}
	}

	// ---- Given ----
	sc.Step(`^the AMF runs release profile "(rel17|rel19)"$`, func(p string) error {
		if w.built {
			return fmt.Errorf("the profile must be set before the AMF is built")
		}
		w.profile = p
		return nil
	})
	sc.Step(`^the UE registration is ongoing and the REGISTRATION COMPLETE is not yet processed$`, func() error {
		if err := w.registerToAccept(); err != nil {
			return err
		}
		if !w.ue.RegistrationOngoing() {
			return fmt.Errorf("the registration is not ongoing")
		}
		return nil
	})
	sc.Step(`^the UE is CM-IDLE$`, seeded(func() error { w.ue.SetCMState(amfctx.CMIdle); return nil }))
	sc.Step(`^the UE is unknown$`, func() error { return w.build() })
	sc.Step(`^the UE is not registered$`, seeded(func() error {
		w.ue.State = amfctx.GMMDeregistered
		return nil
	}))
	sc.Step(`^the UE is (CM-CONNECTED|CM-IDLE) with an inactive PDU session$`, func(cm string) error {
		if err := w.seed(); err != nil {
			return err
		}
		w.ue.PDUSessions[1] = &amfctx.PDUSession{PDUSessionID: 1, DNN: "internet", SMFInstanceID: "ref-1",
			SNSSAI: amfctx.SNSSAISubscribed{SST: 1, SD: "000001"}}
		if cm == "CM-IDLE" {
			w.ue.SetCMState(amfctx.CMIdle)
		}
		return nil
	})
	smTransfer := func() error {
		b, err := json.Marshal(map[string]any{"pduSessionId": 1, "n1n2FailureTxfNotifURI": w.pcfS.URL + uepFailPath})
		if err != nil {
			return err
		}
		return w.call(http.MethodPost, uepPath(uepSUPIValue), "application/json", b)
	}
	sc.Step(`^the UE is CM-IDLE and is being paged for SM data$`, seeded(func() error {
		w.ue.PDUSessions[1] = &amfctx.PDUSession{PDUSessionID: 1, DNN: "internet", SMFInstanceID: "ref-1",
			SNSSAI: amfctx.SNSSAISubscribed{SST: 1, SD: "000001"}}
		w.ue.SetCMState(amfctx.CMIdle)
		if err := smTransfer(); err != nil {
			return err
		}
		if w.pager.count() != 1 {
			return fmt.Errorf("pagings for SM data = %d, want 1", w.pager.count())
		}
		return w.answerCause(http.StatusAccepted, "ATTEMPTING_TO_REACH_UE")
	}))
	sc.Step(`^the PCF has sent a UPDP transfer answered with 202$`, seeded(func() error {
		if err := w.send(uepFirst); err != nil {
			return err
		}
		return w.answerCause(http.StatusAccepted, "ATTEMPTING_TO_REACH_UE")
	}))
	sc.Step(`^the PCF has subscribed with n1MessageClass "UPDP" and a n1NotifyCallbackUri$`, func() error {
		return w.subscribed()
	})
	sc.Step(`^no UPDP subscription exists for the UE$`, seeded(func() error {
		if _, ok := w.ue.N1SubscriptionFor("UPDP"); ok {
			return fmt.Errorf("a subscription exists")
		}
		return nil
	}))
	sc.Step(`^the PCF callback answers 500$`, func() error {
		w.pcf.mu.Lock()
		defer w.pcf.mu.Unlock()
		w.pcf.notifyStatus = http.StatusInternalServerError
		return nil
	})
	sc.Step(`^the mock PCF answers the Create with 201 and a uePolicy$`, func() error {
		w.pcf.uePolicy = uepFirst
		return nil
	})
	sc.Step(`^the mock PCF answers the Create with 201 and no uePolicy$`, func() error { return w.build() })
	sc.Step(`^the mock PCF answers 400 to a Create with servingPlmn and 201 with a uePolicy otherwise$`, func() error {
		w.pcf.reject400, w.pcf.uePolicy = true, uepFirst
		return nil
	})
	sc.Step(`^the mock PCF answers every Create with (\d+)$`, func(status int) error {
		w.pcf.createStatus = status
		return nil
	})

	// ---- When ----
	sc.Step(`^the PCF sends a UPDP transfer$`, func() error {
		// Default UE state, unless an earlier step chose one ("unknown" builds
		// the AMF without a UE).
		if !w.built {
			if err := w.seed(); err != nil {
				return err
			}
		}
		return w.send(uepFirst)
	})
	sc.Step(`^the PCF sends a second UPDP transfer with a different container$`, func() error {
		return w.transfer(uepSecond)
	})
	sc.Step(`^the PCF sends a UPDP transfer with (a malformed multipart body|no binary N1 part|a contentId that matches no part)$`, func(defect string) error {
		if err := w.seed(); err != nil {
			return err
		}
		if err := w.beforeAction(); err != nil {
			return err
		}
		ct, body, err := w.updp(uepFirst)
		if err != nil {
			return err
		}
		switch defect {
		case "a malformed multipart body":
			body = body[:len(body)/3]
		case "no binary N1 part":
			ct, body, err = sharedsbi.EncodeRelated("", []sharedsbi.RelatedPart{{ContentType: "application/json",
				Body: []byte(`{"n1MessageContainer":{"n1MessageClass":"UPDP","n1MessageContent":{"contentId":"n1msg"}}}`)}})
		default:
			body = bytes.Replace(body, []byte(`"contentId":"n1msg"`), []byte(`"contentId":"other"`), 1)
		}
		if err != nil {
			return err
		}
		return w.call(http.MethodPost, uepPath(uepSUPIValue), ct, body)
	})
	sc.Step(`^the REGISTRATION COMPLETE is processed$`, func() error {
		if err := w.beforeAction(); err != nil {
			return err
		}
		return w.registrationComplete()
	})
	sc.Step(`^the UE returns with a "(Service Request|Registration Request)"$`, func(how string) error {
		return w.comeBack(how)
	})
	sc.Step(`^the paging guard expires$`, func() error {
		return uepEventually("the failure notification", func() bool { return len(w.pcf.on(uepFailPath)) > 0 })
	})
	sc.Step(`^the UE context is removed$`, seeded(func() error {
		w.mgr.Remove(context.Background(), w.ue)
		return nil
	}))
	sc.Step(`^the UE sends an UL NAS TRANSPORT with payload container type 0x05 carrying (.+)$`, func(name string) error {
		c, ok := uepUplink[name]
		if !ok {
			return fmt.Errorf("unknown UE policy message %q", name)
		}
		if err := w.seed(); err != nil {
			return err
		}
		return w.sendUplinkContainer(c)
	})
	sc.Step(`^the UE sends MANAGE UE POLICY COMPLETE$`, func() error {
		return w.sendUplinkContainer(uepUplink["MANAGE UE POLICY COMPLETE"])
	})
	sc.Step(`^the PCF subscribes with n1MessageClass "UPDP" and a n1NotifyCallbackUri$`, func() error {
		if err := w.seed(); err != nil {
			return err
		}
		return w.subscribe(uepSUPIValue, "UPDP", w.pcfS.URL+uepNotifyPath)
	})
	sc.Step(`^the PCF subscribes with (an unknown UE|no n1MessageClass|no n1NotifyCallbackUri)$`, func(input string) error {
		if err := w.seed(); err != nil {
			return err
		}
		ue, class, cb := uepSUPIValue, "UPDP", w.pcfS.URL+uepNotifyPath
		switch input {
		case "an unknown UE":
			ue = "imsi-001010000000099"
		case "no n1MessageClass":
			class = ""
		default:
			cb = ""
		}
		return w.subscribe(ue, class, cb)
	})
	sc.Step(`^the PCF deletes that subscription$`, func() error {
		if w.subID == "" {
			var r struct {
				ID string `json:"n1n2NotifySubscriptionId"`
			}
			if err := json.Unmarshal(w.ans.body, &r); err != nil || r.ID == "" {
				return fmt.Errorf("no subscription to delete")
			}
			w.subID = r.ID
		}
		return w.call(http.MethodDelete, uepPath(uepSUPIValue)+"/subscriptions/"+w.subID, "", nil)
	})
	sc.Step(`^the PCF deletes the subscription "([^"]+)"$`, func(id string) error {
		if err := w.seed(); err != nil {
			return err
		}
		return w.call(http.MethodDelete, uepPath(uepSUPIValue)+"/subscriptions/"+id, "", nil)
	})
	sc.Step(`^the AMF creates the UE policy association at registration$`, func() error {
		if err := w.build(); err != nil {
			return err
		}
		// The AMF registers in a mock NRF, so servingNfId is compared with what
		// the NRF actually received.
		var mu sync.Mutex
		nrfSrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			var p struct {
				ID string `json:"nfInstanceId"`
			}
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			w.nrfID = p.ID
			mu.Unlock()
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(rw, `{"heartBeatTimer":60}`)
		}))
		defer nrfSrv.Close()
		p, err := capability.NewProfile(capability.ReleaseConfig{Profile: w.profile}, func(string) string { return "" })
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), uepWait)
		defer cancel()
		if _, err := nrf.New(nrfSrv.URL, nrfSrv.Client(), newE2ELogger(w.log)).Register(ctx,
			amfsbi.BuildNFProfile(uepNFID, p, amfsbi.NamfCommunicationCatalog())); err != nil {
			return err
		}
		return w.register()
	})
	sc.Step(`^the UE registers$`, func() error { return w.register() })
	sc.Step(`^the operator posts push-policies for the UE$`, seeded(func() error {
		if err := w.beforeAction(); err != nil {
			return err
		}
		mux := http.NewServeMux()
		mux.Handle("POST /amf/v1/ue-contexts/{supi}/push-policies", mgmt.PushPoliciesHandler(
			w.mgr.GetBySUPI, w.pcfC, w.h.SendUEPolicyContainerSerial, "00101", "unavailable", newE2ELogger(w.log)))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/amf/v1/ue-contexts/"+uepSUPIValue+"/push-policies", nil))
		w.ans = uepAnswer{status: rec.Code, body: rec.Body.Bytes()}
		return nil
	}))
	sc.Step(`^the SMF sends an N1N2MessageTransfer of class SM$`, func() error {
		if err := w.beforeAction(); err != nil {
			return err
		}
		return smTransfer()
	})

	// ---- Then ----
	sc.Step(`^the answer is (\d+) with cause "([^"]+)"$`, func(s int, c string) error { return w.answerCause(s, c) })
	sc.Step(`^the answer is (\d+) with error cause "([^"]+)"$`, func(s int, c string) error { return w.answerError(s, c) })
	sc.Step(`^the answer is (\d+)$`, func(s int) error { return w.answer(s) })
	sc.Step(`^the answer is 202 with cause "ATTEMPTING_TO_REACH_UE" and a Location header$`, func() error {
		if w.ans.location == "" {
			return fmt.Errorf("202 without Location")
		}
		return w.answerCause(http.StatusAccepted, "ATTEMPTING_TO_REACH_UE")
	})
	sc.Step(`^the answer is 201 with a Location header$`, func() error {
		if w.ans.location == "" {
			return fmt.Errorf("no Location")
		}
		return w.answer(http.StatusCreated)
	})
	sc.Step(`^the last segment of Location equals n1n2NotifySubscriptionId$`, func() error {
		var r struct {
			ID string `json:"n1n2NotifySubscriptionId"`
		}
		if err := json.Unmarshal(w.ans.body, &r); err != nil || r.ID == "" {
			return fmt.Errorf("no n1n2NotifySubscriptionId in %s", w.ans.body)
		}
		w.subID = r.ID
		if got := w.ans.location[strings.LastIndex(w.ans.location, "/")+1:]; got != r.ID {
			return fmt.Errorf("Location %q, want last segment %q", w.ans.location, r.ID)
		}
		return nil
	})
	sc.Step(`^errInfo\.retryAfter is greater than 0$`, func() error {
		var r struct {
			ErrInfo struct {
				RetryAfter int `json:"retryAfter"`
			} `json:"errInfo"`
		}
		if err := json.Unmarshal(w.ans.body, &r); err != nil || r.ErrInfo.RetryAfter <= 0 {
			return fmt.Errorf("retryAfter = %d in %s", r.ErrInfo.RetryAfter, w.ans.body)
		}
		return nil
	})
	sc.Step(`^the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05$`, func() error {
		_, _, err := w.oneDL()
		return err
	})
	sc.Step(`^the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05 carrying that uePolicy$`, func() error {
		c, _, err := w.oneDL()
		if err == nil && !bytes.Equal(c, uepFirst) {
			err = fmt.Errorf("container = % x, want % x", c, uepFirst)
		}
		return err
	})
	sc.Step(`^the UE receives exactly one DL NAS TRANSPORT with the first container$`, func() error {
		c, _, err := w.oneDL()
		if err == nil && !bytes.Equal(c, uepFirst) {
			err = fmt.Errorf("container = % x, want the first % x", c, uepFirst)
		}
		return err
	})
	sc.Step(`^the payload container is byte-identical to the transferred container$`, func() error {
		c, _, err := w.oneDL()
		if err == nil && !bytes.Equal(c, uepFirst) {
			err = fmt.Errorf("container = % x, want % x", c, uepFirst)
		}
		return err
	})
	sc.Step(`^the DL NAS TRANSPORT has no PDU session ID$`, func() error {
		_, rest, err := w.oneDL()
		if err == nil && len(rest) != 0 {
			err = fmt.Errorf("unexpected optional IEs after the container: % x", rest)
		}
		return err
	})
	sc.Step(`^the UE receives the "(Service Accept|Registration Accept)" before exactly one DL NAS TRANSPORT with payload container type 0x05$`, func(accept string) error {
		if _, _, err := w.oneDL(); err != nil {
			return err
		}
		want := nas.MsgTypeServiceAccept
		if accept == "Registration Accept" {
			want = nas.MsgTypeRegistrationAccept
		}
		seen := false
		for _, m := range w.dl[w.mark:] {
			switch m.mt {
			case want:
				seen = true
			case nas.MsgTypeDLNASTransport:
				if !seen {
					return fmt.Errorf("DL NAS TRANSPORT before the %s", accept)
				}
				return nil
			}
		}
		return fmt.Errorf("no %s", accept)
	})
	sc.Step(`^the UE receives no NAS message$`, func() error {
		if err := w.drain(); err != nil {
			return err
		}
		all, err := w.received()
		if err == nil && len(all) != w.mark {
			err = fmt.Errorf("UE received %d NAS message(s), first %#x", len(all)-w.mark, byte(all[w.mark].mt))
		}
		return err
	})
	sc.Step(`^the UE receives no DL NAS TRANSPORT$`, func() error {
		if err := w.drain(); err != nil {
			return err
		}
		got, err := w.since(nas.MsgTypeDLNASTransport)
		if err == nil && len(got) != 0 {
			err = fmt.Errorf("UE received %d DL NAS TRANSPORT", len(got))
		}
		return err
	})
	sc.Step(`^no paging is sent$`, func() error {
		if n := w.pager.count() - w.pages; n != 0 {
			return fmt.Errorf("pagings = %d, want 0", n)
		}
		return nil
	})
	sc.Step(`^the gNB receives one PAGING for the UE$`, func() error {
		if n := w.pager.count() - w.pages; n != 1 {
			return fmt.Errorf("pagings = %d, want 1", n)
		}
		return nil
	})
	sc.Step(`^the PCF receives no failure notification after 3 times the paging guard$`, func() error {
		return w.noRequest(uepFailPath, 3*uepGuard)
	})
	sc.Step(`^the PCF receives no failure notification$`, func() error { return w.noRequest(uepFailPath, 3*uepGuard) })
	sc.Step(`^the PCF receives no second failure notification after 3 times the paging guard$`, func() error {
		return uepStays("a second failure notification", 3*uepGuard, func() bool { return len(w.pcf.on(uepFailPath)) == 1 })
	})
	sc.Step(`^the PCF receives exactly one failure notification with cause "([^"]+)"$`, func(cause string) error {
		if err := uepEventually("the failure notification", func() bool { return len(w.pcf.on(uepFailPath)) > 0 }); err != nil {
			return err
		}
		if err := uepStays("more than one failure notification", 2*uepGuard, func() bool { return len(w.pcf.on(uepFailPath)) == 1 }); err != nil {
			return err
		}
		var n struct {
			Cause string `json:"cause"`
		}
		r := w.pcf.on(uepFailPath)[0]
		if err := json.Unmarshal(r.body, &n); err != nil || n.Cause != cause {
			return fmt.Errorf("notification %s, want cause %s", r.body, cause)
		}
		return nil
	})
	sc.Step(`^its n1n2MsgDataUri equals the Location of the 202$`, func() error {
		var n struct {
			URI string `json:"n1n2MsgDataUri"`
		}
		if err := json.Unmarshal(w.pcf.on(uepFailPath)[0].body, &n); err != nil || n.URI == "" || n.URI != w.ans.location {
			return fmt.Errorf("n1n2MsgDataUri %q, Location %q", n.URI, w.ans.location)
		}
		return nil
	})
	var notified []byte
	sc.Step(`^the PCF receives one N1MessageNotify as multipart/related$`, func() error {
		if err := uepEventually("the N1MessageNotify", func() bool { return len(w.pcf.on(uepNotifyPath)) > 0 }); err != nil {
			return err
		}
		if err := uepStays("more than one N1MessageNotify", 100*time.Millisecond, func() bool { return len(w.pcf.on(uepNotifyPath)) == 1 }); err != nil {
			return err
		}
		if ct := w.pcf.on(uepNotifyPath)[0].contentType; !strings.HasPrefix(ct, "multipart/related") {
			return fmt.Errorf("Content-Type = %q", ct)
		}
		return nil
	})
	sc.Step(`^it carries n1MessageClass "UPDP" and the n1NotifySubscriptionId of the subscription$`, func() error {
		r := w.pcf.on(uepNotifyPath)[0]
		parts, err := sharedsbi.DecodeRelated(r.contentType, bytes.NewReader(r.body))
		if err != nil || len(parts) != 2 {
			return fmt.Errorf("parts = %d, err = %v", len(parts), err)
		}
		var n struct {
			ID        string `json:"n1NotifySubscriptionId"`
			Container struct {
				Class   string `json:"n1MessageClass"`
				Content struct {
					ContentID string `json:"contentId"`
				} `json:"n1MessageContent"`
			} `json:"n1MessageContainer"`
		}
		if err := json.Unmarshal(parts[0].Body, &n); err != nil {
			return err
		}
		if n.ID != w.subID || n.Container.Class != "UPDP" || n.Container.Content.ContentID != parts[1].ContentID ||
			parts[1].ContentType != "application/vnd.3gpp.5gnas" {
			return fmt.Errorf("notification %s, part %q %q, subscription %s", parts[0].Body, parts[1].ContentID, parts[1].ContentType, w.subID)
		}
		notified = parts[1].Body
		return nil
	})
	sc.Step(`^the binary part is byte-identical to the uplink container$`, func() error {
		if len(w.lastUL) == 0 || !bytes.Equal(notified, w.lastUL) {
			return fmt.Errorf("binary part % x, want % x", notified, w.lastUL)
		}
		return nil
	})
	sc.Step(`^the PCF receives no N1MessageNotify$`, func() error { return w.noRequest(uepNotifyPath, 300*time.Millisecond) })
	sc.Step(`^the AMF logs the UE policy container$`, func() error {
		if !w.logged("no UPDP subscription — UE policy container only logged") {
			return fmt.Errorf("container not logged")
		}
		return nil
	})
	sc.Step(`^the AMF logs the failed notification$`, func() error {
		return uepEventually("the failure log", func() bool { return w.logged("notification to the UE policy consumer failed") })
	})
	sc.Step(`^the NAS connection of the UE stays up$`, func() error {
		var before, after uint32
		var up bool
		if err := w.run(func() {
			before = w.ue.SecurityCtx.UplinkCount
			up = w.ue.CMState == amfctx.CMConnected && w.ue.State == amfctx.GMMRegistered
		}); err != nil {
			return err
		}
		if !up || w.gnb.releaseCount() != 0 {
			return fmt.Errorf("UE released (connected/registered=%v, releases=%d)", up, w.gnb.releaseCount())
		}
		if err := w.sendUplinkContainer(uepUplink["MANAGE UE POLICY COMPLETE"]); err != nil {
			return err
		}
		if err := w.run(func() { after = w.ue.SecurityCtx.UplinkCount }); err != nil {
			return err
		}
		if after != before+1 {
			return fmt.Errorf("further uplink NAS not processed")
		}
		return nil
	})
	sc.Step(`^the Create body carries "notificationUri", "supi" and "guami"$`, func() error {
		c := w.creates()
		if len(c) != 1 {
			return fmt.Errorf("Create requests = %d, want 1", len(c))
		}
		want := map[string]any{
			"notificationUri": uepAPIRoot + amfsbi.UEPolicyCallbackPath + "/" + uepSUPIValue,
			"supi":            uepSUPIValue,
			"guami":           map[string]any{"plmnId": map[string]any{"mcc": "001", "mnc": "01"}, "amfId": "020001"},
		}
		for k, v := range want {
			if !reflect.DeepEqual(c[0][k], v) {
				return fmt.Errorf("%s = %v, want %v", k, c[0][k], v)
			}
		}
		return nil
	})
	sc.Step(`^"servingNfId" is the NF instance ID the AMF registered in the NRF$`, func() error {
		if got := w.creates()[0]["servingNfId"]; w.nrfID == "" || got != w.nrfID {
			return fmt.Errorf("servingNfId = %v, NRF registration %q", got, w.nrfID)
		}
		return nil
	})
	sc.Step(`^"suppFeat" is "0"$`, func() error {
		if got := w.creates()[0]["suppFeat"]; got != "0" {
			return fmt.Errorf("suppFeat = %v", got)
		}
		return nil
	})
	sc.Step(`^"servingPlmn" is an object with mcc and mnc$`, func() error {
		want := map[string]any{"mcc": "001", "mnc": "01"}
		if got := w.creates()[0]["servingPlmn"]; !reflect.DeepEqual(got, want) {
			return fmt.Errorf("servingPlmn = %v, want %v", got, want)
		}
		return nil
	})
	sc.Step(`^the mock PCF received exactly (\d+) Create requests$`, func(n int) error {
		if got := len(w.creates()); got != n {
			return fmt.Errorf("Create requests = %d, want %d", got, n)
		}
		return nil
	})
	sc.Step(`^the second Create has no "servingPlmn" and is otherwise equal to the first$`, func() error {
		c := w.creates()
		if len(c) != 2 || c[0]["servingPlmn"] == nil {
			return fmt.Errorf("Create bodies = %v", c)
		}
		if _, has := c[1]["servingPlmn"]; has {
			return fmt.Errorf("second Create carries servingPlmn")
		}
		delete(c[0], "servingPlmn")
		if !reflect.DeepEqual(c[0], c[1]) {
			return fmt.Errorf("second Create %v differs from %v", c[1], c[0])
		}
		return nil
	})
	sc.Step(`^the registration succeeds$`, func() error {
		var registered, ongoing bool
		if err := w.run(func() {
			registered, ongoing = w.ue.State == amfctx.GMMRegistered, w.ue.RegistrationOngoing()
		}); err != nil {
			return err
		}
		if !registered || ongoing {
			return fmt.Errorf("registered = %v ongoing = %v", registered, ongoing)
		}
		return nil
	})
	sc.Step(`^the answer and the signalling are those of the existing SM transfer for (CM-CONNECTED|CM-IDLE)$`, func(cm string) error {
		if err := w.drain(); err != nil {
			return err
		}
		all, err := w.received()
		if err != nil {
			return err
		}
		if len(all) != w.mark {
			return fmt.Errorf("SM transfer sent %d NAS message(s)", len(all)-w.mark)
		}
		pages, paged := w.pager.count()-w.pages, w.ue.PagedPDUSessions()
		if cm == "CM-CONNECTED" {
			if pages != 0 || len(paged) != 0 || w.ans.location != "" {
				return fmt.Errorf("pages=%d paged=%v location=%q", pages, paged, w.ans.location)
			}
			return w.answerCause(http.StatusOK, "N1_N2_TRANSFER_INITIATED")
		}
		// rel19 (the default profile): 202 with Location.
		if pages != 1 || len(paged) != 1 || w.ans.location == "" || w.ue.HasStoredUEPolicy() {
			return fmt.Errorf("pages=%d paged=%v location=%q", pages, paged, w.ans.location)
		}
		return w.answerCause(http.StatusAccepted, "ATTEMPTING_TO_REACH_UE")
	})
}
