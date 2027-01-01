package main

// sm_context_release_steps_test.go - godog runner for
// ../../tests/features/sm_context_release.feature (@smctx-release).
//
// The suite lives in package main because HTTPSMFClient and NGAPSenderWithSMF
// are declared here. The client talks to an in-process TLS SMF peer; every
// caller cause is produced by the real NAS handler paths (HandleNASMessage,
// InitiateNetworkPDUSessionRelease, HandleUDMDeregistration,
// SendNetworkDeregistration). Only the "AMF sends ReleaseSMContext" scenarios
// (answers of the SMF, docs/procedures/PduSessionRelease.md §5.3) call the
// release seam directly.
// Ref: TS 29.502 §5.2.2.4, Table 6.1.6.3.8-1; TS 29.500 §5.2.7.2.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nia"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

const (
	smrWait     = 5 * time.Second
	smrSMFRoot  = "/nsmf-pdusession/v1/sm-contexts/"
	smrProblem  = "application/problem+json"
	smrTMSI     = uint32(1)
	smrDeregRsn = "UDM deregistration"
)

// ---- SMF peer -----------------------------------------------------------

type smrRequest struct {
	method, path, contentType, body string
}

type smrPeer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	post relAnswer
	del  relAnswer
	reqs []smrRequest
}

func newSMRPeer() *smrPeer {
	p := &smrPeer{post: relAnswer{status: http.StatusNoContent}, del: relAnswer{status: http.StatusNoContent}}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.reqs = append(p.reqs, smrRequest{r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(raw)})
		a := p.post
		if r.Method == http.MethodDelete {
			a = p.del
		}
		p.mu.Unlock()
		a.write(w)
	}))
	return p
}

func (p *smrPeer) requests() []smrRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]smrRequest(nil), p.reqs...)
}

func (p *smrPeer) count(method string) int {
	n := 0
	for _, r := range p.requests() {
		if r.method == method {
			n++
		}
	}
	return n
}

// ---- NAS sender ---------------------------------------------------------

// smrSender is the NAS handler sender: N1/N2 sends are no-ops, the release goes
// through the production NGAPSenderWithSMF seam and reports its outcome.
type smrSender struct {
	seam *NGAPSenderWithSMF
	done chan error
}

func (s *smrSender) ReleaseSMContext(ctx context.Context, ref string, data nasmsg.SMContextReleaseData) error {
	err := s.seam.ReleaseSMContext(ctx, ref, data)
	s.done <- err
	return err
}
func (s *smrSender) SendDownlinkNASTransport(*amfctx.UEContext, []byte) error { return nil }
func (s *smrSender) SendInitialContextSetupRequest(*amfctx.UEContext, []byte, [32]byte, byte, byte,
	uint16, uint16, []amfngap.PDUSessionSetupItemCxtReq) error {
	return nil
}
func (s *smrSender) SendPDUSessionResourceSetupRequest(*amfctx.UEContext, uint8, []byte, []byte) error {
	return nil
}
func (s *smrSender) SendPDUSessionResourceReleaseCommand(*amfctx.UEContext, uint8, []byte) error {
	return nil
}
func (s *smrSender) SendPDUSessionResourceModifyRequest(*amfctx.UEContext, uint8, []byte, []byte) error {
	return nil
}
func (s *smrSender) SendUEContextReleaseCommandForUE(*amfctx.UEContext, int, int64) error { return nil }
func (s *smrSender) SendPaging(*amfctx.UEContext) error                                   { return nil }

type smrUDM struct{}

func (smrUDM) RegisterAMF(context.Context, string, string, string) error { return nil }
func (smrUDM) GetAMSubscriptionData(context.Context, string) (*procedures.UDMAMSubscription, error) {
	return &procedures.UDMAMSubscription{}, nil
}
func (smrUDM) DeregisterUECM(context.Context, string) error { return nil }

// smrNeverTimer keeps the de-registration supervision timers from firing.
type smrNeverTimer struct{}

func (smrNeverTimer) Stop() bool { return true }

// ---- world --------------------------------------------------------------

type smrWorld struct {
	peer   *smrPeer
	logs   *redirLogBuf
	sender *smrSender
	h      *nasmsg.Handler
	ue     *amfctx.UEContext

	relErrs []error // outcome of every release call observed
}

func (w *smrWorld) close() {
	if w.peer != nil {
		w.peer.srv.Close()
	}
}

func smrRef(psi int) string { return fmt.Sprintf("sm-ctx-ref-%d", psi) }

func smrReleasePath(ref string) string { return smrSMFRoot + ref + "/release" }

func (w *smrWorld) consumer(profile string) error {
	var p *capability.Profile
	if profile != "" {
		var err error
		if p, err = capability.NewProfile(capability.ReleaseConfig{Profile: profile},
			func(string) string { return "" }); err != nil {
			return err
		}
	}
	// A scenario may replace the Background consumer (other release profile):
	// the UE keeps the PDU sessions it already holds.
	var held []uint8
	if w.ue != nil {
		for psi := range w.ue.PDUSessions {
			held = append(held, psi)
		}
	}
	w.close()
	w.peer = newSMRPeer()
	w.logs = &redirLogBuf{}
	logger := slog.New(slog.NewJSONHandler(w.logs, nil)).With("nf", "AMF")
	client := &HTTPSMFClient{address: strings.TrimPrefix(w.peer.srv.URL, "https://"),
		client: w.peer.srv.Client(), profile: p, logger: logger}
	w.sender = &smrSender{seam: &NGAPSenderWithSMF{smf: client}, done: make(chan error, 16)}

	mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01"}, nil, nil, nil)
	reg := procedures.NewRegistrationHandler(mgr, nil, smrUDM{}, nil, "amf-001", "001", "01", logger)
	reg.WithNSSAASpecLiteral(profile == "rel19")
	w.h = nasmsg.NewHandler(w.sender, reg, logger)
	w.h.SetPager(w.sender)
	w.h.SetReleaseGuardsForTest(time.Hour, time.Hour)

	ue := mgr.AllocateUEContext(1)
	mgr.SetSUPI(ue, "imsi-001010000000001")
	ue.RANUENGAPId = 1
	ue.State = amfctx.GMMRegistered
	ue.SetCMState(amfctx.CMConnected)
	ue.SecurityCtx.Active = true
	ue.SecurityCtx.IntegrityAlgID, ue.SecurityCtx.CipheringAlgID = 2, 2 // NIA2, NEA2
	ue.SecurityCtx.KNASint = bytes.Repeat([]byte{0x11}, 16)
	ue.SecurityCtx.KNASenc = bytes.Repeat([]byte{0x22}, 16)
	ue.SecurityCtx.KAMF = bytes.Repeat([]byte{0x33}, 32)
	ue.UESecCapEA[2], ue.UESecCapIA[2] = true, true
	ue.AllowedNSSAI = []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}
	ue.PDUSessions = map[uint8]*amfctx.PDUSession{}
	w.ue = ue
	for _, psi := range held {
		if err := w.holds(int(psi)); err != nil {
			return err
		}
	}
	return nil
}

func (w *smrWorld) consumerProfile(name string) error { return w.consumer(name) }
func (w *smrWorld) consumerNoProfile() error          { return w.consumer("") }

func (w *smrWorld) holds(psi int) error {
	w.ue.Lock()
	defer w.ue.Unlock()
	w.ue.PDUSessions[uint8(psi)] = &amfctx.PDUSession{PDUSessionID: uint8(psi), SMFInstanceID: smrRef(psi)}
	return nil
}

// uplink integrity-protects a plain 5GMM message and runs it through the NAS
// handler (TS 24.501 §4.4; TS 33.501 §D.3).
func (w *smrWorld) uplink(plain []byte) error {
	count := w.ue.SecurityCtx.UplinkCount
	sqn := byte(count)
	mac, err := nia.NIA2(w.ue.SecurityCtx.KNASint, count, 0x01, 0x00, append([]byte{sqn}, plain...))
	if err != nil {
		return err
	}
	pdu := []byte{nas.PDMobilityManagement, byte(nas.SecurityHeaderIntegrityProtected)}
	pdu = append(append(pdu, mac...), sqn)
	return w.h.HandleNASMessage(context.Background(), w.ue, append(pdu, plain...))
}

// ulSM carries a 5GSM message in UL NAS TRANSPORT (TS 24.501 §8.2.10).
func (w *smrWorld) ulSM(psi uint8, sm []byte) error {
	pdu := []byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeULNASTransport),
		nas.PayloadContainerTypeN1SM, byte(len(sm) >> 8), byte(len(sm))}
	return w.uplink(append(append(pdu, sm...), 0x12, psi))
}

// serviceRequestInactive is a SERVICE REQUEST whose PDU session status (0x50)
// reports no active PDU session.
func (w *smrWorld) serviceRequestInactive() error {
	return w.uplink([]byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeServiceRequest),
		nas.ServiceTypeSignalling << 4, 0x00, 0x07, 0xF4, 0x00, 0x41, 0x00, 0x00, 0x00, byte(smrTMSI),
		0x50, 0x02, 0x00, 0x00})
}

func (w *smrWorld) ueDeregisters() error {
	// switch off, 3GPP access; mobile identity: 5G-S-TMSI (TS 24.501 §8.2.12).
	return w.uplink([]byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeDeregistrationRequestUE),
		0x09, 0x00, 0x07, 0xF4, 0x00, 0x41, 0x00, 0x00, 0x00, byte(smrTMSI)})
}

func (w *smrWorld) networkRelease(cause uint8) error {
	return w.h.InitiateNetworkPDUSessionRelease(context.Background(), w.ue, 1, cause)
}

func (w *smrWorld) releaseComplete() error {
	return w.ulSM(1, []byte{nas.PDGroupSessionManagement, 1, 0x00, byte(nas.MsgTypePDUSessionReleaseComplete)})
}

func (w *smrWorld) udmDereg(reason string) error {
	w.h.SetTimerSchedulerForTest(func(time.Duration, func()) amfctx.TimerStopper { return smrNeverTimer{} })
	if !w.h.HandleUDMDeregistration(context.Background(), w.ue, reason, "3GPP_ACCESS") {
		return fmt.Errorf("%s %q not handled", smrDeregRsn, reason)
	}
	return w.barrier()
}

func (w *smrWorld) barrier() error {
	done := make(chan struct{})
	w.ue.EnqueueSerial(func() { close(done) })
	select {
	case <-done:
		return nil
	case <-time.After(smrWait):
		return fmt.Errorf("UE serial queue did not drain within %s", smrWait)
	}
}

func (w *smrWorld) trigger(name string) error {
	switch name {
	case "the UE reports PDU session 1 inactive in the PDU session status":
		return w.serviceRequestInactive()
	case "the UE reports PDU session 1 inactive while a network release is in flight":
		if err := w.networkRelease(nas.Cause5GSMReactivationRequested); err != nil {
			return err
		}
		return w.serviceRequestInactive()
	case "the UE requests a new PDU session with the already active PDU session identity":
		// The new establishment then fails for lack of an SMF create client:
		// only the release of the old context is under test.
		_ = w.ulSM(1, []byte{nas.PDGroupSessionManagement, 1, 0x01,
			byte(nas.MsgTypePDUSessionEstablishmentRequest), 0xFF, 0xFF})
		return nil
	case "a network release with 5GSM cause 39 completes with Release Complete":
		if err := w.networkRelease(39); err != nil {
			return err
		}
		return w.releaseComplete()
	case "a network release with 5GSM cause 36 completes with Release Complete":
		if err := w.networkRelease(36); err != nil {
			return err
		}
		return w.releaseComplete()
	case "a network release with 5GSM cause 39 ends on the guard timer":
		w.h.SetReleaseGuardsForTest(time.Hour, time.Millisecond)
		return w.networkRelease(39)
	case "a network release with 5GSM cause 39 ends locally after paging expiry":
		w.h.SetReleaseGuardsForTest(time.Millisecond, time.Hour)
		w.ue.SetCMState(amfctx.CMIdle)
		return w.networkRelease(39)
	case "the UDM deregisters the UE with reason SUBSCRIPTION_WITHDRAWN":
		return w.udmDereg("SUBSCRIPTION_WITHDRAWN")
	case "the UDM deregisters the UE with reason REREGISTRATION_REQUIRED":
		return w.udmDereg("REREGISTRATION_REQUIRED")
	case "the UE initiates deregistration":
		return w.ueDeregisters()
	case "the UE initiates the PDU session release":
		return w.ulSM(1, []byte{nas.PDGroupSessionManagement, 1, 1,
			byte(nas.MsgTypePDUSessionReleaseRequest), 0x59, 0x24})
	case "a network initiated deregistration completes":
		w.h.SetTimerSchedulerForTest(func(time.Duration, func()) amfctx.TimerStopper { return smrNeverTimer{} })
		if err := w.h.SendNetworkDeregistration(context.Background(), w.ue, 0, 1, false); err != nil {
			return err
		}
		if n := len(w.peer.requests()); n != 0 {
			return fmt.Errorf("%d release request(s) before the DEREGISTRATION ACCEPT", n)
		}
		return w.uplink([]byte{nas.PDMobilityManagement, 0x00, byte(nas.MsgTypeDeregistrationAcceptNW)})
	}
	return fmt.Errorf("unknown trigger %q", name)
}

// await collects n release calls, then drains the UE serial queue and any
// further call already reported.
func (w *smrWorld) await(n int) error {
	deadline := time.After(smrWait)
	for len(w.relErrs) < n {
		select {
		case err := <-w.sender.done:
			w.relErrs = append(w.relErrs, err)
		case <-deadline:
			return fmt.Errorf("observed %d release call(s), want %d", len(w.relErrs), n)
		}
	}
	if err := w.barrier(); err != nil {
		return err
	}
	for {
		select {
		case err := <-w.sender.done:
			w.relErrs = append(w.relErrs, err)
		default:
			return nil
		}
	}
}

func (w *smrWorld) releasesBecause(name string) error {
	w.ue.Lock()
	n := len(w.ue.PDUSessions)
	w.ue.Unlock()
	if err := w.trigger(name); err != nil {
		return err
	}
	return w.await(n)
}

func (w *smrWorld) sendsRelease() error {
	// The §5.3 answer scenarios: the caller's cause is irrelevant.
	ctx, cancel := context.WithTimeout(context.Background(), smrWait)
	defer cancel()
	_ = w.sender.ReleaseSMContext(ctx, smrRef(1), nasmsg.SMContextReleaseData{})
	w.relErrs = append(w.relErrs, <-w.sender.done)
	return nil
}

// ---- Then ---------------------------------------------------------------

func (w *smrWorld) onePOST() error {
	r := w.peer.requests()
	if len(r) != 1 || r[0].method != http.MethodPost || r[0].path != smrReleasePath(smrRef(1)) {
		return fmt.Errorf("requests = %+v, want one POST %s", r, smrReleasePath(smrRef(1)))
	}
	return nil
}

func (w *smrWorld) jsonBody(want map[string]any) error {
	r := w.peer.requests()
	if len(r) != 1 {
		return fmt.Errorf("requests = %+v, want exactly one", r)
	}
	if r[0].contentType != "application/json" {
		return fmt.Errorf("Content-Type = %q, want application/json", r[0].contentType)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(r[0].body), &got); err != nil || got == nil {
		return fmt.Errorf("body %q is not a JSON object: %w", r[0].body, err)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		return fmt.Errorf("SmContextReleaseData = %s, want %v", r[0].body, want)
	}
	return nil
}

func (w *smrWorld) withCause(cause string) error {
	return w.jsonBody(map[string]any{"cause": cause})
}

func (w *smrWorld) emptyObject(body string) error {
	if body != "{}" {
		return fmt.Errorf("unexpected body expectation %q", body)
	}
	if err := w.jsonBody(map[string]any{}); err != nil {
		return err
	}
	if got := w.peer.requests()[0].body; got != body {
		return fmt.Errorf("body = %q, want %q", got, body)
	}
	return nil
}

func (w *smrWorld) treatedAsReleased() error {
	if len(w.relErrs) == 0 {
		return fmt.Errorf("no release call observed")
	}
	for _, err := range w.relErrs {
		if err != nil && !errors.Is(err, nasmsg.ErrSMContextNotFound) {
			return fmt.Errorf("release failed: %w", err)
		}
	}
	held := func() []string {
		w.ue.Lock()
		defer w.ue.Unlock()
		var refs []string
		for _, s := range w.ue.PDUSessions {
			if strings.HasPrefix(s.SMFInstanceID, "sm-ctx-ref-") {
				refs = append(refs, s.SMFInstanceID)
			}
		}
		return refs
	}
	deadline := time.After(smrWait)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if len(held()) == 0 {
			return nil
		}
		select {
		case <-tick.C:
		case <-deadline:
			return fmt.Errorf("UE context still holds %v", held())
		}
	}
}

func (w *smrWorld) onePOSTEach(n int) error {
	got := map[string]int{}
	for _, r := range w.peer.requests() {
		if r.method == http.MethodPost {
			got[r.path]++
		}
	}
	if len(got) != n {
		return fmt.Errorf("release POSTs = %v, want %d smContextRefs", got, n)
	}
	for psi := 1; psi <= n; psi++ {
		if got[smrReleasePath(smrRef(psi))] != 1 {
			return fmt.Errorf("release POSTs = %v, want exactly one for %s", got, smrRef(psi))
		}
	}
	return nil
}

func (w *smrWorld) noDELETE() error {
	if n := w.peer.count(http.MethodDelete); n != 0 {
		return fmt.Errorf("SMF peer received %d DELETE request(s), want none", n)
	}
	return nil
}

func (w *smrWorld) answersPOSTReleasedData(status int) error {
	w.peer.mu.Lock()
	defer w.peer.mu.Unlock()
	w.peer.post = relAnswer{status, "application/json", `{"apnRateStatus":{"remainPacketsUl":1}}`}
	return nil
}

func (w *smrWorld) answersPOSTProblem(status int, mediaType, cause string) error {
	w.peer.mu.Lock()
	defer w.peer.mu.Unlock()
	w.peer.post = relAnswer{status, mediaType, fmt.Sprintf(`{"status":%d,"cause":%q}`, status, cause)}
	return nil
}

func (w *smrWorld) answersPOST(status int, mediaType string) error {
	w.peer.mu.Lock()
	defer w.peer.mu.Unlock()
	body := "404 page not found\n"
	if status == http.StatusMethodNotAllowed {
		body = "Method Not Allowed\n"
	}
	w.peer.post = relAnswer{status, mediaType, body}
	return nil
}

func (w *smrWorld) answersDELETE(status int) error {
	w.peer.mu.Lock()
	defer w.peer.mu.Unlock()
	w.peer.del = relAnswer{status: status}
	return nil
}

func (w *smrWorld) upgraded(status int) error {
	w.peer.mu.Lock()
	defer w.peer.mu.Unlock()
	w.peer.post = relAnswer{status: status}
	return nil
}

func (w *smrWorld) received(posts, dels int) error {
	p, d := w.peer.count(http.MethodPost), w.peer.count(http.MethodDelete)
	if p != posts || d != dels || len(w.peer.requests()) != posts+dels {
		return fmt.Errorf("SMF peer received %+v, want %d POST and %d DELETE", w.peer.requests(), posts, dels)
	}
	return nil
}

func (w *smrWorld) receivedOnePOST(posts, dels int) error { return w.received(posts, dels) }

func (w *smrWorld) deleteNoBody() error {
	for _, r := range w.peer.requests() {
		if r.method == http.MethodDelete {
			if r.body != "" || r.path != smrSMFRoot+smrRef(1) {
				return fmt.Errorf("DELETE %s body %q, want %s without body", r.path, r.body, smrSMFRoot+smrRef(1))
			}
			return nil
		}
	}
	return fmt.Errorf("no DELETE request received")
}

func (w *smrWorld) resultSuccess() error {
	if len(w.relErrs) == 0 || w.relErrs[len(w.relErrs)-1] != nil {
		return fmt.Errorf("release results = %v, want success", w.relErrs)
	}
	return nil
}

func (w *smrWorld) resultError() error {
	if len(w.relErrs) == 0 || w.relErrs[len(w.relErrs)-1] == nil {
		return fmt.Errorf("release results = %v, want an error", w.relErrs)
	}
	// "not found" would make every caller treat the context as released.
	if err := w.relErrs[len(w.relErrs)-1]; errors.Is(err, nasmsg.ErrSMContextNotFound) {
		return fmt.Errorf("release failure reported as SM context not found: %w", err)
	}
	return nil
}

func (w *smrWorld) warnedFallback() error {
	for _, r := range w.logs.records("PduSessionRelease") {
		if r["level"] == "WARN" && r["http_route"] == "DELETE (fallback)" {
			return nil
		}
	}
	return fmt.Errorf("no WARN record for the DELETE fallback: %v", w.logs.records("PduSessionRelease"))
}

func (w *smrWorld) unreachable() error {
	w.peer.srv.Close()
	return nil
}

func (w *smrWorld) logged(specRef, result string) error {
	for _, r := range w.logs.records("PduSessionRelease") {
		if r["spec_ref"] == specRef && r["result"] == result {
			return nil
		}
	}
	return fmt.Errorf("no record with spec_ref %q result %q: %v", specRef, result, w.logs.records("PduSessionRelease"))
}

func initializeSMContextReleaseScenario(sc *godog.ScenarioContext) {
	w := &smrWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = smrWorld{}
		return ctx, nil
	})
	sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		w.close()
		return ctx, nil
	})

	sc.Step(`^an AMF release consumer with release profile "([^"]+)" and a recording SMF peer$`, w.consumerProfile)
	sc.Step(`^an AMF release consumer with no release profile and a recording SMF peer$`, w.consumerNoProfile)
	sc.Step(`^the AMF release consumer holds a UE context with PDU session (\d+) and its smContextRef$`, w.holds)
	sc.Step(`^the AMF release consumer also holds PDU session (\d+) with its smContextRef for that UE$`, w.holds)

	sc.Step(`^the AMF releases the SM context because (.+)$`, w.releasesBecause)
	sc.Step(`^the AMF sends ReleaseSMContext for that smContextRef$`, w.sendsRelease)

	sc.Step(`^the SMF peer received exactly one request, a POST on the release custom operation of that smContextRef$`, w.onePOST)
	sc.Step(`^the release request is "application/json" SmContextReleaseData with cause "([^"]+)"$`, w.withCause)
	sc.Step(`^the release request is "application/json" with the body "([^"]+)"$`, w.emptyObject)
	sc.Step(`^the AMF treats the SM context as released$`, w.treatedAsReleased)
	sc.Step(`^the SMF peer received exactly one release POST for each of the (\d+) smContextRefs$`, w.onePOSTEach)
	sc.Step(`^the SMF peer received no DELETE request$`, w.noDELETE)

	sc.Step(`^the SMF peer answers the release POST with (\d+) and a SmContextReleasedData body$`, w.answersPOSTReleasedData)
	sc.Step(`^the SMF peer answers the release POST with (\d+) "([^"]+)" and cause "([^"]+)"$`, w.answersPOSTProblem)
	sc.Step(`^the SMF peer answers the release POST with (\d+) "([^"]+)"$`, w.answersPOST)
	sc.Step(`^the SMF peer answers the DELETE with (\d+)$`, w.answersDELETE)
	sc.Step(`^the SMF peer is upgraded and answers the release POST with (\d+)$`, w.upgraded)
	sc.Step(`^the SMF peer received exactly (\d+) POST and (\d+) DELETE requests$`, w.receivedOnePOST)
	sc.Step(`^the DELETE request has no body$`, w.deleteNoBody)
	sc.Step(`^the AMF release result is success$`, w.resultSuccess)
	sc.Step(`^the AMF release result is an error$`, w.resultError)
	sc.Step(`^the AMF logs the DELETE fallback at WARN$`, w.warnedFallback)
	sc.Step(`^the SMF peer is not reachable for the release$`, w.unreachable)
	sc.Step(`^the AMF release log has spec_ref "([^"]+)" and result "([^"]+)"$`, w.logged)
}

func TestSMContextReleaseFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initializeSMContextReleaseScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/sm_context_release.feature"},
			TestingT: t,
			Strict:   true,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
