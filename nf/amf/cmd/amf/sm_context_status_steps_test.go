package main

// sm_context_status_steps_test.go - godog runners for
// ../../tests/features/sm_context_status_notify.feature.
//
// @smctx-status-create drives HTTPSMFClient (rel19 through the UL NAS TRANSPORT
// path of the NAS handler, so the stored notifyId is the production one) against
// a TLS SMF peer. @smctx-status-callback serves the AMF SBI handler over TLS,
// wired to the NAS handler as main.go does, and records SMF, N1 and N2 traffic.
// Ref: TS 29.502 §5.2.2.2.1, §5.2.2.5.1, §6.1.5.2; TS 29.500 §6.2.3.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/oklog/ulid/v2"
	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	amfsbi "github.com/francurieses/claudia-5gc/nf/amf/internal/sbi"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/store"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

const (
	scsSUPI       = "imsi-001010000000001"
	scsAPIRoot    = "https://amf.5gc.local:8001"
	scsCreatePath = "/nsmf-pdusession/v1/sm-contexts"
	scsProc       = "SMContextStatusNotify"
	// scsShortGuard is long enough for the notification to arrive first.
	scsShortGuard = 500 * time.Millisecond
)

// ---- SMF peer and N1/N2 sender -------------------------------------------

type scsSMF struct {
	srv     *httptest.Server
	mu      sync.Mutex
	creates []string
	other   []string // every other request path
}

func newSCSSMF() *scsSMF {
	p := &scsSMF{}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.URL.Path != scsCreatePath {
			p.other = append(p.other, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		p.creates = append(p.creates, string(raw))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"smContextRef":"ref-%d","n1SmMsg":"AQID","n2SmInfo":"BAUG"}`, len(p.creates))
	}))
	return p
}

func (p *scsSMF) seen() (creates, other []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.creates...), append([]string(nil), p.other...)
}

// scsSender is the production NGAPSenderWithSMF with the NGAP sends replaced by
// a counter; the SMF calls stay the real ones.
type scsSender struct {
	*NGAPSenderWithSMF
	mu sync.Mutex
	n2 []string
}

func (s *scsSender) rec(what string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n2 = append(s.n2, what)
	return nil
}
func (s *scsSender) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.n2...)
}
func (s *scsSender) HasN2Association(*amfctx.UEContext) bool { return true }
func (s *scsSender) SendDownlinkNASTransport(*amfctx.UEContext, []byte) error {
	return s.rec("DownlinkNASTransport")
}
func (s *scsSender) SendInitialContextSetupRequest(*amfctx.UEContext, []byte, [32]byte, byte, byte,
	uint16, uint16, []amfngap.PDUSessionSetupItemCxtReq) error {
	return s.rec("InitialContextSetup")
}
func (s *scsSender) SendPDUSessionResourceSetupRequest(*amfctx.UEContext, uint8, []byte, []byte) error {
	return s.rec("ResourceSetup")
}
func (s *scsSender) SendPDUSessionResourceReleaseCommand(*amfctx.UEContext, uint8, []byte) error {
	return s.rec("ResourceRelease")
}
func (s *scsSender) SendPDUSessionResourceModifyRequest(*amfctx.UEContext, uint8, []byte, []byte) error {
	return s.rec("ResourceModify")
}
func (s *scsSender) SendUEContextReleaseCommandForUE(*amfctx.UEContext, int, int64) error {
	return s.rec("UEContextRelease")
}
func (s *scsSender) SendPaging(*amfctx.UEContext) error { return s.rec("Paging") }

// scsStore records the persisted UE records.
type scsStore struct {
	store.Store
	mu   sync.Mutex
	recs []store.UERecord
}

func (s *scsStore) UpsertUE(_ context.Context, rec *store.UERecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, *rec)
	return nil
}

func (s *scsStore) last() (store.UERecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recs) == 0 {
		return store.UERecord{}, false
	}
	return s.recs[len(s.recs)-1], true
}

// ---- world ----------------------------------------------------------------

type scsWorld struct {
	smf    *scsSMF
	cb     *httptest.Server
	sender *scsSender
	client *HTTPSMFClient
	h      *nasmsg.Handler
	ue     *amfctx.UEContext
	db     *scsStore
	logs   *redirLogBuf
	rel19  bool

	shortGuard bool // arm the first network release with scsShortGuard

	ids      map[uint8]string // notifyId of the sessions the scenario started with
	snapshot map[uint8]*amfctx.PDUSession

	status int
	header http.Header
	body   string
	before map[string]float64
}

func scsCount(result string) float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("AMF", scsProc, result))
}

func (w *scsWorld) reset() {
	*w = scsWorld{ids: map[uint8]string{}, before: map[string]float64{
		"OK": scsCount("OK"), "REJECT": scsCount("REJECT"), "FAILURE": scsCount("FAILURE")}}
}

func (w *scsWorld) close() {
	if w.cb != nil {
		w.cb.Close()
	}
	if w.smf != nil {
		w.smf.srv.Close()
	}
}

// build wires the AMF: SMF client, NAS handler and one registered, connected UE.
func (w *scsWorld) build(profile string) error {
	var p *capability.Profile
	if profile != "" {
		var err error
		if p, err = capability.NewProfile(capability.ReleaseConfig{Profile: profile},
			func(string) string { return "" }); err != nil {
			return err
		}
	}
	w.rel19 = profile == "rel19"
	w.smf = newSCSSMF()
	w.logs = &redirLogBuf{}
	logger := slog.New(slog.NewJSONHandler(w.logs, nil)).With("nf", "AMF")
	w.client = &HTTPSMFClient{address: strings.TrimPrefix(w.smf.srv.URL, "https://"),
		client: w.smf.srv.Client(), profile: p, logger: logger}
	w.client.SetSelf(scsAPIRoot, "001", "01", 1, 1, 0)
	w.sender = &scsSender{NGAPSenderWithSMF: &NGAPSenderWithSMF{smf: w.client}}
	w.db = &scsStore{}

	mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01"}, w.db, nil, logger)
	reg := procedures.NewRegistrationHandler(mgr, nil, smrUDM{}, nil, "amf-001", "001", "01", logger)
	w.h = nasmsg.NewHandler(w.sender, reg, logger)
	w.h.SetPager(w.sender)
	w.h.SetReleaseGuardsForTest(time.Hour, time.Hour)

	ue := mgr.AllocateUEContext(1)
	mgr.SetSUPI(ue, scsSUPI)
	ue.RANUENGAPId = 1
	ue.State = amfctx.GMMRegistered
	ue.SetCMState(amfctx.CMConnected)
	ue.SecurityCtx.Active = true
	ue.SecurityCtx.IntegrityAlgID, ue.SecurityCtx.CipheringAlgID = 2, 2
	ue.SecurityCtx.KNASint = []byte(strings.Repeat("\x11", 16))
	ue.SecurityCtx.KNASenc = []byte(strings.Repeat("\x22", 16))
	ue.SecurityCtx.KAMF = []byte(strings.Repeat("\x33", 32))
	ue.UESecCapEA[2], ue.UESecCapIA[2] = true, true
	ue.AllowedNSSAI = []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}
	ue.PDUSessions = map[uint8]*amfctx.PDUSession{}
	w.ue = ue

	srv, err := amfsbi.New(amfsbi.Config{Address: "127.0.0.1:0"}, mgr, logger)
	if err != nil {
		return err
	}
	srv.SetPager(w.sender)
	srv.SetSMContextStatusHandler(w.h.HandleSMContextStatusNotify)
	w.cb = httptest.NewUnstartedServer(srv.HTTPHandler())
	w.cb.EnableHTTP2 = true
	w.cb.StartTLS()
	return nil
}

func (w *scsWorld) sessions() map[uint8]*amfctx.PDUSession {
	w.ue.Lock()
	defer w.ue.Unlock()
	return maps.Clone(w.ue.PDUSessions)
}

// ---- CreateSMContext -------------------------------------------------------

func (w *scsWorld) subscribing(_, profile string) error { return w.build(profile) }

// sendCreate runs the production path for rel19 (UL NAS TRANSPORT, which also
// stores the session). A legacy AMF calls the client with the inputs the golden
// files were captured with.
func (w *scsWorld) sendCreate(psi int) error {
	if !w.rel19 {
		_, _, _, _, err := w.client.CreateSMContext(context.Background(), scsSUPI, "internet", uint8(psi),
			[]byte{1, 2, 3}, amfctx.SNSSAISubscribed{SST: 1, SD: "000001"})
		return err
	}
	nasSide := &smrWorld{h: w.h, ue: w.ue}
	if err := nasSide.ulSM(uint8(psi), []byte{nas.PDGroupSessionManagement, byte(psi), 1,
		byte(nas.MsgTypePDUSessionEstablishmentRequest), 0xFF, 0xFF}); err != nil {
		return err
	}
	return nasSide.barrier()
}

func (w *scsWorld) sendTwice(psi int) error {
	if err := w.sendCreate(psi); err != nil {
		return err
	}
	return w.sendCreate(psi)
}

type scsCreateBody struct {
	URI     string `json:"smContextStatusUri"`
	Serving struct {
		MCC string `json:"mcc"`
		MNC string `json:"mnc"`
	} `json:"servingNetwork"`
	GUAMI struct {
		PLMN struct {
			MCC string `json:"mcc"`
			MNC string `json:"mnc"`
		} `json:"plmnId"`
		AMFID string `json:"amfId"`
	} `json:"guami"`
}

func (w *scsWorld) createBodies(n int) ([]scsCreateBody, error) {
	raw, _ := w.smf.seen()
	if len(raw) != n {
		return nil, fmt.Errorf("CreateSMContext requests = %d, want %d", len(raw), n)
	}
	out := make([]scsCreateBody, n)
	for i := range raw {
		if err := json.Unmarshal([]byte(raw[i]), &out[i]); err != nil {
			return nil, fmt.Errorf("body %q: %w", raw[i], err)
		}
	}
	return out, nil
}

// notifyIDOf checks the callback URI shape and returns its last segment.
func notifyIDOf(uri, suffix string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("smContextStatusUri %q is not an absolute https URI", uri)
	}
	prefix := strings.TrimSuffix(suffix, "{notifyId}")
	i := strings.LastIndex(uri, "/")
	if uri[:i+1] != scsAPIRoot+prefix || uri[i+1:] == "" {
		return "", fmt.Errorf("smContextStatusUri %q, want %s%s", uri, scsAPIRoot, suffix)
	}
	return uri[i+1:], nil
}

func (w *scsWorld) uriEndsIn(suffix string) error {
	b, err := w.createBodies(1)
	if err != nil {
		return err
	}
	_, err = notifyIDOf(b[0].URI, suffix)
	return err
}

func (w *scsWorld) notifyIDStored(psi int) error {
	b, err := w.createBodies(1)
	if err != nil {
		return err
	}
	id := b[0].URI[strings.LastIndex(b[0].URI, "/")+1:]
	if _, err := ulid.ParseStrict(id); err != nil {
		return fmt.Errorf("notifyId %q is not a ULID: %w", id, err)
	}
	s := w.sessions()[uint8(psi)]
	if s == nil || s.NotifyID != id {
		return fmt.Errorf("PDU session %d = %+v, want notifyId %s", psi, s, id)
	}
	return nil
}

func (w *scsWorld) servingNetwork() error {
	b, err := w.createBodies(1)
	if err != nil {
		return err
	}
	if s := b[0].Serving; s.MCC != "001" || s.MNC != "01" {
		return fmt.Errorf("servingNetwork = %+v", s)
	}
	return nil
}

func (w *scsWorld) guami() error {
	b, err := w.createBodies(1)
	if err != nil {
		return err
	}
	if g := b[0].GUAMI; g.PLMN.MCC != "001" || g.PLMN.MNC != "01" || g.AMFID != "010040" {
		return fmt.Errorf("guami = %+v", g)
	}
	return nil
}

func (w *scsWorld) golden(name string) error {
	want, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		return err
	}
	got, _ := w.smf.seen()
	if len(got) != 1 || got[0] != string(want) {
		return fmt.Errorf("body = %v, want %s", got, want)
	}
	return nil
}

func (w *scsWorld) noneOf(a, b, c string) error {
	got, _ := w.smf.seen()
	var m map[string]any
	if len(got) != 1 || json.Unmarshal([]byte(got[0]), &m) != nil {
		return fmt.Errorf("bodies = %v, want one JSON object", got)
	}
	for _, k := range []string{a, b, c} {
		if _, ok := m[k]; ok {
			return fmt.Errorf("body has %q: %s", k, got[0])
		}
	}
	return nil
}

func (w *scsWorld) differentIDs() error {
	b, err := w.createBodies(2)
	if err != nil {
		return err
	}
	const suffix = "/namf-callback/v1/sm-context-status/" + scsSUPI + "/5/{notifyId}"
	first, err := notifyIDOf(b[0].URI, suffix)
	if err != nil {
		return err
	}
	second, err := notifyIDOf(b[1].URI, suffix)
	if err != nil {
		return err
	}
	if first == second {
		return fmt.Errorf("notifyId %q reused", first)
	}
	return nil
}

// ---- callback: given -------------------------------------------------------

func (w *scsWorld) holding(a, b int) error {
	if err := w.build("rel19"); err != nil {
		return err
	}
	w.ue.Lock()
	defer w.ue.Unlock()
	for _, psi := range []uint8{uint8(a), uint8(b)} {
		w.ids[psi] = ulid.Make().String()
		w.ue.PDUSessions[psi] = &amfctx.PDUSession{PDUSessionID: psi, DNN: "internet",
			SMFInstanceID: smrRef(int(psi)), NotifyID: w.ids[psi]}
	}
	return nil
}

func (w *scsWorld) releaseInFlight(a, b int) error {
	for i, psi := range []int{a, b} {
		// The first session gets a short guard, so that a guard the
		// notification fails to stop fires within the scenario.
		guard := time.Hour
		if i == 0 && w.shortGuard {
			guard = scsShortGuard
		}
		w.h.SetReleaseGuardsForTest(time.Hour, guard)
		if err := w.h.InitiateNetworkPDUSessionRelease(context.Background(), w.ue, uint8(psi),
			nas.Cause5GSMRegularDeactivation); err != nil {
			return err
		}
	}
	return nil
}

func (w *scsWorld) replaced(psi int) error {
	w.ue.Lock()
	defer w.ue.Unlock()
	w.ue.PDUSessions[uint8(psi)] = &amfctx.PDUSession{PDUSessionID: uint8(psi), DNN: "internet",
		SMFInstanceID: "sm-ctx-ref-new", NotifyID: ulid.Make().String()}
	return nil
}

// ---- callback: when --------------------------------------------------------

func (w *scsWorld) post(supi string, psi int, notifyID, body string) error {
	w.snapshot = w.sessions()
	u := fmt.Sprintf("%s%s/%s/%d/%s", w.cb.URL, amfsbi.SMContextStatusCallbackPath, supi, psi, notifyID)
	ctx, cancel := context.WithTimeout(context.Background(), smrWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Correlation-Id", ulid.Make().String())
	resp, err := w.cb.Client().Do(req)
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(resp.Body)
	if cerr := resp.Body.Close(); err == nil {
		err = cerr
	}
	w.status, w.header, w.body = resp.StatusCode, resp.Header, string(raw)
	if err != nil {
		return err
	}
	return (&smrWorld{ue: w.ue}).barrier()
}

func statusBody(status, cause string) string {
	if cause == "" {
		return fmt.Sprintf(`{"statusInfo":{"resourceStatus":%q}}`, status)
	}
	return fmt.Sprintf(`{"statusInfo":{"resourceStatus":%q,"cause":%q}}`, status, cause)
}

func (w *scsWorld) notifyWithCause(status, cause string, psi int) error {
	return w.post(scsSUPI, psi, w.ids[uint8(psi)], statusBody(status, cause))
}

func (w *scsWorld) notifyNoCause(status string, psi int) error {
	return w.post(scsSUPI, psi, w.ids[uint8(psi)], statusBody(status, ""))
}

func (w *scsWorld) notifyOldID(status string, psi int) error {
	return w.post(scsSUPI, psi, w.ids[uint8(psi)], statusBody(status, ""))
}

func (w *scsWorld) notifyTarget(status, target string) error {
	body := statusBody(status, "")
	switch target {
	case "an unknown SUPI":
		return w.post("imsi-001019999999999", 1, w.ids[1], body)
	case "the unknown PDU session 9":
		return w.post(scsSUPI, 9, w.ids[1], body)
	case "PDU session 1 with an unknown notifyId":
		return w.post(scsSUPI, 1, ulid.Make().String(), body)
	}
	return fmt.Errorf("unknown target %q", target)
}

func (w *scsWorld) notifyRaw(body string, psi int) error {
	return w.post(scsSUPI, psi, w.ids[uint8(psi)], body)
}

func (w *scsWorld) oldCompletion(psi int) error {
	nasSide := &smrWorld{h: w.h, ue: w.ue}
	if err := nasSide.ulSM(uint8(psi), []byte{nas.PDGroupSessionManagement, byte(psi), 0x00,
		byte(nas.MsgTypePDUSessionReleaseComplete)}); err != nil {
		return err
	}
	if err := nasSide.barrier(); err != nil {
		return err
	}
	// The old completion did run: it released the old smContextRef.
	return w.waitRelease(smrRef(psi))
}

// ---- callback: then --------------------------------------------------------

func (w *scsWorld) released(ref string) bool {
	_, other := w.smf.seen()
	for _, r := range other {
		if r == http.MethodPost+" "+smrReleasePath(ref) {
			return true
		}
	}
	return false
}

func (w *scsWorld) waitRelease(ref string) error {
	deadline := time.After(smrWait)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !w.released(ref) {
		select {
		case <-tick.C:
		case <-deadline:
			_, other := w.smf.seen()
			return fmt.Errorf("no ReleaseSMContext for %s: %v", ref, other)
		}
	}
	return nil
}

func (w *scsWorld) emptyAnswer(code int) error {
	if w.status != code || w.body != "" {
		return fmt.Errorf("answer = %d %q, want %d with an empty body", w.status, w.body, code)
	}
	return nil
}

func (w *scsWorld) problemAnswer(code int, mediaType, cause string) error {
	var pd struct {
		Status int    `json:"status"`
		Cause  string `json:"cause"`
	}
	if err := json.Unmarshal([]byte(w.body), &pd); err != nil {
		return fmt.Errorf("body %q: %w", w.body, err)
	}
	if w.status != code || pd.Status != code || pd.Cause != cause || w.header.Get("Content-Type") != mediaType {
		return fmt.Errorf("answer = %d %q %q, want %d %s cause %s", w.status, w.header.Get("Content-Type"),
			w.body, code, mediaType, cause)
	}
	return nil
}

func (w *scsWorld) noLonger(psi int) error {
	if s := w.sessions()[uint8(psi)]; s != nil {
		return fmt.Errorf("PDU session %d still held: %+v", psi, s)
	}
	return nil
}

func (w *scsWorld) stillHolds(psi int) error {
	s := w.sessions()[uint8(psi)]
	if s == nil || s.NotifyID != w.ids[uint8(psi)] {
		return fmt.Errorf("PDU session %d = %+v, want the original session", psi, s)
	}
	return nil
}

func (w *scsWorld) stillHoldsNew(psi int) error {
	s := w.sessions()[uint8(psi)]
	if s == nil || s.SMFInstanceID != "sm-ctx-ref-new" || s.NotifyID == w.ids[uint8(psi)] {
		return fmt.Errorf("PDU session %d = %+v, want the new session", psi, s)
	}
	return nil
}

func (w *scsWorld) unchanged() error {
	if got := w.sessions(); !maps.Equal(got, w.snapshot) || len(got) != 2 {
		return fmt.Errorf("PDU sessions = %v, want %v", got, w.snapshot)
	}
	return nil
}

func (w *scsWorld) persistedWithout(psi int) error {
	rec, ok := w.db.last()
	if !ok {
		return fmt.Errorf("UE context not persisted")
	}
	if rec.SUPI != scsSUPI || len(rec.PDUSessions) != 1 || rec.PDUSessions[0].PDUSessionID == uint8(psi) {
		return fmt.Errorf("persisted %s with PDU sessions %+v", rec.SUPI, rec.PDUSessions)
	}
	return nil
}

func (w *scsWorld) sentNothing() error {
	creates, other := w.smf.seen()
	if len(creates) != 0 || len(other) != 0 || len(w.sender.sent()) != 0 {
		return fmt.Errorf("SMF requests %v %v, N1/N2 %v", creates, other, w.sender.sent())
	}
	return nil
}

// guardStopped arms a witness release on PSI 3 with twice PSI 1's guard and
// waits for it to fire: a PSI 1 guard still running would have fired before.
func (w *scsWorld) guardStopped(psi int) error {
	w.h.SetReleaseGuardsForTest(time.Hour, 2*scsShortGuard)
	w.ue.Lock()
	w.ue.PDUSessions[3] = &amfctx.PDUSession{PDUSessionID: 3, SMFInstanceID: smrRef(3)}
	w.ue.Unlock()
	if err := w.h.InitiateNetworkPDUSessionRelease(context.Background(), w.ue, 3,
		nas.Cause5GSMRegularDeactivation); err != nil {
		return err
	}
	if err := w.waitRelease(smrRef(3)); err != nil {
		return err
	}
	if w.released(smrRef(psi)) {
		return fmt.Errorf("the release guard of PDU session %d fired", psi)
	}
	return nil
}

func (w *scsWorld) noRelease() error {
	_, other := w.smf.seen()
	for _, r := range other {
		if r != http.MethodPost+" "+smrReleasePath(smrRef(3)) {
			return fmt.Errorf("unexpected SMF request %s", r)
		}
	}
	return nil
}

// untouched: the session is still there and its release still completes on
// Release Complete.
func (w *scsWorld) untouched(psi int) error {
	if err := w.stillHolds(psi); err != nil {
		return err
	}
	if w.released(smrRef(psi)) {
		return fmt.Errorf("PDU session %d already released at the SMF", psi)
	}
	nasSide := &smrWorld{h: w.h, ue: w.ue}
	if err := nasSide.ulSM(uint8(psi), []byte{nas.PDGroupSessionManagement, byte(psi), 0x00,
		byte(nas.MsgTypePDUSessionReleaseComplete)}); err != nil {
		return err
	}
	if err := nasSide.barrier(); err != nil {
		return err
	}
	if err := w.waitRelease(smrRef(psi)); err != nil {
		return err
	}
	return w.noLonger(psi)
}

func (w *scsWorld) log(procedure, iface, direction, specRef, result string) error {
	for _, r := range w.logs.records(procedure) {
		if r["interface"] == iface && r["direction"] == direction && r["spec_ref"] == specRef &&
			r["result"] == result {
			return nil
		}
	}
	return fmt.Errorf("no such record: %v", w.logs.records(procedure))
}

func (w *scsWorld) counted(n int, procedure, result string) error {
	if procedure != scsProc {
		return fmt.Errorf("unknown procedure %q", procedure)
	}
	for r, before := range w.before {
		want := 0.0
		if r == result {
			want = float64(n)
		}
		if d := scsCount(r) - before; d != want {
			return fmt.Errorf("%s counter delta = %v, want %v", r, d, want)
		}
	}
	return nil
}

// ---- registration ----------------------------------------------------------

func scsScenario(register func(*godog.ScenarioContext, *scsWorld)) func(*godog.ScenarioContext) {
	return func(sc *godog.ScenarioContext) {
		w := &scsWorld{}
		sc.Before(func(ctx context.Context, s *godog.Scenario) (context.Context, error) {
			w.reset()
			// Only the guard scenario needs a guard that can fire.
			w.shortGuard = strings.Contains(s.Name, "stops the guard")
			return ctx, nil
		})
		sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
			w.close()
			return ctx, nil
		})
		register(sc, w)
	}
}

func registerStatusCreate(sc *godog.ScenarioContext, w *scsWorld) {
	sc.Step(`^a status-subscribing AMF with (release profile "([^"]+)"|no release profile) and a capturing SMF peer$`, w.subscribing)
	sc.Step(`^the status-subscribing AMF sends CreateSMContext for PDU session (\d+)$`, w.sendCreate)
	sc.Step(`^the status-subscribing AMF sends CreateSMContext for PDU session (\d+) twice$`, w.sendTwice)
	sc.Step(`^the captured SmContextCreateData has a smContextStatusUri that is an absolute https URI ending in "([^"]+)"$`, w.uriEndsIn)
	sc.Step(`^the notifyId in the captured smContextStatusUri is a ULID stored with PDU session (\d+)$`, w.notifyIDStored)
	sc.Step(`^the captured SmContextCreateData has servingNetwork with the AMF mcc and mnc$`, w.servingNetwork)
	sc.Step(`^the captured SmContextCreateData has guami with the AMF plmnId and amfId$`, w.guami)
	sc.Step(`^the captured body is byte-identical to the golden file "([^"]+)"$`, w.golden)
	sc.Step(`^the captured body has none of "([^"]+)", "([^"]+)" and "([^"]+)"$`, w.noneOf)
	sc.Step(`^the two captured smContextStatusUri values carry different notifyId values$`, w.differentIDs)
}

func registerStatusCallback(sc *godog.ScenarioContext, w *scsWorld) {
	sc.Step(`^a status callback AMF holding PDU sessions (\d+) and (\d+) each with its own notifyId$`, w.holding)
	sc.Step(`^a network release is in flight for PDU sessions (\d+) and (\d+)$`, w.releaseInFlight)
	sc.Step(`^PDU session (\d+) has since been replaced by a new session with a new notifyId$`, w.replaced)

	sc.Step(`^the SMF notifies resourceStatus "([^"]+)" with cause "([^"]+)" for PDU session (\d+)$`, w.notifyWithCause)
	sc.Step(`^the SMF notifies resourceStatus "([^"]+)" without cause for PDU session (\d+)$`, w.notifyNoCause)
	sc.Step(`^the SMF notifies resourceStatus "([^"]+)" with the old notifyId of PDU session (\d+)$`, w.notifyOldID)
	sc.Step(`^the SMF notifies resourceStatus "([^"]+)" for (.+)$`, func(status, target string) error {
		return w.notifyTarget(status, target)
	})
	sc.Step(`^the SMF POSTs the notification body '(.*)' for PDU session (\d+)$`, w.notifyRaw)
	sc.Step(`^the completion of the old network release of PDU session (\d+) runs$`, w.oldCompletion)

	sc.Step(`^the status callback answer is (\d+) with an empty body$`, w.emptyAnswer)
	sc.Step(`^the status callback answer is (\d+) "([^"]+)" with cause "([^"]+)"$`, w.problemAnswer)
	sc.Step(`^the status callback AMF no longer holds PDU session (\d+)$`, w.noLonger)
	sc.Step(`^the status callback AMF still holds PDU session (\d+)$`, w.stillHolds)
	sc.Step(`^the status callback AMF still holds the new PDU session (\d+)$`, w.stillHoldsNew)
	sc.Step(`^the status callback AMF PDU sessions are unchanged$`, w.unchanged)
	sc.Step(`^the status callback AMF persisted the UE context without PDU session (\d+)$`, w.persistedWithout)
	sc.Step(`^the status callback AMF sent no SMF, N1 or N2 message$`, w.sentNothing)
	sc.Step(`^the release guard of PDU session (\d+) is stopped and never fires$`, w.guardStopped)
	sc.Step(`^the status callback AMF sends no ReleaseSMContext$`, w.noRelease)
	sc.Step(`^the pending network release of PDU session (\d+) is untouched$`, w.untouched)
	sc.Step(`^the AMF status-notify log has procedure "([^"]+)", interface "([^"]+)", direction "([^"]+)", spec_ref "([^"]+)" and result "([^"]+)"$`, w.log)
	sc.Step(`^the AMF counts (\d+) "([^"]+)" procedure with result "([^"]+)"$`, w.counted)
}

func runStatusFeature(t *testing.T, tag string, register func(*godog.ScenarioContext, *scsWorld)) {
	t.Helper()
	suite := godog.TestSuite{
		ScenarioInitializer: scsScenario(register),
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/sm_context_status_notify.feature"},
			Tags:     tag,
			TestingT: t,
			Strict:   true,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}

func TestSMContextStatusCreateFeatures(t *testing.T) {
	runStatusFeature(t, "@smctx-status-create", registerStatusCreate)
}

func TestSMContextStatusCallbackFeatures(t *testing.T) {
	runStatusFeature(t, "@smctx-status-callback", registerStatusCallback)
}
