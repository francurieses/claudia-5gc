//go:build functional

// pdu_session_release_functional_test.go - godog runner for
// pdu_session_release.feature: the SMF as producer of
// Nsmf_PDUSession_ReleaseSMContext (TS 29.502 §5.2.2.4, §6.1.3.3.4.3,
// §6.1.6.2.6; TS 23.502 §4.2.2.3.2, §4.3.4.2; TS 29.244 §7.5.6).
//
// Requests go through the routed http.Handler. SM contexts are established with
// the real CreateSMContext handler against a recording PFCP stub (UPF / V-UPF),
// a mock PCF, a mock AMF and, when home-routed, a mock local SEPP. Nothing
// needs the live stack, so nothing is E2E-gated.
//
// Run with: go test -tags=functional ./nf/smf/...  (make -C nf/smf test-functional)
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"
	pfcpie "github.com/wmnsk/go-pfcp/ie"
	pfcpmsg "github.com/wmnsk/go-pfcp/message"

	"github.com/francurieses/claudia-5gc/shared/sbi"
)

const (
	psrWait = 6 * time.Second
	// psrQuiet is how long a "no further message" assertion observes the peer.
	psrQuiet = 200 * time.Millisecond
	// psrPeerTimeout bounds the calls to a peer that never answers.
	psrPeerTimeout = 200 * time.Millisecond
)

// ---- recording PFCP stub -------------------------------------------------

type psrUPF struct {
	conn *net.UDPConn

	mu     sync.Mutex
	silent bool
	mods   []*pfcpmsg.SessionModificationRequest
	dels   []uint64 // SEID of every Session Deletion Request
}

func newPSRUPF(t *testing.T) *psrUPF {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen PFCP stub: %v", err)
	}
	u := &psrUPF{conn: conn}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, err := pfcpmsg.Parse(append([]byte(nil), buf[:n]...))
			if err != nil {
				continue
			}
			var rsp interface{ Marshal() ([]byte, error) }
			ok := pfcpie.NewCause(pfcpie.CauseRequestAccepted)
			u.mu.Lock()
			switch m := msg.(type) {
			case *pfcpmsg.SessionEstablishmentRequest:
				rsp = pfcpmsg.NewSessionEstablishmentResponse(0, 0, 1, m.Sequence(), 0, ok, pfcpie.NewNodeID("", "", "upf"))
			case *pfcpmsg.SessionModificationRequest:
				u.mods = append(u.mods, m)
				rsp = pfcpmsg.NewSessionModificationResponse(0, 0, m.SEID(), m.Sequence(), 0, ok)
			case *pfcpmsg.SessionDeletionRequest:
				u.dels = append(u.dels, m.SEID())
				rsp = pfcpmsg.NewSessionDeletionResponse(0, 0, m.SEID(), m.Sequence(), 0, ok)
			}
			silent := u.silent
			u.mu.Unlock()
			if rsp != nil && !silent {
				if b, err := rsp.Marshal(); err == nil {
					_, _ = conn.WriteToUDP(b, raddr)
				}
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return u
}

func (u *psrUPF) deletions() []uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]uint64(nil), u.dels...)
}

// ---- recording HTTP peers ------------------------------------------------

type psrRecorder struct {
	mu    sync.Mutex
	paths []string
}

func (r *psrRecorder) add(p string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paths = append(r.paths, p)
}

func (r *psrRecorder) countSuffix(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, p := range r.paths {
		if strings.HasSuffix(p, s) {
			n++
		}
	}
	return n
}

func (r *psrRecorder) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.paths)
}

// ---- world ---------------------------------------------------------------

type psrWorld struct {
	t *testing.T

	s    *Server
	upf  *psrUPF
	logs *syncBuffer

	pcf, amf psrRecorder
	pcfHang  bool
	unblock  chan struct{} // releases every hanging mock answer
	unblockO sync.Once

	vf           *vsmfFixture // home-routed only
	hsmfSilent   bool
	mu           sync.Mutex
	holdModify   bool
	modifySeen   chan struct{}
	releaseModif chan struct{}
	modifyO      sync.Once
	ueDone       chan *httptest.ResponseRecorder

	ref     string
	seid    uint64
	amfBase int
	rec     *httptest.ResponseRecorder
	n16Base int
}

func (w *psrWorld) reset(t *testing.T) {
	*w = psrWorld{t: t, unblock: make(chan struct{}),
		modifySeen: make(chan struct{}, 1), releaseModif: make(chan struct{})}
}

// finish unblocks everything a failed scenario may have left waiting.
func (w *psrWorld) finish() {
	w.modifyO.Do(func() { close(w.releaseModif) })
	w.unblockO.Do(func() { close(w.unblock) })
	if w.s != nil {
		w.s.WaitHRCleanup()
	}
}

func (w *psrWorld) pcfHandler(rw http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.pcf.add(r.URL.Path)
	if r.Method == http.MethodPost && r.URL.Path == smPoliciesPath {
		rw.Header().Set("Location", "https://"+r.Host+smPoliciesPath+"/pol-1")
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(rw, `{}`)
		return
	}
	w.mu.Lock()
	hang := w.pcfHang
	w.mu.Unlock()
	if hang {
		<-w.unblock
		return
	}
	rw.WriteHeader(http.StatusNoContent)
}

func (w *psrWorld) background() error {
	w.s = newDNNAuthServer(w.t, nil)
	w.logs = &syncBuffer{}
	w.s.logger = slog.New(slog.NewJSONHandler(w.logs, nil)).With("nf", "SMF")
	w.upf = newPSRUPF(w.t)
	w.s.cfg.Peers.UPF = w.upf.conn.LocalAddr().String()

	pcf := httptest.NewTLSServer(http.HandlerFunc(w.pcfHandler))
	amf := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.amf.add(r.URL.Path)
		rw.WriteHeader(http.StatusNoContent)
	}))
	w.t.Cleanup(func() {
		pcf.Close()
		amf.Close()
	})
	w.s.cfg.Peers.PCF = strings.TrimPrefix(pcf.URL, "https://")
	w.s.cfg.Peers.AMF = strings.TrimPrefix(amf.URL, "https://")
	client := pcf.Client() // httptest TLS servers share one certificate
	client.Timeout = psrPeerTimeout
	w.s.httpClient = client
	return nil
}

func (w *psrWorld) hold(ref string) error {
	w.s.sessionMu.Lock()
	sess := w.s.sessions[ref]
	w.s.sessionMu.Unlock()
	if sess == nil || sess.SEID == 0 {
		return fmt.Errorf("no SM context with an N4 session for %q", ref)
	}
	w.ref, w.seid = ref, sess.SEID
	w.amfBase = w.amf.total()
	return nil
}

func (w *psrWorld) holdsContext() error {
	rec := createDNN(w.t, w.s, "internet", 5, 7)
	if rec.Code != http.StatusCreated {
		return fmt.Errorf("CreateSMContext = %d %s", rec.Code, rec.Body.String())
	}
	var r createResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		return err
	}
	if err := w.hold(r.SMContextRef); err != nil {
		return err
	}
	w.s.sessionMu.Lock()
	pol := w.s.sessions[w.ref].SmPolicyID
	w.s.sessionMu.Unlock()
	if pol != "pol-1" || allocatedIn(w.s, "internet") != 1 {
		return fmt.Errorf("SM context lacks SM policy (%q) or UE IP (%d allocated)", pol, allocatedIn(w.s, "internet"))
	}
	return nil
}

func (w *psrWorld) seppHandler(rw http.ResponseWriter, r *http.Request, rec seppRecord) {
	w.mu.Lock()
	silent, holdModify := w.hsmfSilent, w.holdModify
	w.mu.Unlock()
	switch {
	case strings.HasSuffix(rec.Path, "/release"):
		if silent {
			<-w.unblock
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(rec.Path, "/modify"):
		if holdModify {
			w.modifySeen <- struct{}{}
			<-w.releaseModif
		}
		rw.WriteHeader(http.StatusNoContent)
	default:
		answerCreated(createdJSON(nil), testHRefPath)(rw, r, rec)
	}
}

func (w *psrWorld) homeRouted() error {
	w.vf = newVSMFFixture(w.t, w.seppHandler)
	w.s, w.logs = w.vf.s, w.vf.logs
	w.upf = newPSRUPF(w.t)
	w.s.cfg.Peers.UPF = w.upf.conn.LocalAddr().String()
	rec := w.vf.createSMContext(w.t, smContextCreateData(nil))
	if rec.Code != http.StatusCreated {
		return fmt.Errorf("home-routed CreateSMContext = %d %s", rec.Code, rec.Body.String())
	}
	var r createResp
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		return err
	}
	return w.hold(r.SMContextRef)
}

func (w *psrWorld) ueReleaseInProgress() error {
	w.mu.Lock()
	w.holdModify = true
	w.mu.Unlock()
	w.ueDone = make(chan *httptest.ResponseRecorder, 1)
	ref, done := w.ref, w.ueDone
	go func() {
		done <- w.vf.updateSMContext(ref, releaseBody(releaseRequestN1(testPSI, testPTI)))
	}()
	select {
	case <-w.modifySeen:
		return nil
	case rec := <-done:
		return fmt.Errorf("UE-initiated release finished early: %d %s", rec.Code, rec.Body.String())
	case <-time.After(psrWait):
		return fmt.Errorf("the N16 Update of the UE-initiated release never arrived")
	}
}

// ---- requests ------------------------------------------------------------

func (w *psrWorld) send(method, path, contentType string, body []byte) {
	w.rec = releaseVia(w.s, method, path, contentType, body)
}

func psrBody(desc string) (contentType string, body []byte, err error) {
	const js = "application/json"
	quoted := func(prefix string) (string, bool) {
		rest, ok := strings.CutPrefix(desc, prefix+" '")
		if !ok {
			return "", false
		}
		return strings.TrimSuffix(rest, "'"), true
	}
	switch desc {
	case "no body and no Content-Type":
		return "", nil, nil
	case `the JSON object "{}"`:
		return js, []byte("{}"), nil
	case "a body of Content-Type text/plain":
		return "text/plain", []byte("{}"), nil
	case "a body of no Content-Type at all":
		return "", []byte("{}"), nil
	}
	if c, ok := strings.CutPrefix(desc, "the JSON SmContextReleaseData with cause "); ok {
		return js, []byte(`{"cause":` + c + `}`), nil
	}
	if b, ok := quoted("the JSON body"); ok {
		return js, []byte(b), nil
	}
	if b, ok := quoted("the truncated JSON body"); ok {
		return js, []byte(b), nil
	}
	jsonPart := sbi.RelatedPart{ContentType: js, ContentID: "jsonData",
		Body: []byte(`{"n2SmInfo":{"contentId":"binaryDataN2SmInformation"},"n2SmInfoType":"SECONDARY_RAT_USAGE"}`)}
	n2Part := sbi.RelatedPart{ContentType: "application/vnd.3gpp.ngap", ContentID: "binaryDataN2SmInformation", Body: []byte{1, 2, 3}}
	switch desc {
	case "a multipart/related body with jsonData and binaryDataN2SmInformation parts":
		return sbi.EncodeRelated("psr", []sbi.RelatedPart{jsonPart, n2Part})
	case "a multipart/related body without a JSON part":
		return sbi.EncodeRelated("psr", []sbi.RelatedPart{n2Part})
	case "a truncated multipart/related body":
		ct, b, err := sbi.EncodeRelated("psr", []sbi.RelatedPart{jsonPart, n2Part})
		if err != nil {
			return "", nil, err
		}
		return ct, b[:len(b)/2], nil
	}
	return "", nil, fmt.Errorf("unknown request body %q", desc)
}

func (w *psrWorld) post(ref, desc string) error {
	ct, body, err := psrBody(desc)
	if err != nil {
		return err
	}
	w.send(http.MethodPost, releasePath(ref), ct, body)
	return nil
}

func (w *psrWorld) postThat(desc string) error         { return w.post(w.ref, desc) }
func (w *psrWorld) postUnknown(ref, desc string) error { return w.post(ref, desc) }
func (w *psrWorld) postBodyOf(mediaType string) error  { return w.post(w.ref, "a body of "+mediaType) }

func (w *psrWorld) deleteThat() error { return w.deleteUnknown(w.ref) }

func (w *psrWorld) deleteUnknown(ref string) error {
	w.send(http.MethodDelete, strings.TrimSuffix(releasePath(ref), "/release"), "", nil)
	return nil
}

func (w *psrWorld) pcfDown() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pcfHang = true
	return nil
}

func (w *psrWorld) upfDown() error {
	w.upf.mu.Lock()
	defer w.upf.mu.Unlock()
	w.upf.silent = true
	return nil
}

func (w *psrWorld) peerDown(peer string) error {
	if peer == "PCF" {
		return w.pcfDown()
	}
	return w.upfDown()
}

func (w *psrWorld) hsmfDown() error {
	w.mu.Lock()
	w.hsmfSilent = true
	w.mu.Unlock()
	w.s.n16Timeout = psrPeerTimeout
	return nil
}

// ---- response assertions -------------------------------------------------

func (w *psrWorld) emptyStatus(code int) error {
	if w.rec.Code != code || w.rec.Body.Len() != 0 {
		return fmt.Errorf("answer = %d %q, want %d with an empty body", w.rec.Code, w.rec.Body.String(), code)
	}
	return nil
}

func (w *psrWorld) status(code int) error {
	if w.rec.Code != code {
		return fmt.Errorf("answer = %d %q, want %d", w.rec.Code, w.rec.Body.String(), code)
	}
	return nil
}

func (w *psrWorld) statusWithType(code int, ct string) error {
	if got := w.rec.Header().Get("Content-Type"); got != ct {
		return fmt.Errorf("Content-Type = %q, want %q", got, ct)
	}
	return w.status(code)
}

func (w *psrWorld) problemDetails() (map[string]any, error) {
	var pd map[string]any
	if err := json.Unmarshal(w.rec.Body.Bytes(), &pd); err != nil {
		return nil, fmt.Errorf("ProblemDetails: %w: %q", err, w.rec.Body.String())
	}
	if pd["status"] != float64(w.rec.Code) {
		return nil, fmt.Errorf("ProblemDetails status %v differs from HTTP %d", pd["status"], w.rec.Code)
	}
	return pd, nil
}

func (w *psrWorld) problemCause(cause string) error {
	pd, err := w.problemDetails()
	if err != nil {
		return err
	}
	if pd["cause"] != cause {
		return fmt.Errorf("cause = %v, want %q", pd["cause"], cause)
	}
	return nil
}

func (w *psrWorld) problemNoCause() error {
	pd, err := w.problemDetails()
	if err != nil {
		return err
	}
	if c, ok := pd["cause"]; ok {
		return fmt.Errorf("ProblemDetails has a cause member %v", c)
	}
	return nil
}

// ---- peer assertions -----------------------------------------------------

func psrQuietPeriod() { <-time.After(psrQuiet) }

func psrEventually(cond func() bool) bool {
	deadline := time.After(psrWait)
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-tick.C:
		case <-deadline:
			return false
		}
	}
	return true
}

func (w *psrWorld) pcfDeletes(n int) error {
	psrEventually(func() bool { return w.pcf.countSuffix("/delete") >= n })
	if got := w.pcf.countSuffix("/delete"); got != n {
		return fmt.Errorf("SM policy delete requests = %d, want %d", got, n)
	}
	return nil
}

func (w *psrWorld) oneDeletion() error {
	psrEventually(func() bool { return len(w.upf.deletions()) >= 1 })
	psrQuietPeriod()
	if d := w.upf.deletions(); len(d) != 1 || d[0] != w.seid {
		return fmt.Errorf("PFCP Session Deletion Requests for SEIDs %v, want exactly one for %d", d, w.seid)
	}
	return nil
}

func (w *psrWorld) noDeletion() error {
	psrQuietPeriod()
	if d := w.upf.deletions(); len(d) != 0 {
		return fmt.Errorf("PFCP Session Deletion Requests for SEIDs %v, want none", d)
	}
	return nil
}

func (w *psrWorld) held() bool {
	w.s.sessionMu.Lock()
	defer w.s.sessionMu.Unlock()
	return w.s.sessions[w.ref] != nil
}

func (w *psrWorld) freed() error {
	if w.held() {
		return fmt.Errorf("SM context %q still held", w.ref)
	}
	if n := allocatedIn(w.s, "internet"); n != 0 {
		return fmt.Errorf("%d UE IP address(es) still allocated", n)
	}
	return nil
}

func (w *psrWorld) stillHeld() error {
	if !w.held() {
		return fmt.Errorf("SM context %q was removed", w.ref)
	}
	if n := allocatedIn(w.s, "internet"); n != 1 {
		return fmt.Errorf("allocated UE IP addresses = %d, want 1", n)
	}
	return nil
}

func (w *psrWorld) noN1N2() error {
	psrQuietPeriod()
	if n := w.amf.total(); n != w.amfBase {
		return fmt.Errorf("the SMF sent %d request(s) to the AMF during the release", n-w.amfBase)
	}
	return nil
}

func (w *psrWorld) ulDrop() error {
	w.upf.mu.Lock()
	defer w.upf.mu.Unlock()
	for _, m := range w.upf.mods {
		if m.SEID() != w.seid {
			continue
		}
		for _, far := range m.UpdateFAR {
			ies, err := far.UpdateFAR()
			if err != nil {
				return err
			}
			id, aa := hrChildOf(ies, pfcpie.FARID), hrChildOf(ies, pfcpie.ApplyAction)
			if id == nil || aa == nil {
				continue
			}
			farID, _ := id.FARID()
			action, _ := aa.ApplyAction()
			if farID == ulFARID && action == applyActionDROP {
				return nil
			}
		}
	}
	return fmt.Errorf("no Session Modification setting Apply Action DROP on the UL FAR (%d modifications)", len(w.upf.mods))
}

func (w *psrWorld) n16Releases(n int) error {
	got := 0
	for _, r := range w.vf.sepp.records() {
		if r.Method == http.MethodPost && r.Path == testHRefPath+"/release" {
			got++
		}
	}
	if got != n {
		return fmt.Errorf("N16 release requests = %d, want %d", got, n)
	}
	return nil
}

func (w *psrWorld) noN16Release() error { return w.n16Releases(0) }

// noN16ReleaseAfter lets the held UE-initiated release finish, so the deferred
// cleanup of the release operation runs, then checks N16.
func (w *psrWorld) noN16ReleaseAfter() error {
	w.modifyO.Do(func() { close(w.releaseModif) })
	select {
	case <-w.ueDone:
	case <-time.After(psrWait):
		return fmt.Errorf("UE-initiated release did not finish")
	}
	w.s.WaitHRCleanup()
	psrQuietPeriod()
	return w.n16Releases(0)
}

// ---- log assertions ------------------------------------------------------

func (w *psrWorld) records() []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(w.logs.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func (w *psrWorld) findLog(match func(map[string]any) bool) bool {
	for _, r := range w.records() {
		if match(r) {
			return true
		}
	}
	return false
}

func (w *psrWorld) releaseLog(procedure, iface, direction, specRef, cause string) error {
	if !w.findLog(func(r map[string]any) bool {
		return r["procedure"] == procedure && r["interface"] == iface && r["direction"] == direction &&
			r["spec_ref"] == specRef && r["cause"] == cause
	}) {
		return fmt.Errorf("no such release record: %s", w.logs.String())
	}
	return nil
}

func (w *psrWorld) releaseLogCause(cause string) error {
	if !w.findLog(func(r map[string]any) bool {
		return r["procedure"] == releaseProcedure && r["cause"] == cause
	}) {
		return fmt.Errorf("no release record with cause %q: %s", cause, w.logs.String())
	}
	return nil
}

func (w *psrWorld) failedLeg(peer string) error {
	msg := map[string]string{"PCF": "PCF: delete SM policy call failed", "UPF": "PFCP: no deletion response"}[peer]
	if !psrEventually(func() bool {
		return w.findLog(func(r map[string]any) bool {
			return r["msg"] == msg && (r["level"] == "WARN" || r["level"] == "ERROR")
		})
	}) {
		return fmt.Errorf("no %q record: %s", msg, w.logs.String())
	}
	return nil
}

func (w *psrWorld) deprecationWarning() error {
	if !w.findLog(func(r map[string]any) bool {
		m, _ := r["msg"].(string)
		return r["level"] == "WARN" && strings.Contains(m, "deprecated") && r["http_route"] == releaseRouteDELETE
	}) {
		return fmt.Errorf("no deprecation warning: %s", w.logs.String())
	}
	return nil
}

// ---- registration --------------------------------------------------------

func initializePduSessionReleaseScenario(t *testing.T) func(*godog.ScenarioContext) {
	return func(sc *godog.ScenarioContext) {
		w := &psrWorld{}
		sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
			w.reset(t)
			return ctx, nil
		})
		sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
			w.finish()
			return ctx, nil
		})

		sc.Step(`^the SMF under test runs in-process with a recording PFCP stub UPF and a recording mock PCF$`, w.background)
		sc.Step(`^the SMF under test holds an SM context with an SM policy association and an N4 session$`, w.holdsContext)
		sc.Step(`^the SMF under test is a V-SMF holding a home-routed SM context$`, w.homeRouted)
		sc.Step(`^a UE-initiated release of that home-routed session is still in progress$`, w.ueReleaseInProgress)
		sc.Step(`^the (PCF|UPF) of the SMF under test does not answer$`, w.peerDown)
		sc.Step(`^the H-SMF behind the mock local SEPP does not answer$`, w.hsmfDown)

		sc.Step(`^a consumer POSTs the release custom operation for that SM context with a body of (.+)$`, w.postBodyOf)
		sc.Step(`^a consumer POSTs the release custom operation for that SM context with ((?:no body|the|a multipart|a truncated).*)$`, w.postThat)
		sc.Step(`^a consumer POSTs the release custom operation for the unknown smContextRef "([^"]+)" with (.+)$`, w.postUnknown)
		sc.Step(`^a consumer sends the deprecated DELETE for that SM context$`, w.deleteThat)
		sc.Step(`^a consumer sends the deprecated DELETE for the unknown smContextRef "([^"]+)"$`, w.deleteUnknown)

		sc.Step(`^the release response status is (\d+) with an empty body$`, w.emptyStatus)
		sc.Step(`^the release response status is (\d+) with Content-Type "([^"]+)"$`, w.statusWithType)
		sc.Step(`^the release response status is (\d+)$`, w.status)
		sc.Step(`^the release ProblemDetails cause is "([^"]+)"$`, w.problemCause)
		sc.Step(`^the release ProblemDetails has no cause member$`, w.problemNoCause)

		sc.Step(`^the mock PCF has received exactly (\d+) SM policy delete requests?$`, w.pcfDeletes)
		sc.Step(`^the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session$`, w.oneDeletion)
		sc.Step(`^the PFCP stub UPF eventually receives exactly 1 PFCP Session Deletion Request for that session$`, w.oneDeletion)
		sc.Step(`^the PFCP stub UPF receives no PFCP Session Deletion Request$`, w.noDeletion)
		sc.Step(`^the PFCP stub UPF receives a PFCP Session Modification Request updating the UL FAR with Apply Action DROP$`, w.ulDrop)
		sc.Step(`^the SM context and its UE IP address are freed$`, w.freed)
		sc.Step(`^the SM context is still held by the SMF under test$`, w.stillHeld)
		sc.Step(`^no N1 or N2 signalling is sent towards the 5G-AN or the UE$`, w.noN1N2)
		sc.Step(`^the mock local SEPP has received no N16 release request$`, w.noN16Release)
		sc.Step(`^the mock local SEPP has received exactly (\d+) N16 release request for the pduSessionRef$`, w.n16Releases)
		sc.Step(`^the mock local SEPP receives no N16 release request after the release operation$`, w.noN16ReleaseAfter)

		sc.Step(`^the SMF release log has procedure "([^"]+)", interface "([^"]+)", direction "([^"]+)", spec_ref "([^"]+)" and cause "([^"]+)"$`, w.releaseLog)
		sc.Step(`^the SMF release log has cause "([^"]+)"$`, w.releaseLogCause)
		sc.Step(`^the SMF logs the failed (PCF|UPF) leg$`, w.failedLeg)
		sc.Step(`^the SMF logs a deprecation warning for the DELETE alias$`, w.deprecationWarning)
	}
}

// TestPduSessionReleaseFeatures runs pdu_session_release.feature.
func TestPduSessionReleaseFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initializePduSessionReleaseScenario(t),
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/pdu_session_release.feature"},
			TestingT: t,
			Strict:   true,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
