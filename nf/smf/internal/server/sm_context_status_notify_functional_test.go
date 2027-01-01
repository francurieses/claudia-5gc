//go:build functional

// sm_context_status_notify_functional_test.go - godog runner for
// sm_context_status_notify.feature: the SMF as notifier of
// Nsmf_PDUSession_SMContextStatusNotify (TS 29.502 §5.2.2.5.1, §6.1.5.2;
// TS 23.502 §4.3.4.2, §4.3.2.2.1 step 18).
//
// SM contexts are created by the real CreateSMContext handler; releases are
// produced by the real UPF restart recovery, release guard, ReleaseSMContext,
// collision and secondary authentication paths. Peers: a PFCP stub UPF, a
// plain HTTP AMF management release route and a TLS status callback. No check
// relies on elapsed time: "no notification" waits on WaitStatusNotifications
// after every release goroutine has ended.
//
// Run with: make -C nf/smf test-functional
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"

	"github.com/francurieses/claudia-5gc/nf/smf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/crypto/eap"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

const (
	csnWait = 5 * time.Second
	csnPSI  = uint8(5)
	csnPTI  = uint8(1)
	csnSUPI = "imsi-001010000000001"
)

// csnBarrierAAA holds every DN-AAA relay until n of them have arrived, so that
// both AUTHENTICATION COMPLETE handlers read the same pending entry.
type csnBarrierAAA struct {
	inner   DNAAAClient
	n       int32
	arrived atomic.Int32
	release chan struct{}
}

func (b *csnBarrierAAA) Authenticate(ctx context.Context, dnn string, eapResponse []byte) ([]byte, error) {
	if b.arrived.Add(1) == b.n {
		close(b.release)
	}
	select {
	case <-b.release:
	case <-time.After(csnWait):
		return nil, fmt.Errorf("only %d of %d DN-AAA relays arrived", b.arrived.Load(), b.n)
	}
	return b.inner.Authenticate(ctx, dnn, eapResponse)
}

type csnWorld struct {
	t *testing.T

	s    *Server
	logs *lockedBuf
	upf  *psrUPF
	cb   *notifyAMF
	mgmt *httptest.Server

	mu       sync.Mutex
	mgmtMode string // "status", "accept", "accept+release"
	mgmtCode int
	mgmtWG   sync.WaitGroup
	events   []string // order of the N1 reject and the callback POSTs
	pushFail bool

	httpTarget *httptest.Server
	httpHits   atomic.Int32

	unblock  chan struct{}
	unblockO sync.Once

	ref      string
	uri      string
	seid     uint64
	rec      *httptest.ResponseRecorder
	relCode  atomic.Int32
	newURIs  []string
	baseline map[string]float64
}

func (w *csnWorld) reset() {
	*w = csnWorld{t: w.t, unblock: make(chan struct{}), baseline: map[string]float64{}}
	for _, r := range []string{notifyResultOK, notifyResultReject, notifyResultFailure} {
		w.baseline[r] = notifyCount(r)
	}
}

func (w *csnWorld) finish() {
	w.unblockO.Do(func() { close(w.unblock) })
	if w.s != nil {
		ctx, cancel := context.WithTimeout(context.Background(), csnWait)
		defer cancel()
		w.s.stopStatusNotify(ctx)
	}
	w.mgmtWG.Wait()
	if w.mgmt != nil {
		w.mgmt.Close()
	}
	if w.cb != nil {
		w.cb.srv.Close()
	}
	if w.httpTarget != nil {
		w.httpTarget.Close()
	}
}

func (w *csnWorld) build(secondary bool) error {
	cfg := &config.Config{UEIPPool: "10.60.0.0/24", UPFN3Addr: "192.0.2.10", DNNs: []config.DNNConfig{
		{Name: "internet", UEIPPool: "10.60.0.0/24", SecondaryAuth: secondary}}}
	cfg.Peers.UPF = w.upf.conn.LocalAddr().String()
	cfg.Peers.AMFMgmt = strings.TrimPrefix(w.mgmt.URL, "http://")
	s, err := New(cfg, slog.New(slog.NewJSONHandler(w.logs, nil)).With("nf", "SMF"), nil)
	if err != nil {
		return err
	}
	useNotifyClient(s, w.cb)
	s.n1n2Push = w.push
	w.s = s
	return nil
}

func (w *csnWorld) background() error {
	w.logs = &lockedBuf{}
	w.upf = newPSRUPF(w.t)
	w.cb = newNotifyAMF(w.t)
	w.mgmt = httptest.NewServer(http.HandlerFunc(w.mgmtRoute))
	w.mgmtMode, w.mgmtCode = "status", http.StatusAccepted
	return w.build(false)
}

// mgmtRoute is DELETE /amf/v1/ue-contexts/{supi}/pdu-sessions/{psi}.
func (w *csnWorld) mgmtRoute(rw http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.mu.Lock()
	mode, code := w.mgmtMode, w.mgmtCode
	w.mu.Unlock()
	if mode == "accept+release" {
		// The AMF releases after it has answered 202; the SMF holds the
		// establishment lock while it waits for that answer.
		ref, s := w.ref, w.s
		w.mgmtWG.Add(1)
		go func() {
			defer w.mgmtWG.Done()
			w.relCode.Store(int32(postRelease(s, ref)))
		}()
	}
	rw.WriteHeader(code)
}

func (w *csnWorld) setMgmt(mode string, code int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mgmtMode, w.mgmtCode = mode, code
}

func (w *csnWorld) push(_ context.Context, _ string, _ uint8, n1 []byte, _ []byte, _ string) (string, error) {
	if len(n1) < 5 || nas.MessageType(n1[3]) != nas.MsgTypePDUSessionEstablishmentReject {
		return "N1_N2_TRANSFER_INITIATED", nil
	}
	// A notification started before the reject would be delivered now.
	w.s.WaitStatusNotifications()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, fmt.Sprintf("reject-%d", n1[4]))
	if w.pushFail {
		return "", io.ErrUnexpectedEOF
	}
	return "N1_N2_TRANSFER_INITIATED", nil
}

func (w *csnWorld) answer(fn func(n int, rw http.ResponseWriter, r *http.Request)) {
	w.cb.mu.Lock()
	defer w.cb.mu.Unlock()
	w.cb.answer = fn
}

// ---- SM context creation --------------------------------------------------

func (w *csnWorld) create(uri any) (string, error) {
	w.rec = createWithURI(w.t, w.s, uri)
	if w.rec.Code != http.StatusCreated {
		return "", fmt.Errorf("CreateSMContext = %d %s", w.rec.Code, w.rec.Body.String())
	}
	var r createResp
	if err := json.Unmarshal(w.rec.Body.Bytes(), &r); err != nil {
		return "", err
	}
	return r.SMContextRef, nil
}

func (w *csnWorld) hold(uri any) error {
	ref, err := w.create(uri)
	if err != nil {
		return err
	}
	w.ref = ref
	w.s.sessionMu.Lock()
	defer w.s.sessionMu.Unlock()
	if sess := w.s.sessions[ref]; sess != nil {
		w.seid = sess.SEID
	}
	return nil
}

func (w *csnWorld) createdWithURI() error {
	w.uri = w.cb.uri("old")
	return w.hold(w.uri)
}

func (w *csnWorld) createdLegacy() error { return w.hold("absent") }

func (w *csnWorld) pendingWithURI() error {
	if err := w.build(true); err != nil {
		return err
	}
	w.uri = w.cb.uri("h")
	if err := w.hold(w.uri); err != nil {
		return err
	}
	if w.s.getPendingAuth(w.ref) == nil {
		return fmt.Errorf("SM context %q is not pending secondary authentication", w.ref)
	}
	w.answer(func(_ int, rw http.ResponseWriter, _ *http.Request) {
		w.mu.Lock()
		w.events = append(w.events, "notify")
		w.mu.Unlock()
		rw.WriteHeader(http.StatusNoContent)
	})
	return nil
}

// ---- release triggers -----------------------------------------------------

func (w *csnWorld) mgmtFails(how string) error {
	if how == "a transport error" {
		w.mgmt.Close()
		return nil
	}
	var code int
	if _, err := fmt.Sscanf(how, "status %d", &code); err != nil {
		return fmt.Errorf("unknown failure %q: %w", how, err)
	}
	w.setMgmt("status", code)
	return nil
}

func (w *csnWorld) mgmtAccepts() error {
	w.setMgmt("accept", http.StatusAccepted)
	return nil
}

func (w *csnWorld) mgmtAcceptsAndReleases() error {
	w.setMgmt("accept+release", http.StatusAccepted)
	return nil
}

// restartUPF runs the real restart recovery and returns once every release
// worker has ended.
func (w *csnWorld) restartUPF() error {
	w.s.assoc.mu.Lock()
	w.s.assoc.setStateLocked(assocAssociated)
	w.s.assoc.mu.Unlock()
	newRTS := time.Now().Add(time.Hour)
	if !w.s.beginRecovery(context.Background(), causePeerRestart, newRTS.Add(-2*time.Hour), newRTS) {
		return fmt.Errorf("restart recovery did not start")
	}
	done := make(chan struct{})
	go func() { w.s.WaitPFCPRelease(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(csnWait):
		return fmt.Errorf("the release did not finish (waiting for the status callback?)")
	}
}

func (w *csnWorld) releasedByRestart() error {
	w.mu.Lock()
	mode := w.mgmtMode
	w.mu.Unlock()
	if mode == "accept+release" {
		w.s.pfcpTimers.releaseGuard = 500 * time.Millisecond
	}
	return w.restartUPF()
}

func (w *csnWorld) guardPassed() error {
	w.mgmtWG.Wait()
	w.s.WaitReleaseGuards()
	if got := w.relCode.Load(); got != http.StatusNoContent {
		return fmt.Errorf("the AMF release POST answered %d, want 204 before the guard", got)
	}
	return nil
}

func (w *csnWorld) guardExpires() error {
	w.s.pfcpTimers.releaseGuard = 10 * time.Millisecond
	if err := w.restartUPF(); err != nil {
		return err
	}
	w.s.WaitReleaseGuards()
	return nil
}

func (w *csnWorld) guardRacesRelease() error {
	w.s.pfcpTimers.releaseGuard = time.Millisecond
	if err := w.restartUPF(); err != nil {
		return err
	}
	w.relCode.Store(int32(postRelease(w.s, w.ref)))
	w.s.WaitReleaseGuards()
	return nil
}

func (w *csnWorld) amfReleases() error {
	w.relCode.Store(int32(postRelease(w.s, w.ref)))
	return nil
}

func (w *csnWorld) amfReleaseAnswered(code int) error {
	if got := w.relCode.Load(); got != int32(code) {
		return fmt.Errorf("release answer = %d, want %d", got, code)
	}
	return nil
}

func (w *csnWorld) signalledOnce() error {
	w.s.WaitStatusNotifications()
	code, n := w.relCode.Load(), len(w.cb.seen())
	amf := code == http.StatusNoContent && n == 0
	smf := code == http.StatusNotFound && n == 1
	if !amf && !smf {
		return fmt.Errorf("release answer %d with %d notification(s)", code, n)
	}
	return nil
}

// ---- collision ------------------------------------------------------------

func (w *csnWorld) collideKind(kind string) error {
	var uri any = "absent"
	switch kind {
	case "a different smContextStatusUri":
		uri = w.cb.uri("new")
		w.newURIs = append(w.newURIs, "/new")
	case "the same smContextStatusUri":
		uri = w.uri
	}
	_, err := w.create(uri)
	return err
}

func (w *csnWorld) collideValue(raw string) error {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return fmt.Errorf("URI value %s: %w", raw, err)
	}
	w.rec = createWithURI(w.t, w.s, v)
	return nil
}

func (w *csnWorld) collisionAnswered(code int) error {
	if w.rec.Code != code {
		return fmt.Errorf("CreateSMContext = %d %s, want %d", w.rec.Code, w.rec.Body.String(), code)
	}
	return nil
}

type csnProblem struct {
	Cause         string `json:"cause"`
	InvalidParams []struct {
		Param string `json:"param"`
	} `json:"invalidParams"`
}

func (w *csnWorld) problem() (csnProblem, error) {
	var pd csnProblem
	// SmContextCreateError nests the ProblemDetails in "error".
	var wrapped struct {
		Error *csnProblem `json:"error"`
	}
	if err := json.Unmarshal(w.rec.Body.Bytes(), &wrapped); err != nil {
		return pd, fmt.Errorf("body %q: %w", w.rec.Body.String(), err)
	}
	if wrapped.Error != nil {
		return *wrapped.Error, nil
	}
	err := json.Unmarshal(w.rec.Body.Bytes(), &pd)
	return pd, err
}

func (w *csnWorld) collisionRejected(code int, cause string) error {
	if err := w.collisionAnswered(code); err != nil {
		return err
	}
	pd, err := w.problem()
	if err != nil {
		return err
	}
	if pd.Cause != cause {
		return fmt.Errorf("cause = %q, want %q", pd.Cause, cause)
	}
	return nil
}

func (w *csnWorld) invalidParam(param string) error {
	pd, err := w.problem()
	if err != nil {
		return err
	}
	if len(pd.InvalidParams) != 1 || pd.InvalidParams[0].Param != param {
		return fmt.Errorf("invalidParams = %+v, want %q", pd.InvalidParams, param)
	}
	return nil
}

// ---- secondary authentication ----------------------------------------------

func (w *csnWorld) pushOutcome(outcome string) error {
	w.pushFail = outcome == "fails"
	return nil
}

func (w *csnWorld) authComplete() (int, error) {
	eapResp := eap.BuildIdentityResponse(1, "reject@secure-corp")
	n1 := nas.WrapPDUSessionAuthenticationCompleteBody(csnPSI, csnPTI, eapResp)
	body, err := json.Marshal(map[string]any{"n1SmMsg": base64.StdEncoding.EncodeToString(n1), "pduSessionId": csnPSI})
	if err != nil {
		return 0, err
	}
	r := httptest.NewRequest(http.MethodPost, "/nsmf-pdusession/v1/sm-contexts/"+w.ref+"/modify",
		strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("smContextRef", w.ref)
	rec := httptest.NewRecorder()
	w.s.handleUpdateSMContext(rec, r)
	return rec.Code, nil
}

func (w *csnWorld) dnaaaRejects() error {
	code, err := w.authComplete()
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("UpdateSMContext = %d, want 200", code)
	}
	return err
}

func (w *csnWorld) twoRejects() error {
	b := &csnBarrierAAA{inner: w.s.dnAAA, n: 2, release: make(chan struct{})}
	w.s.dnAAA = b
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := w.authComplete()
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			return err
		}
	}
	if got := b.arrived.Load(); got != 2 {
		return fmt.Errorf("DN-AAA relays = %d, want 2", got)
	}
	return nil
}

func (w *csnWorld) rejectBeforeNotify() error {
	w.s.WaitStatusNotifications()
	w.mu.Lock()
	defer w.mu.Unlock()
	want := []string{fmt.Sprintf("reject-%d", nas.Cause5GSMUserAuthOrAuthorizationFailed), "notify"}
	if nas.Cause5GSMUserAuthOrAuthorizationFailed != 29 || !slices.Equal(w.events, want) {
		return fmt.Errorf("event order = %v, want %v", w.events, want)
	}
	return nil
}

// ---- notification assertions ------------------------------------------------

func (w *csnWorld) exactlyOne(n int) error {
	w.s.WaitStatusNotifications()
	got := w.cb.seen()
	if len(got) != n || n == 0 || !strings.HasSuffix(w.uri, got[0].path) {
		return fmt.Errorf("notifications = %+v, want %d on %s", got, n, w.uri)
	}
	return nil
}

func (w *csnWorld) none() error {
	w.mgmtWG.Wait()
	w.s.WaitReleaseGuards()
	w.s.WaitStatusNotifications()
	if got := w.cb.seen(); len(got) != 0 {
		return fmt.Errorf("notifications = %+v, want none", got)
	}
	return nil
}

func (w *csnWorld) noneOnNew() error {
	w.s.WaitStatusNotifications()
	for _, p := range w.cb.seen() {
		if strings.HasSuffix(p.path, "/new") {
			return fmt.Errorf("notification on a new URI: %+v", p)
		}
	}
	return nil
}

func (w *csnWorld) checkBody(want string) error {
	w.s.WaitStatusNotifications()
	got := w.cb.seen()
	if len(got) == 0 || got[0].body != want {
		return fmt.Errorf("notifications = %+v, want body %s", got, want)
	}
	return nil
}

func (w *csnWorld) bodyWithCause(status, cause string) error {
	return w.checkBody(fmt.Sprintf(`{"statusInfo":{"resourceStatus":%q,"cause":%q}}`, status, cause))
}

func (w *csnWorld) bodyNoCause(status string) error {
	return w.checkBody(fmt.Sprintf(`{"statusInfo":{"resourceStatus":%q}}`, status))
}

func (w *csnWorld) headers(mediaType, header string) error {
	got := w.cb.seen()
	if header != "X-Correlation-Id" || len(got) == 0 || got[0].contentType != mediaType || got[0].corrID == "" {
		return fmt.Errorf("notifications = %+v, want %s with %s", got, mediaType, header)
	}
	return nil
}

// ---- state, log, metric -----------------------------------------------------

func (w *csnWorld) state() (held bool, ips int) {
	w.s.sessionMu.Lock()
	held = w.s.sessions[w.ref] != nil
	w.s.sessionMu.Unlock()
	return held, allocatedIn(w.s, "internet")
}

func (w *csnWorld) gone() error {
	if held, ips := w.state(); held || ips != 0 {
		return fmt.Errorf("SM context held = %v, allocated UE IPs = %d", held, ips)
	}
	return nil
}

func (w *csnWorld) stillHeld() error {
	if held, ips := w.state(); !held || ips != 1 {
		return fmt.Errorf("SM context held = %v, allocated UE IPs = %d, want held with 1", held, ips)
	}
	return nil
}

// noDeletion: a deletion only ever accompanies the removal of the context,
// which stillHeld asserts; the stub is read after that.
func (w *csnWorld) noDeletion() error {
	if err := w.stillHeld(); err != nil {
		return err
	}
	if d := w.upf.deletions(); slices.Contains(d, w.seid) {
		return fmt.Errorf("PFCP Session Deletion for SEID %d: %v", w.seid, d)
	}
	return nil
}

func (w *csnWorld) notifyLog(procedure, iface, direction, specRef, result string) error {
	w.s.WaitStatusNotifications()
	if !w.logs.has(map[string]any{"procedure": procedure, "interface": iface, "direction": direction,
		"spec_ref": specRef, "result": result}) {
		return fmt.Errorf("no such record: %v", w.logs.entries())
	}
	return nil
}

func (w *csnWorld) counted(n int, procedure, result string) error {
	w.s.WaitStatusNotifications()
	if procedure != smStatusNotifyProcedure {
		return fmt.Errorf("unknown procedure %q", procedure)
	}
	for r, before := range w.baseline {
		want := 0.0
		if r == result {
			want = float64(n)
		}
		if d := notifyCount(r) - before; d != want {
			return fmt.Errorf("%s counter delta = %v, want %v", r, d, want)
		}
	}
	return nil
}

// ---- delivery -----------------------------------------------------------------

func (w *csnWorld) redirectHTTPS() error {
	target := w.cb.uri("target")
	w.answer(func(n int, rw http.ResponseWriter, _ *http.Request) {
		if n == 1 {
			rw.Header().Set("Location", target)
			rw.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	})
	return nil
}

func (w *csnWorld) redirectHTTP() error {
	w.httpTarget = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		w.httpHits.Add(1)
		rw.WriteHeader(http.StatusNoContent)
	}))
	target := w.httpTarget.URL + "/elsewhere"
	w.answer(func(_ int, rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Location", target)
		rw.WriteHeader(http.StatusTemporaryRedirect)
	})
	return nil
}

func csnProblemAnswer(rw http.ResponseWriter, status int, cause string) {
	rw.Header().Set("Content-Type", "application/problem+json")
	rw.WriteHeader(status)
	if cause != "" {
		_, _ = fmt.Fprintf(rw, `{"status":%d,"cause":%q}`, status, cause)
	}
}

func (w *csnWorld) callbackAnswers(desc string) error {
	var status int
	if _, err := fmt.Sscanf(desc, "%d", &status); err != nil {
		return fmt.Errorf("unknown answer %q: %w", desc, err)
	}
	cause := ""
	if _, c, ok := strings.Cut(desc, "with cause "); ok {
		cause = strings.Trim(c, `"`)
	}
	once := strings.HasSuffix(desc, "once and then 204")
	w.answer(func(n int, rw http.ResponseWriter, _ *http.Request) {
		if once && n > 1 {
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		csnProblemAnswer(rw, status, cause)
	})
	return nil
}

func (w *csnWorld) callbackHangs() error {
	w.s.statusNotifyAttemptTimeout = time.Minute
	unblock := w.unblock
	w.answer(func(_ int, rw http.ResponseWriter, r *http.Request) {
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
		rw.WriteHeader(http.StatusNoContent)
	})
	return nil
}

func (w *csnWorld) sendsNotification() error {
	w.setMgmt("status", http.StatusInternalServerError)
	if err := w.restartUPF(); err != nil {
		return err
	}
	w.s.WaitStatusNotifications()
	return nil
}

func (w *csnWorld) targetReceives(n int) error {
	var target []notifyPost
	all := w.cb.seen()
	for _, p := range all {
		if strings.HasSuffix(p.path, "/target") {
			target = append(target, p)
		}
	}
	if len(target) != n || len(all) != n+1 || all[0].body == "" || target[0].body != all[0].body ||
		target[0].contentType != all[0].contentType || target[0].corrID != all[0].corrID {
		return fmt.Errorf("posts = %+v, want %d identical POST on the redirect target", all, n)
	}
	return nil
}

func (w *csnWorld) endsWith(result string) error {
	if err := w.counted(1, smStatusNotifyProcedure, result); err != nil {
		return err
	}
	if !w.logs.has(map[string]any{"procedure": smStatusNotifyProcedure, "result": result}) {
		return fmt.Errorf("no result record %q: %v", result, w.logs.entries())
	}
	return nil
}

func (w *csnWorld) attempted(n int) error {
	w.s.WaitStatusNotifications()
	if got := w.cb.seen(); len(got) != n {
		return fmt.Errorf("attempts = %d, want %d", len(got), n)
	}
	return nil
}

func (w *csnWorld) httpTargetUntouched() error {
	w.s.WaitStatusNotifications()
	if n := w.httpHits.Load(); n != 0 {
		return fmt.Errorf("http redirect target received %d request(s)", n)
	}
	return nil
}

func (w *csnWorld) goneWhileHanging() error {
	deadline := time.After(csnWait)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for len(w.cb.seen()) == 0 {
		select {
		case <-tick.C:
		case <-deadline:
			return fmt.Errorf("the status callback was never called")
		}
	}
	// The callback is still blocked: unblock is closed only at scenario end.
	return w.gone()
}

func initializeSMStatusNotifyScenario(t *testing.T) func(*godog.ScenarioContext) {
	return func(sc *godog.ScenarioContext) {
		w := &csnWorld{t: t}
		sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
			w.reset()
			return ctx, nil
		})
		sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
			w.finish()
			return ctx, nil
		})

		sc.Step(`^a notifying SMF with a recording PFCP stub UPF and a recording status-callback AMF$`, w.background)
		sc.Step(`^a notifiable SM context created with a smContextStatusUri$`, w.createdWithURI)
		sc.Step(`^a notifiable SM context created without a smContextStatusUri by a legacy AMF$`, w.createdLegacy)
		sc.Step(`^a notifiable SM context pending secondary authentication with a smContextStatusUri$`, w.pendingWithURI)

		sc.Step(`^the AMF management release route fails with (.+)$`, w.mgmtFails)
		sc.Step(`^the AMF management release route accepts but no ReleaseSMContext follows$`, w.mgmtAccepts)
		sc.Step(`^the AMF management release route accepts and the AMF then POSTs release for that SM context$`, w.mgmtAcceptsAndReleases)
		sc.Step(`^the SMF releases that SM context because the UPF restarted$`, w.releasedByRestart)
		sc.Step(`^the SMF release guard for that SM context expires$`, w.guardExpires)
		sc.Step(`^the SMF release guard period has passed$`, w.guardPassed)
		sc.Step(`^the SMF release guard expiry and an AMF release POST run concurrently for that SM context$`, w.guardRacesRelease)
		sc.Step(`^the AMF POSTs release for that notifiable SM context$`, w.amfReleases)
		sc.Step(`^the AMF release of the notifiable SM context is answered with (\d+)$`, w.amfReleaseAnswered)
		sc.Step(`^exactly one of the AMF release answer 204 or one status notification has signalled the release$`, w.signalledOnce)

		sc.Step(`^the AMF creates an SM context for the same SUPI and PDU session ID with (a different smContextStatusUri|no smContextStatusUri|the same smContextStatusUri)$`, w.collideKind)
		sc.Step(`^the AMF creates an SM context for the same SUPI and PDU session ID with smContextStatusUri (.+)$`, w.collideValue)
		sc.Step(`^the colliding CreateSMContext is answered with (\d+)$`, w.collisionAnswered)
		sc.Step(`^the colliding CreateSMContext is answered with (\d+) and cause "([^"]+)"$`, w.collisionRejected)
		sc.Step(`^the ProblemDetails names the invalid parameter "([^"]+)"$`, w.invalidParam)

		sc.Step(`^the N1N2MessageTransfer of the PDU SESSION ESTABLISHMENT REJECT (succeeds|fails)$`, w.pushOutcome)
		sc.Step(`^the DN-AAA rejects the pending secondary authentication$`, w.dnaaaRejects)
		sc.Step(`^two AUTHENTICATION COMPLETE messages rejected by the DN-AAA are processed concurrently$`, w.twoRejects)
		sc.Step(`^the status-callback AMF receives the 5GSM cause 29 reject before the status notification$`, w.rejectBeforeNotify)

		sc.Step(`^the status-callback AMF receives exactly (\d+) notification POST on that smContextStatusUri$`, w.exactlyOne)
		sc.Step(`^the status-callback AMF receives exactly (\d+) notification POST on the old smContextStatusUri$`, w.exactlyOne)
		sc.Step(`^the status-callback AMF receives no notification$`, w.none)
		sc.Step(`^the status-callback AMF receives no notification on any new smContextStatusUri$`, w.noneOnNew)
		sc.Step(`^the notification body has resourceStatus "([^"]+)" and cause "([^"]+)"$`, w.bodyWithCause)
		sc.Step(`^the notification body has resourceStatus "([^"]+)" and no cause$`, w.bodyNoCause)
		sc.Step(`^the notification is sent as "([^"]+)" with an "([^"]+)" header$`, w.headers)

		sc.Step(`^the notified SM context and its UE IP address are gone$`, w.gone)
		sc.Step(`^the original SM context and its UE IP address are still held$`, w.stillHeld)
		sc.Step(`^the PFCP stub UPF has received no session deletion for the original SM context$`, w.noDeletion)
		sc.Step(`^the SMF status-notify log has procedure "([^"]+)", interface "([^"]+)", direction "([^"]+)", spec_ref "([^"]+)" and result "([^"]+)"$`, w.notifyLog)
		sc.Step(`^the SMF counts (\d+) "([^"]+)" procedure with result "([^"]+)"$`, w.counted)

		sc.Step(`^the status callback answers 307 to an https Location that answers 204$`, w.redirectHTTPS)
		sc.Step(`^the status callback answers 307 to an http Location$`, w.redirectHTTP)
		sc.Step(`^the status callback answers (\d+(?: with cause "[^"]+"| on every attempt| once and then 204)?)$`, w.callbackAnswers)
		sc.Step(`^the status callback does not answer$`, w.callbackHangs)
		sc.Step(`^the SMF sends the status notification for that SM context$`, w.sendsNotification)
		sc.Step(`^the redirect target receives (\d+) POST with the same notification body$`, w.targetReceives)
		sc.Step(`^the status notification ends with result "([^"]+)"$`, w.endsWith)
		sc.Step(`^the status callback was attempted (\d+) times$`, w.attempted)
		sc.Step(`^the http redirect target receives no request$`, w.httpTargetUntouched)
		sc.Step(`^the notified SM context and its UE IP address are gone before the status callback answers$`, w.goneWhileHanging)
	}
}

// TestSMContextStatusNotifyFeatures runs sm_context_status_notify.feature.
func TestSMContextStatusNotifyFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initializeSMStatusNotifyScenario(t),
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/sm_context_status_notify.feature"},
			TestingT: t,
			Strict:   true,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
