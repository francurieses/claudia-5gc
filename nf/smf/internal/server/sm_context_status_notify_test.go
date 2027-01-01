package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/net/http2"

	"github.com/francurieses/claudia-5gc/nf/smf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

type notifyPost struct {
	path, contentType, corrID, body string
}

// notifyAMF is a TLS (HTTP/2) status callback that records every POST. answer gets the 1-based
// attempt number; nil answers 204.
type notifyAMF struct {
	srv    *httptest.Server
	mu     sync.Mutex
	posts  []notifyPost
	answer func(n int, w http.ResponseWriter, r *http.Request)
}

func newNotifyAMF(t *testing.T) *notifyAMF {
	t.Helper()
	a := &notifyAMF{}
	a.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.posts = append(a.posts, notifyPost{r.URL.Path, r.Header.Get("Content-Type"),
			r.Header.Get("X-Correlation-Id"), strings.TrimSpace(string(b))})
		n, answer := len(a.posts), a.answer
		a.mu.Unlock()
		if answer == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		answer(n, w, r)
	}))
	a.srv.EnableHTTP2 = true
	a.srv.StartTLS()
	t.Cleanup(a.srv.Close)
	return a
}

func (a *notifyAMF) seen() []notifyPost {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]notifyPost(nil), a.posts...)
}

func (a *notifyAMF) uri(suffix string) string {
	return a.srv.URL + "/namf-callback/v1/sm-context-status/imsi-1/5/" + suffix
}

// useNotifyClient gives s an HTTP/2 client like the production one (http2.Transport plus the shared
// redirect policy) that trusts the test certificate, and short timings.
func useNotifyClient(s *Server, a *notifyAMF) {
	pool := x509.NewCertPool()
	pool.AddCert(a.srv.Certificate())
	c := &http.Client{Transport: &http2.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	sbi.ApplyRedirectPolicy(c, s.logger, sbi.WithNF("SMF"))
	s.httpClient = c
	s.statusNotifyAttemptTimeout = 500 * time.Millisecond
	s.statusNotifyBackoff = 10 * time.Millisecond
}

func notifyCount(result string) float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("SMF", smStatusNotifyProcedure, result))
}

func assertOneNotify(t *testing.T, a *notifyAMF, path, cause string) {
	t.Helper()
	got := a.seen()
	if len(got) != 1 {
		t.Fatalf("notifications = %d (%+v), want 1", len(got), got)
	}
	want := `{"statusInfo":{"resourceStatus":"RELEASED","cause":"` + cause + `"}}`
	if cause == "" {
		want = `{"statusInfo":{"resourceStatus":"RELEASED"}}`
	}
	if got[0].body != want || !strings.HasSuffix(got[0].path, path) ||
		got[0].contentType != mediaTypeJSON || got[0].corrID == "" {
		t.Fatalf("notification = %+v, want body %s on .../%s", got[0], want, path)
	}
}

func newNotifyEnv(t *testing.T, amfStatus int) (*nodeTestEnv, *notifyAMF) {
	t.Helper()
	e := newNodeEnv(t, rtsT1, amfStatus)
	a := newNotifyAMF(t)
	useNotifyClient(e.s, a)
	return e, a
}

func addNotifiable(t *testing.T, e *nodeTestEnv, uri string) (releaseTarget, *Session) {
	t.Helper()
	sess := e.addSession(t, "ref-1", "imsi-1", 5, 1, time.Now())
	sess.SMContextStatusURI = uri
	sess.N4Stale = true
	return releaseTarget{ref: "ref-1", sess: sess, supi: "imsi-1", psi: 5, seid: 1}, sess
}

func postRelease(s *Server, ref string) int {
	r := httptest.NewRequest(http.MethodPost, "/nsmf-pdusession/v1/sm-contexts/"+ref+"/release", nil)
	r.SetPathValue("smContextRef", ref)
	w := httptest.NewRecorder()
	s.handleReleaseSMContext(w, r)
	return w.Code
}

// Cases c and c' of docs/procedures/SMContextStatusNotify.md §5.
func TestNotify_ManagementReleaseFailure(t *testing.T) {
	tests := []struct {
		name      string
		status    int // 0 = transport error
		withURI   bool
		wantPosts int
	}{
		{"transport error", 0, true, 1},
		{"500", 500, true, 1},
		{"503", 503, true, 1},
		{"403", 403, true, 1},
		{"404", 404, true, 0},
		{"legacy AMF", 500, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, a := newNotifyEnv(t, tt.status)
			if tt.status == 0 {
				e.amf.srv.Close()
			}
			uri := ""
			if tt.withURI {
				uri = a.uri("n1")
			}
			target, sess := addNotifiable(t, e, uri)
			before := notifyCount("OK")
			e.s.releaseOne(context.Background(), context.Background(), target)
			e.s.WaitStatusNotifications()
			if _, _, ok := e.sessionState("ref-1"); ok || e.poolHas(sess.UEIP) {
				t.Fatal("session or UE IP still held")
			}
			if len(a.seen()) != tt.wantPosts {
				t.Fatalf("notifications = %d, want %d", len(a.seen()), tt.wantPosts)
			}
			if d := notifyCount("OK") - before; d != float64(tt.wantPosts) {
				t.Fatalf("OK counter delta = %v", d)
			}
			if tt.wantPosts == 1 {
				assertOneNotify(t, a, "n1", causeRelDueToReactivation)
				if !e.logs.has(map[string]any{"procedure": "SMContextStatusNotify", "interface": "Nsmf",
					"direction": "OUT", "spec_ref": "TS 29.502 §5.2.2.5.1", "result": "OK", "attempt": float64(1)}) {
					t.Fatal("missing result log")
				}
			}
		})
	}
}

// Cases b and d: release guard, with and without the AMF's ReleaseSMContext.
func TestNotify_ReleaseGuard(t *testing.T) {
	for _, amfReleases := range []bool{false, true} {
		e, a := newNotifyEnv(t, http.StatusAccepted)
		e.s.pfcpTimers.releaseGuard = 20 * time.Millisecond
		target, _ := addNotifiable(t, e, a.uri("n1"))
		e.s.sessions["ref-1"].State = sessionStateReleasing
		e.s.releaseOne(context.Background(), context.Background(), target)
		if amfReleases {
			if code := postRelease(e.s, "ref-1"); code != http.StatusNoContent {
				t.Fatalf("release = %d", code)
			}
		}
		e.s.WaitReleaseGuards()
		e.s.WaitStatusNotifications()
		if amfReleases {
			if len(a.seen()) != 0 {
				t.Fatalf("AMF-released context notified: %+v", a.seen())
			}
			continue
		}
		assertOneNotify(t, a, "n1", causeRelDueToReactivation)
	}
}

// The guard racing with a late AMF release signals exactly once (§7).
func TestNotify_ReleaseGuardRace(t *testing.T) {
	for i := range 40 {
		e, a := newNotifyEnv(t, http.StatusAccepted)
		e.s.pfcpTimers.releaseGuard = time.Millisecond
		target, sess := addNotifiable(t, e, a.uri("n1"))
		sess.State = sessionStateReleasing
		e.s.startReleaseGuard(context.Background(), context.Background(), target)
		time.Sleep(time.Duration(i%5) * 500 * time.Microsecond)
		code := postRelease(e.s, "ref-1")
		e.s.WaitReleaseGuards()
		e.s.WaitStatusNotifications()
		notified := len(a.seen())
		amfSignalled := code == http.StatusNoContent && notified == 0
		smfSignalled := code == http.StatusNotFound && notified == 1
		if !amfSignalled && !smfSignalled {
			t.Fatalf("iteration %d: release answer %d and %d notifications", i, code, notified)
		}
		a.srv.Close()
	}
}

// Case a: AMF-initiated release, both routes.
func TestNotify_AMFReleaseNotNotified(t *testing.T) {
	e, a := newNotifyEnv(t, http.StatusAccepted)
	addNotifiable(t, e, a.uri("n1"))
	if code := postRelease(e.s, "ref-1"); code != http.StatusNoContent {
		t.Fatalf("release = %d", code)
	}
	addNotifiable(t, e, a.uri("n2"))
	r := httptest.NewRequest(http.MethodDelete, "/x", nil)
	r.SetPathValue("smContextRef", "ref-1")
	e.s.handleDeleteSMContext(httptest.NewRecorder(), r)
	e.s.WaitStatusNotifications()
	if len(a.seen()) != 0 {
		t.Fatalf("notified: %+v", a.seen())
	}
}

func createWithURI(t *testing.T, s *Server, uri any) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]any{"supi": "imsi-001010000000001", "dnn": "internet", "pduSessionId": 5,
		"n1SmMsg": base64.StdEncoding.EncodeToString(buildEstablishmentRequest(5, 1))}
	if uri != "absent" {
		body["smContextStatusUri"] = uri
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleCreateSMContext(w, httptest.NewRequest(http.MethodPost, "/nsmf-pdusession/v1/sm-contexts",
		strings.NewReader(string(b))))
	return w
}

func newCreateNotifyServer(t *testing.T, secondary bool) (*Server, *notifyAMF) {
	t.Helper()
	cfg := &config.Config{UEIPPool: "10.60.0.0/24", DNNs: []config.DNNConfig{
		{Name: "internet", UEIPPool: "10.60.0.0/24", SecondaryAuth: secondary}}}
	cfg.Peers.UPF = "127.0.0.1:9"
	s, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := newNotifyAMF(t)
	useNotifyClient(s, a)
	return s, a
}

// Case g.
func TestNotify_CollidingCreate(t *testing.T) {
	tests := []struct {
		name string
		next string // "new", "same" or "absent"
		want int
	}{{"different URI", "new", 1}, {"no URI", "absent", 1}, {"same URI", "same", 0}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, a := newCreateNotifyServer(t, false)
			if w := createWithURI(t, s, a.uri("old")); w.Code != http.StatusCreated {
				t.Fatalf("create = %d %s", w.Code, w.Body)
			}
			next := map[string]string{"new": a.uri("new"), "same": a.uri("old"), "absent": "absent"}[tt.next]
			if w := createWithURI(t, s, next); w.Code != http.StatusCreated {
				t.Fatalf("second create = %d %s", w.Code, w.Body)
			}
			s.WaitStatusNotifications()
			if len(a.seen()) != tt.want {
				t.Fatalf("notifications = %+v, want %d", a.seen(), tt.want)
			}
			if tt.want == 1 {
				assertOneNotify(t, a, "old", causeRelDueToDuplicateSessionID)
			}
		})
	}
}

// §6.1: an invalid URI is rejected before anything is touched.
func TestNotify_InvalidStatusURI(t *testing.T) {
	tests := []struct {
		uri   any
		cause string
	}{
		{"http://amf.example/callback", causeMandatoryIEIncorrect},
		{"/namf-callback/v1/relative", causeMandatoryIEIncorrect},
		{"https:///no-host", causeMandatoryIEIncorrect},
		{"https://:8443/no-host", causeMandatoryIEIncorrect},
		{"", causeMandatoryIEIncorrect},
		{42, causeInvalidMsgFormat},
		{nil, causeInvalidMsgFormat},
	}
	s, a := newCreateNotifyServer(t, false)
	if w := createWithURI(t, s, a.uri("old")); w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	for _, tt := range tests {
		w := createWithURI(t, s, tt.uri)
		var pd struct {
			Cause         string `json:"cause"`
			InvalidParams []struct {
				Param string `json:"param"`
			} `json:"invalidParams"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &pd); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusBadRequest || pd.Cause != tt.cause || len(pd.InvalidParams) != 1 ||
			pd.InvalidParams[0].Param != "/smContextStatusUri" {
			t.Fatalf("uri %v: %d %s", tt.uri, w.Code, w.Body)
		}
	}
	s.WaitStatusNotifications()
	if len(s.sessions) != 1 || len(a.seen()) != 0 {
		t.Fatalf("sessions = %d, notifications = %d", len(s.sessions), len(a.seen()))
	}
}

// Case h, including two concurrent AUTHENTICATION COMPLETE messages.
func TestNotify_SecondaryAuthReject(t *testing.T) {
	for _, tt := range []struct {
		name     string
		pushFail bool
		parallel int
	}{{"push succeeds", false, 1}, {"push fails", true, 1}, {"two concurrent", false, 2}} {
		t.Run(tt.name, func(t *testing.T) {
			s, a := newCreateNotifyServer(t, true)
			var mu sync.Mutex
			var pushes, notifiedAtPush int
			s.n1n2Push = func(context.Context, string, uint8, []byte, []byte, string) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				pushes++
				notifiedAtPush = len(a.seen())
				if tt.pushFail && pushes > 1 {
					return "", io.ErrUnexpectedEOF
				}
				return "", nil
			}
			w := createWithURI(t, s, a.uri("h"))
			var rsp struct {
				Ref string `json:"smContextRef"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &rsp); err != nil || w.Code != http.StatusCreated {
				t.Fatalf("create = %d %s %v", w.Code, w.Body, err)
			}
			pending := s.getPendingAuth(rsp.Ref)
			var wg sync.WaitGroup
			for range tt.parallel {
				wg.Add(1)
				go func() {
					defer wg.Done()
					// rejectSecondaryAuth directly: both callers hold the same pending entry.
					s.rejectSecondaryAuth(context.Background(), pending, nil, s.logger)
				}()
			}
			wg.Wait()
			s.WaitStatusNotifications()
			assertOneNotify(t, a, "h", "")
			if pushes != 2 || notifiedAtPush != 0 { // AUTH COMMAND + one REJECT
				t.Fatalf("pushes = %d, notifications before the reject = %d", pushes, notifiedAtPush)
			}
		})
	}
}

// §6.3.
func TestNotify_Delivery(t *testing.T) {
	problemAnswer := func(status int, cause string) func(int, http.ResponseWriter, *http.Request) {
		return func(_ int, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"cause":"`+cause+`"}`)
		}
	}
	tests := []struct {
		name     string
		answer   func(int, http.ResponseWriter, *http.Request)
		attempts int
		result   string
	}{
		{"200", problemAnswer(200, ""), 1, "OK"},
		{"404", problemAnswer(404, "SUBSCRIPTION_NOT_FOUND"), 1, "REJECT"},
		{"404 no body", func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, 1, "REJECT"},
		{"400 context not found", problemAnswer(400, "RESOURCE_CONTEXT_NOT_FOUND"), 1, "REJECT"},
		{"400 other", problemAnswer(400, "INVALID_MSG_FORMAT"), 1, "FAILURE"},
		{"403", problemAnswer(403, ""), 1, "FAILURE"},
		{"429", problemAnswer(429, ""), 3, "FAILURE"},
		{"503 always", problemAnswer(503, ""), 3, "FAILURE"},
		{"503 then 204", func(n int, w http.ResponseWriter, _ *http.Request) {
			if n == 1 {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(204)
		}, 2, "OK"},
		{"timeout", func(_ int, _ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, 3, "FAILURE"},
		{"redirect to http", func(_ int, w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://127.0.0.1:1/x")
			w.WriteHeader(307)
		}, 1, "FAILURE"},
		{"redirect loop", func(_ int, w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.Path)
			w.WriteHeader(308)
		}, sbi.MaxRedirects + 1, "FAILURE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, a := newNotifyEnv(t, 500)
			e.s.statusNotifyAttemptTimeout = 100 * time.Millisecond
			a.answer = tt.answer
			before := notifyCount(tt.result)
			e.s.startStatusNotify(smStatusNotice{uri: a.uri("d"), supi: "imsi-1", psi: 5, corrID: "c1"})
			e.s.WaitStatusNotifications()
			if got := len(a.seen()); got != tt.attempts {
				t.Fatalf("attempts = %d, want %d", got, tt.attempts)
			}
			if d := notifyCount(tt.result) - before; d != 1 {
				t.Fatalf("%s counter delta = %v", tt.result, d)
			}
			if !e.logs.has(map[string]any{"procedure": smStatusNotifyProcedure, "result": tt.result,
				"correlation_id": "c1"}) {
				t.Fatalf("no %s log: %v", tt.result, e.logs.entries())
			}
		})
	}
}

func TestNotify_RedirectFollowedWithBody(t *testing.T) {
	for _, status := range []int{307, 308} {
		e, a := newNotifyEnv(t, 500)
		a.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
			if n == 1 {
				w.Header().Set("Location", a.uri("target"))
				w.WriteHeader(status)
				return
			}
			w.WriteHeader(204)
		}
		e.s.startStatusNotify(smStatusNotice{uri: a.uri("d"), cause: causeRelDueToReactivation})
		e.s.WaitStatusNotifications()
		got := a.seen()
		if len(got) != 2 || got[1].body != got[0].body || got[1].body == "" ||
			!strings.HasSuffix(got[1].path, "target") || got[1].corrID != got[0].corrID {
			t.Fatalf("%d: posts = %+v", status, got)
		}
	}
}

// A hanging AMF delays neither the release nor the shutdown, and no goroutine stays behind.
func TestNotify_HangingCallbackAndShutdown(t *testing.T) {
	e, a := newNotifyEnv(t, 500)
	e.s.statusNotifyAttemptTimeout = time.Minute
	a.answer = func(_ int, _ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	target, _ := addNotifiable(t, e, a.uri("n1"))
	start := time.Now()
	e.s.releaseOne(context.Background(), context.Background(), target)
	if _, _, ok := e.sessionState("ref-1"); ok || time.Since(start) > 5*time.Second {
		t.Fatal("release waited for the callback")
	}
	eventually(t, 5*time.Second, "POST received", func() bool { return len(a.seen()) == 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e.s.stopStatusNotify(ctx)
	if ctx.Err() != nil {
		t.Fatal("delivery goroutine outlived the shutdown")
	}
	e.s.startStatusNotify(smStatusNotice{uri: a.uri("late")})
	e.s.WaitStatusNotifications()
	if len(a.seen()) != 1 {
		t.Fatal("notification sent after shutdown")
	}
}

func TestNotify_DefaultsAndClientPolicy(t *testing.T) {
	s, err := New(&config.Config{UEIPPool: "10.60.0.0/24"}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.statusNotifyMaxAttempts != 3 || s.statusNotifyAttemptTimeout != 3*time.Second ||
		s.statusNotifyBackoff != 2*time.Second || s.httpClient.CheckRedirect == nil {
		t.Fatal("unexpected notifier defaults")
	}
}
