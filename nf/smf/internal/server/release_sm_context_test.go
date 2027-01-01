package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

// releaseVia sends a request through the routed handler, so route registration is covered too.
func releaseVia(s *Server, method, path, contentType string, body []byte) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	s.httpSrv.Handler.ServeHTTP(w, r)
	return w
}

func releasePath(ref string) string { return "/nsmf-pdusession/v1/sm-contexts/" + ref + "/release" }

func (f *vsmfFixture) hasContext(ref string) bool {
	f.s.sessionMu.Lock()
	defer f.s.sessionMu.Unlock()
	return f.s.sessions[ref] != nil
}

// nonRoaming turns the established V-SMF context into a non-roaming one.
func (f *vsmfFixture) nonRoaming(ref string) {
	f.s.sessionMu.Lock()
	defer f.s.sessionMu.Unlock()
	f.s.sessions[ref].HR = nil
}

// testWait bounds every event wait, so a missing event fails the test instead of hanging it.
const testWait = 5 * time.Second

// withPolicy gives the context an SM policy association and returns the count of PCF deletes.
func (f *vsmfFixture) withPolicy(t *testing.T, ref string) *atomic.Int32 {
	t.Helper()
	deletes := &atomic.Int32{}
	pcf := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/npcf-smpolicycontrol/v1/sm-policies/pol-1/delete" {
			deletes.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(pcf.Close)
	f.s.sessionMu.Lock()
	defer f.s.sessionMu.Unlock()
	f.s.cfg.Peers.PCF = strings.TrimPrefix(pcf.URL, "https://")
	f.s.sessions[ref].SmPolicyID = "pol-1"
	return deletes
}

// assertOneRelease waits for the asynchronous PFCP deletion, then checks one deletion and one PCF delete.
func (f *vsmfFixture) assertOneRelease(t *testing.T, pcfDeletes *atomic.Int32) {
	t.Helper()
	select {
	case <-f.upf.deleted:
	case <-time.After(testWait):
		t.Fatal("no PFCP Session Deletion")
	}
	if _, _, dels := f.upf.counts(); dels != 1 {
		t.Errorf("PFCP deletions = %d, want 1", dels)
	}
	if got := pcfDeletes.Load(); got != 1 {
		t.Errorf("PCF policy deletes = %d, want 1", got)
	}
}

// hookHandler runs hook when the message msg is logged.
type hookHandler struct {
	slog.Handler
	msg  string
	hook func()
}

func (h hookHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.hook()
	}
	return h.Handler.Handle(ctx, r)
}

func (h hookHandler) WithAttrs(a []slog.Attr) slog.Handler {
	h.Handler = h.Handler.WithAttrs(a)
	return h
}

const msgN2NotProcessed = "N2 SM information received, not processed"

// A local release that wins between the POST lookup and the POST release still gives 204.
func TestReleaseSMContext_ConcurrentLocalRelease(t *testing.T) {
	f, ref, _ := newUEReleaseVSMF(t)
	f.nonRoaming(ref)
	pcfDeletes := f.withPolicy(t, ref)
	f.s.sessionMu.Lock()
	sess := f.s.sessions[ref]
	f.s.sessionMu.Unlock()
	won := false
	f.s.logger = slog.New(hookHandler{Handler: f.s.logger.Handler(), msg: msgN2NotProcessed, hook: func() {
		won = f.s.releaseSessionLocal(context.Background(), ref, sess, true)
	}})
	w := releaseVia(f.s, http.MethodPost, releasePath(ref), "application/json", []byte(`{"n2SmInfoType":"SECONDARY_RAT_USAGE"}`))
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	if !won {
		t.Fatal("the local release did not run first")
	}
	f.assertOneRelease(t, pcfDeletes)
}

// logLine decodes one JSON log line and fails on a repeated top-level key.
func logLine(t *testing.T, line string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	if _, err := dec.Token(); err != nil {
		t.Fatalf("log line %q: %v", line, err)
	}
	out := map[string]any{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		key, _ := k.(string)
		if _, dup := out[key]; dup {
			t.Errorf("JSON key %q repeated in %s", key, line)
		}
		out[key] = v
	}
	return out
}

func TestReleaseSMContext_LogFields(t *testing.T) {
	f, ref, _ := newUEReleaseVSMF(t)
	w := releaseVia(f.s, http.MethodPost, releasePath(ref), "application/json",
		[]byte(`{"cause":"REL_DUE_TO_HO","vsmfReleaseOnly":true,"n2SmInfoType":"SECONDARY_RAT_USAGE"}`))
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	lines := map[any]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(f.logs.String()), "\n") {
		if m := logLine(t, line); m["http_route"] != nil {
			lines[m["msg"]] = m
		}
	}
	for _, msg := range []string{msgN2NotProcessed, "Nsmf_PDUSession_ReleaseSMContext: SM context released"} {
		m := lines[msg]
		if m == nil {
			t.Fatalf("no %q line", msg)
		}
		if m["http_route"] != releaseRoutePOST || m["vsmf_release_only"] != true || m["cause"] != "REL_DUE_TO_HO" {
			t.Errorf("%q: http_route=%v vsmf_release_only=%v cause=%v", msg, m["http_route"], m["vsmf_release_only"], m["cause"])
		}
	}
	if got := lines[msgN2NotProcessed]["n2_sm_info_type"]; got != "SECONDARY_RAT_USAGE" {
		t.Errorf("n2_sm_info_type = %v", got)
	}
}

func TestReleaseSMContext(t *testing.T) {
	mpCT, mpBody, err := sbi.EncodeRelated("b1", []sbi.RelatedPart{
		{ContentType: "application/json", ContentID: "jsonData", Body: []byte(`{"n2SmInfo":{"contentId":"n2"},"n2SmInfoType":"SECONDARY_RAT_USAGE"}`)},
		{ContentType: "application/vnd.3gpp.ngap", ContentID: "n2", Body: []byte{1, 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, noJSON, _ := sbi.EncodeRelated("b1", []sbi.RelatedPart{{ContentType: "application/vnd.3gpp.ngap", ContentID: "n2", Body: []byte{1}}})
	const js = "application/json"

	tests := []struct {
		name        string
		contentType string
		body        []byte
		unknownRef  bool
		status      int
		cause       string
	}{
		{name: "no body", status: 204},
		{name: "empty object", contentType: js, body: []byte(`{}`), status: 204},
		{name: "cause", contentType: js, body: []byte(`{"cause":"PDU_SESSION_STATUS_MISMATCH"}`), status: 204},
		{name: "unknown cause", contentType: js, body: []byte(`{"cause":"REL_DUE_TO_FUTURE_REASON"}`), status: 204},
		{name: "ignored attributes", contentType: js, body: []byte(`{"vsmfReleaseOnly":true,"ismfReleaseOnly":true,"ueTimeZone":"+01:00","futureAttribute":1}`), status: 204},
		{name: "multipart", contentType: mpCT, body: mpBody, status: 204},
		{name: "unknown ref", contentType: js, body: []byte(`{}`), unknownRef: true, status: 404, cause: "CONTEXT_NOT_FOUND"},
		{name: "truncated JSON", contentType: js, body: []byte(`{"cause":`), status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "truncated JSON, unknown ref", contentType: js, body: []byte(`{"cause":`), unknownRef: true, status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "not an object", contentType: js, body: []byte(`null`), status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "cause wrong type", contentType: js, body: []byte(`{"cause":42}`), status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "flag wrong type", contentType: js, body: []byte(`{"vsmfReleaseOnly":"yes"}`), status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "multipart without JSON", contentType: mpCT, body: noJSON, status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "multipart cut in a part", contentType: mpCT, body: mpBody[:40], status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "multipart without close", contentType: mpCT, body: mpBody[:len(mpBody)-8], status: 400, cause: "INVALID_MSG_FORMAT"},
		{name: "text/plain", contentType: "text/plain", body: []byte(`{}`), status: 415},
		{name: "no content type", body: []byte(`{}`), status: 415},
		{name: "too large", contentType: js, body: bytes.Repeat([]byte(" "), maxReleaseBody+1), status: 413, cause: "MAX_JSON_SIZE_EXCEEDED"},
		{name: "too large multipart", contentType: mpCT, body: bytes.Repeat([]byte(" "), maxReleaseBody+1), status: 413},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, ref, _ := newUEReleaseVSMF(t)
			f.nonRoaming(ref)
			pcfDeletes := f.withPolicy(t, ref)
			result := "REJECT"
			if tc.status == 204 {
				result = "OK"
			}
			counter := metrics.ProcedureTotal.WithLabelValues("SMF", releaseProcedure, result)
			before := testutil.ToFloat64(counter)
			target := ref
			if tc.unknownRef {
				target = "does-not-exist"
			}
			w := releaseVia(f.s, http.MethodPost, releasePath(target), tc.contentType, tc.body)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if d := testutil.ToFloat64(counter) - before; d != 1 {
				t.Errorf("%s counter delta = %v, want 1", result, d)
			}
			if kept := f.hasContext(ref); kept != (tc.status != 204) {
				t.Errorf("context kept = %v", kept)
			}
			if tc.status == 204 {
				if w.Body.Len() != 0 {
					t.Errorf("body = %q", w.Body.String())
				}
				f.assertOneRelease(t, pcfDeletes)
				return
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
				t.Errorf("Content-Type = %q", ct)
			}
			var pd map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &pd); err != nil {
				t.Fatal(err)
			}
			got, present := pd["cause"]
			if tc.cause == "" && present || tc.cause != "" && got != tc.cause {
				t.Errorf("cause = %v, want %q", got, tc.cause)
			}
			if _, _, dels := f.upf.counts(); dels != 0 {
				t.Errorf("PFCP deletions = %d", dels)
			}
			if got := pcfDeletes.Load(); got != 0 {
				t.Errorf("PCF policy deletes = %d", got)
			}
		})
	}
}

func TestReleaseSMContext_HomeRouted(t *testing.T) {
	tests := []struct {
		name string
		body string
		n16  int
	}{
		{"vsmfReleaseOnly true", `{"vsmfReleaseOnly":true}`, 0},
		{"absent", `{}`, 1},
		{"false", `{"vsmfReleaseOnly":false}`, 1},
		{"ismfReleaseOnly ignored", `{"ismfReleaseOnly":true}`, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, ref, _ := newUEReleaseVSMF(t)
			_, mods, _ := f.upf.counts()
			w := releaseVia(f.s, http.MethodPost, releasePath(ref), "application/json", []byte(tc.body))
			if w.Code != http.StatusNoContent {
				t.Fatalf("status = %d: %s", w.Code, w.Body.String())
			}
			_, modsAfter, dels := f.upf.counts()
			if got := f.sepp2xxPaths("/release"); got != tc.n16 {
				t.Errorf("N16 Release = %d, want %d", got, tc.n16)
			}
			if modsAfter != mods+1 || dels != 1 {
				t.Errorf("UL DROP = %d, deletions = %d; want 1 and 1", modsAfter-mods, dels)
			}
			if f.hasContext(ref) {
				t.Error("context kept")
			}
		})
	}
}

// vsmfReleaseOnly must also hold when the cleanup is deferred to a running UE-initiated release.
func TestReleaseSMContext_VsmfOnlyDeferred(t *testing.T) {
	f, ref, p := newUEReleaseVSMF(t)
	p.set(func() { p.modifyStatus = 503 }) // the deferred cleanup would owe an N16 Release
	p.block, p.blocked = make(chan struct{}), make(chan struct{}, 1)
	unblock := sync.OnceFunc(func() { close(p.block) })
	t.Cleanup(unblock) // a failed test must not leave the mock hanging
	seen := make(chan struct{})
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		defer close(seen)
		first <- f.updateSMContext(ref, releaseBody(releaseRequestN1(testPSI, 4)))
	}()
	// The release is claimed before any leg runs, so it is claimed once the N16 Update arrives.
	select {
	case <-p.blocked:
	case <-seen:
		t.Fatal("UE release finished before the unblock")
	case <-time.After(testWait):
		t.Fatal("N16 Update never arrived")
	}
	w := releaseVia(f.s, http.MethodPost, releasePath(ref), "application/json", []byte(`{"vsmfReleaseOnly":true}`))
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d", w.Code)
	}
	unblock()
	<-first
	f.s.WaitHRCleanup()
	if got := f.sepp2xxPaths("/release"); got != 0 {
		t.Errorf("N16 Release = %d, want 0", got)
	}
	if _, _, dels := f.upf.counts(); dels != 1 {
		t.Errorf("deletions = %d, want 1", dels)
	}
}

func TestReleaseSMContext_DeleteAlias(t *testing.T) {
	f, ref, _ := newUEReleaseVSMF(t)
	counter := metrics.ProcedureTotal.WithLabelValues("SMF", releaseProcedure, "OK")
	before := testutil.ToFloat64(counter)
	for _, target := range []string{ref, "does-not-exist"} {
		w := releaseVia(f.s, http.MethodDelete, strings.TrimSuffix(releasePath(target), "/release"), "text/plain", []byte("ignored"))
		if w.Code != http.StatusNoContent {
			t.Errorf("DELETE %s = %d", target, w.Code)
		}
	}
	if f.hasContext(ref) {
		t.Error("context kept")
	}
	if d := testutil.ToFloat64(counter) - before; d != 2 {
		t.Errorf("OK counter delta = %v, want 2", d)
	}
}
