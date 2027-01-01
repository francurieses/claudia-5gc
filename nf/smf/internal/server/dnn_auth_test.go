package server

// dnn_auth_test.go - DNN authorization of the non-roaming CreateSMContext (SMF-015,
// TS 24.501 §6.4.1.4.1 #27, TS 23.502 §4.3.2.2.1 step 4). Design: docs/procedures/PduSessionEstablishment.md.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/francurieses/claudia-5gc/nf/smf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// fakeUDM stands in for the UDM sm-data endpoint. get1 answers requests carrying a dnn query
// parameter, get2 the slice-only requests; a status of 0 means 200 with the given body.
type fakeUDM struct {
	mu         sync.Mutex
	rawQueries []string
	get1, get2 udmAnswer
}

type udmAnswer struct {
	status int
	body   string
}

func (f *fakeUDM) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.rawQueries = append(f.rawQueries, r.URL.RawQuery)
	a := f.get2
	if r.URL.Query().Has("dnn") {
		a = f.get1
	}
	f.mu.Unlock()
	st := a.status
	if st == 0 {
		st = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	_, _ = io.WriteString(w, a.body)
}

func (f *fakeUDM) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.rawQueries...)
}

// smData builds an sm-data answer with one entry holding the named DNN configurations.
func smData(dnns ...string) string {
	cfgs := map[string]any{}
	for _, d := range dnns {
		cfgs[d] = map[string]any{
			"5gQosProfile": map[string]any{"5qi": 7, "arp": map[string]any{"priorityLevel": 3}},
			"sessionAmbr":  map[string]any{"uplink": "50 Mbps", "downlink": "60 Mbps"},
		}
	}
	b, _ := json.Marshal([]any{map[string]any{"singleNssai": map[string]any{"sst": 1, "sd": "000001"}, "dnnConfigurations": cfgs}})
	return string(b)
}

// newDNNAuthServer builds an SMF with pools internet+ims and a UDM mock when udm != nil.
func newDNNAuthServer(t *testing.T, udm *fakeUDM) *Server {
	t.Helper()
	cfg := &config.Config{
		UEIPPool:  "10.60.0.0/24",
		UPFN3Addr: "192.0.2.10",
		DNNs: []config.DNNConfig{
			{Name: "internet", UEIPPool: "10.60.0.0/24"},
			{Name: "ims", UEIPPool: "10.61.0.0/24"},
		},
	}
	s, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if udm != nil {
		ts := httptest.NewTLSServer(http.HandlerFunc(udm.handler))
		t.Cleanup(ts.Close)
		s.cfg.Peers.UDM = strings.TrimPrefix(ts.URL, "https://")
		s.httpClient = ts.Client()
	}
	return s
}

func allocatedIn(s *Server, dnn string) int {
	p := s.ipPools[dnn]
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.allocated)
}

// sessionCount returns the number of stored sessions, read under sessionMu.
func sessionCount(s *Server) int {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	return len(s.sessions)
}

// sessionsSnapshot returns a copy of the stored sessions, read under sessionMu.
func sessionsSnapshot(s *Server) []*Session {
	s.sessionMu.Lock()
	defer s.sessionMu.Unlock()
	out := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		out = append(out, sess)
	}
	return out
}

// assertNoResources fails when a rejected request left any IP, session or SEID/TEID behind.
func assertNoResources(t *testing.T, s *Server) {
	t.Helper()
	for name := range s.ipPools {
		if n := allocatedIn(s, name); n != 0 {
			t.Errorf("pool %q has %d allocated addresses after a reject", name, n)
		}
	}
	if n := sessionCount(s); n != 0 || s.nextSEID.Load() != 0 || s.nextTEID.Load() != 0 {
		t.Errorf("reject left state: sessions=%d seid=%d teid=%d (no PFCP/SM context expected)",
			n, s.nextSEID.Load(), s.nextTEID.Load())
	}
}

func createDNN(t *testing.T, s *Server, dnn string, psi, pti uint8) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"supi": "imsi-001010000000001", "dnn": dnn, "pduSessionId": float64(psi),
		"n1SmMsg": base64.StdEncoding.EncodeToString(buildEstablishmentRequest(psi, pti)),
		"snssai":  map[string]any{"sst": float64(1), "sd": "000001"},
	})
	r := httptest.NewRequest(http.MethodPost, "/nsmf-pdusession/v1/sm-contexts", bytes.NewReader(body))
	r.Header.Set("X-Correlation-Id", "01TESTCORRELATIONID00000000")
	w := httptest.NewRecorder()
	s.handleCreateSMContext(w, r)
	return w
}

// wantReject asserts a 403 SmContextCreateError with the cause and the 5-octet Reject #27.
func wantReject(t *testing.T, w *httptest.ResponseRecorder, cause string, psi, pti uint8) {
	t.Helper()
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %s", w.Code, w.Body.String())
	}
	var got struct {
		Error struct {
			Status int    `json:"status"`
			Cause  string `json:"cause"`
		} `json:"error"`
		N1 string `json:"n1SmMsg"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Error.Cause != cause || got.Error.Status != 403 {
		t.Errorf("error = %+v, want 403 %s", got.Error, cause)
	}
	n1, _ := base64.StdEncoding.DecodeString(got.N1)
	if want := []byte{0x2E, psi, pti, 0xC3, 0x1B}; !bytes.Equal(n1, want) {
		t.Errorf("n1SmMsg = % X, want % X", n1, want)
	}
}

// TestDNNAuth_UnknownDNNRejectedNoUDM runs without any UDM peer: the configured-DNN check alone rejects.
func TestDNNAuth_UnknownDNNRejectedNoUDM(t *testing.T) {
	s := newDNNAuthServer(t, nil)
	wantReject(t, createDNN(t, s, "corporate", 5, 7), causeDNNNotSupported, 5, 7)
	assertNoResources(t, s)
}

// TestDNNAuth_UnknownDNNDoesNotQueryUDM checks a DNN not configured here never reaches the UDM.
func TestDNNAuth_UnknownDNNDoesNotQueryUDM(t *testing.T) {
	udm := &fakeUDM{get1: udmAnswer{body: smData("internet")}}
	s := newDNNAuthServer(t, udm)
	wantReject(t, createDNN(t, s, "corporate", 5, 7), causeDNNNotSupported, 5, 7)
	if n := len(udm.requests()); n != 0 {
		t.Errorf("UDM got %d requests, want 0 (DNN not configured)", n)
	}
	assertNoResources(t, s)
}

// TestDNNAuth_RejectKeepsExistingSession: a #27 reject must not release the SM context already
// established on the same PSI (the DNN check runs before releaseStaleSessions).
func TestDNNAuth_RejectKeepsExistingSession(t *testing.T) {
	s := newDNNAuthServer(t, nil)
	if w := createDNN(t, s, "internet", 1, 1); w.Code != http.StatusCreated {
		t.Fatalf("first create: status = %d, body %s", w.Code, w.Body.String())
	}
	before := sessionsSnapshot(s)
	if len(before) != 1 {
		t.Fatalf("sessions = %d, want 1", len(before))
	}
	wantReject(t, createDNN(t, s, "corporate", 1, 2), causeDNNNotSupported, 1, 2)
	after := sessionsSnapshot(s)
	if len(after) != 1 || after[0] != before[0] {
		t.Errorf("existing session on PSI 1 was torn down by the rejected request: %d sessions", len(after))
	}
	if allocatedIn(s, "internet") != 1 {
		t.Errorf("internet pool allocations = %d, want 1 (old address kept)", allocatedIn(s, "internet"))
	}
}

func TestDNNAuth_UnsubscribedDNN(t *testing.T) {
	tests := []struct {
		name string
		g1   udmAnswer
		g2   udmAnswer
	}{
		{"entries without the DNN", udmAnswer{body: smData("internet")}, udmAnswer{body: smData("internet")}},
		{"404 then 404", udmAnswer{status: 404}, udmAnswer{status: 404}},
		{"404 then empty list", udmAnswer{status: 404}, udmAnswer{body: "[]"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			udm := &fakeUDM{get1: tc.g1, get2: tc.g2}
			s := newDNNAuthServer(t, udm)
			wantReject(t, createDNN(t, s, "ims", 6, 3), causeDNNDenied, 6, 3)
			if n := len(udm.requests()); n != 2 {
				t.Errorf("UDM requests = %d, want 2 (dnn query, then slice-only)", n)
			}
			assertNoResources(t, s)
		})
	}
}

func TestDNNAuth_WildcardAcceptsConfiguredDNN(t *testing.T) {
	udm := &fakeUDM{get1: udmAnswer{status: 404}, get2: udmAnswer{body: smData("*")}}
	s := newDNNAuthServer(t, udm)
	w := createDNN(t, s, "ims", 5, 1)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	if allocatedIn(s, "ims") != 1 || allocatedIn(s, "internet") != 0 {
		t.Errorf("ims=%d internet=%d allocated, want 1/0", allocatedIn(s, "ims"), allocatedIn(s, "internet"))
	}
	sessions := sessionsSnapshot(s)
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	for _, sess := range sessions {
		if sess.FiveQI != 7 {
			t.Errorf("session 5QI = %d, want 7 from the wildcard entry", sess.FiveQI)
		}
	}
}

func TestDNNAuth_WildcardDoesNotAcceptUnconfiguredDNN(t *testing.T) {
	udm := &fakeUDM{get1: udmAnswer{status: 404}, get2: udmAnswer{body: smData("*")}}
	s := newDNNAuthServer(t, udm)
	wantReject(t, createDNN(t, s, "unknown.example", 5, 9), causeDNNNotSupported, 5, 9)
	assertNoResources(t, s)
}

func TestDNNAuth_UDMFailureFailsOpen(t *testing.T) {
	tests := []struct {
		name string
		a    udmAnswer
	}{
		{"500", udmAnswer{status: 500}},
		{"503", udmAnswer{status: 503}},
		{"403", udmAnswer{status: 403}},
		{"undecodable body", udmAnswer{body: "{not json"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newDNNAuthServer(t, &fakeUDM{get1: tc.a, get2: tc.a})
			failures := metrics.ProcedureTotal.WithLabelValues("SMF", "SmDataFetch", "FAILURE")
			before := testutil.ToFloat64(failures)
			if w := createDNN(t, s, "internet", 5, 1); w.Code != http.StatusCreated {
				t.Fatalf("status = %d, want 201 (fail-open); body %s", w.Code, w.Body.String())
			}
			if allocatedIn(s, "internet") != 1 {
				t.Errorf("internet pool has %d allocations, want 1", allocatedIn(s, "internet"))
			}
			if got := testutil.ToFloat64(failures) - before; got != 1 {
				t.Errorf("SmDataFetch FAILURE counter delta = %v, want 1", got)
			}
		})
	}
}

// TestDNNAuth_UDMTimeoutFailsOpen: a UDM that never answers is bounded by smDataTimeout and fails open.
func TestDNNAuth_UDMTimeoutFailsOpen(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(func() { close(release); ts.Close() })
	s := newDNNAuthServer(t, nil)
	s.cfg.Peers.UDM = strings.TrimPrefix(ts.URL, "https://")
	s.httpClient = ts.Client()
	failures := metrics.ProcedureTotal.WithLabelValues("SMF", "SmDataFetch", "FAILURE")
	before := testutil.ToFloat64(failures)
	start := time.Now()
	if w := createDNN(t, s, "internet", 5, 1); w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (fail-open); body %s", w.Code, w.Body.String())
	}
	if d := time.Since(start); d > 2*smDataTimeout+smDataTimeout {
		t.Errorf("establishment took %v, want bounded by ~%v", d, smDataTimeout)
	}
	if got := testutil.ToFloat64(failures) - before; got != 1 {
		t.Errorf("SmDataFetch FAILURE counter delta = %v, want 1", got)
	}
}

func TestDNNAuth_NoUDMSkipsSubscriptionCheck(t *testing.T) {
	s := newDNNAuthServer(t, nil)
	if w := createDNN(t, s, "ims", 5, 1); w.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
}

func TestDNNAuth_CaseAndOperatorIdentifier(t *testing.T) {
	for _, dnn := range []string{"Internet", "INTERNET", "internet.mnc001.mcc001.gprs", "Internet.MNC001.MCC001.GPRS"} {
		t.Run(dnn, func(t *testing.T) {
			udm := &fakeUDM{get1: udmAnswer{body: smData("internet")}}
			s := newDNNAuthServer(t, udm)
			w := createDNN(t, s, dnn, 5, 1)
			if w.Code != http.StatusCreated {
				t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
			}
			if allocatedIn(s, "internet") != 1 {
				t.Errorf("internet pool has %d allocations, want 1", allocatedIn(s, "internet"))
			}
			sessions := sessionsSnapshot(s)
			if len(sessions) != 1 {
				t.Fatalf("sessions = %d, want 1", len(sessions))
			}
			for _, sess := range sessions {
				if sess.DNN != dnn {
					t.Errorf("Session.DNN = %q, want the UE-supplied %q", sess.DNN, dnn)
				}
			}
		})
	}
}

// TestDNNAuth_ExactEntryBeatsWildcard checks the precedence exact DNN > Wildcard DNN.
func TestDNNAuth_ExactEntryBeatsWildcard(t *testing.T) {
	entries := []hrSubscribedEntry{
		{DNNConfigurations: map[string]smDNNConfig{"*": {}}},
		{DNNConfigurations: map[string]smDNNConfig{"IMS": {}}},
	}
	if _, exact, _ := matchDNNConfig(entries, "ims"); !exact {
		t.Error("exact (case-insensitive) match must win over the wildcard")
	}
	if _, exact, wc := matchDNNConfig(entries[:1], "ims"); exact || !wc {
		t.Errorf("wildcard-only: exact=%v wildcard=%v", exact, wc)
	}
}

// TestDNNAuth_AcceptedSessionGET1Unchanged is the D10 guard: for an accepted session the first UDM
// request is byte-identical to the pre-SMF-015 URL and no second request is made.
func TestDNNAuth_AcceptedSessionGET1Unchanged(t *testing.T) {
	udm := &fakeUDM{get1: udmAnswer{body: smData("internet")}}
	s := newDNNAuthServer(t, udm)
	if w := createDNN(t, s, "internet", 5, 1); w.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	sn, _ := json.Marshal(map[string]any{"sst": 1, "sd": "000001"})
	want := "dnn=internet&single-nssai=" + url.QueryEscape(string(sn))
	got := udm.requests()
	if len(got) != 1 || got[0] != want {
		t.Errorf("UDM queries = %q, want exactly [%q]", got, want)
	}
}

// TestDNNAuth_AcceptedN1AcceptUnchanged pins that the 201 body of an accepted rel17 session does not
// depend on the DNN authorization: with an exact, QoS-less subscription the bytes equal the golden.
func TestDNNAuth_AcceptedN1AcceptUnchanged(t *testing.T) {
	udm := &fakeUDM{get1: udmAnswer{body: `[{"singleNssai":{"sst":1,"sd":"000001"},"dnnConfigurations":{"internet":{}}}]`}}
	s := newGoldenServer(t, func(s *Server) {
		ts := httptest.NewTLSServer(http.HandlerFunc(udm.handler))
		t.Cleanup(ts.Close)
		s.cfg.Peers.UDM = strings.TrimPrefix(ts.URL, "https://")
		s.httpClient = ts.Client()
	})
	w := postCreateSMContext(t, s, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	got := uuidRE.ReplaceAllString(w.Body.String(), goldenSMContextRef)
	if want := string(readGolden(t, "golden_create_sm_context_201.json")); got != want {
		t.Fatalf("201 body changed\n got: %q\nwant: %q", got, want)
	}
}
