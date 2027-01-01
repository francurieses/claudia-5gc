//go:build functional

package server

// pdu_session_establishment_dnn_functional_test.go - godog runner for
// ../../tests/features/pdu_session_establishment_dnn.feature (SMF-015).
//
// Run with: go test -tags=functional ./nf/smf/...  (make -C nf/smf test-functional)
//
// The SMF is built with New() and driven through handleCreateSMContext. UDM and PCF are in-process
// TLS mocks; the UPF is a loopback UDP socket that answers PFCP Session Establishment Requests.
// Ref: TS 24.501 §6.4.1.4.1 (#27), TS 23.502 §4.3.2.2.1, TS 29.503 §6.1.3.8.1, TS 29.502 §6.1.6.2.4.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"
	pfcpie "github.com/wmnsk/go-pfcp/ie"
	pfcpmsg "github.com/wmnsk/go-pfcp/message"

	"github.com/francurieses/claudia-5gc/nf/smf/internal/config"
)

// dnnLogBuf captures SMF log records (JSON) for the WARN assertion.
type dnnLogBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *dnnLogBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *dnnLogBuf) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Split(strings.TrimSpace(l.b.String()), "\n")
}

type dnnWorld struct {
	srv *Server
	log *dnnLogBuf

	// UDM mock
	udmMu     sync.Mutex
	udmQuery  []string
	udmStatus int    // 0 = 200 with udmBody
	udmBody   string // JSON array of SessionManagementSubscriptionData entries
	udmTS     *httptest.Server

	// PCF mock
	pcfMu    sync.Mutex
	pcfCalls int
	pcfTS    *httptest.Server

	// fake UPF
	upfConn *net.UDPConn
	upfMu   sync.Mutex
	upfEst  int

	sst  int
	sd   string
	resp *httptest.ResponseRecorder
	sess *Session
}

func (w *dnnWorld) close() {
	if w.udmTS != nil {
		w.udmTS.Close()
	}
	if w.pcfTS != nil {
		w.pcfTS.Close()
	}
	if w.upfConn != nil {
		w.upfConn.Close()
	}
}

func (w *dnnWorld) poolsForDNNs(a, b string) error {
	w.log = &dnnLogBuf{}
	cfg := &config.Config{
		UEIPPool:  "10.60.0.0/24",
		UPFN3Addr: "192.0.2.10",
		DNNs: []config.DNNConfig{
			{Name: a, UEIPPool: "10.60.0.0/24"},
			{Name: b, UEIPPool: "10.61.0.0/24"},
		},
	}
	s, err := New(cfg, slog.New(slog.NewJSONHandler(w.log, nil)), nil)
	if err != nil {
		return fmt.Errorf("new SMF: %w", err)
	}
	w.srv = s
	return nil
}

func (w *dnnWorld) fakeUPF() error {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return fmt.Errorf("listen fake UPF: %w", err)
	}
	w.upfConn = conn
	w.srv.cfg.Peers.UPF = conn.LocalAddr().String()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg, err := pfcpmsg.Parse(buf[:n])
			if err != nil {
				continue
			}
			m, ok := msg.(*pfcpmsg.SessionEstablishmentRequest)
			if !ok {
				continue
			}
			w.upfMu.Lock()
			w.upfEst++
			w.upfMu.Unlock()
			rsp := pfcpmsg.NewSessionEstablishmentResponse(0, 0, 1, m.Sequence(), 0,
				pfcpie.NewCause(pfcpie.CauseRequestAccepted), pfcpie.NewNodeID("", "", "upf"))
			b, err := rsp.Marshal()
			if err == nil {
				_, _ = conn.WriteToUDP(b, raddr)
			}
		}
	}()
	return nil
}

func (w *dnnWorld) fakePCF() error {
	w.pcfTS = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method == http.MethodPost && r.URL.Path == smPoliciesPath {
			w.pcfMu.Lock()
			w.pcfCalls++
			w.pcfMu.Unlock()
			rw.Header().Set("Location", "https://pcf"+smPoliciesPath+"/pol-1")
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(rw, `{}`)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	}))
	w.srv.cfg.Peers.PCF = strings.TrimPrefix(w.pcfTS.URL, "https://")
	w.srv.httpClient = w.pcfTS.Client() // httptest TLS servers share one certificate
	return nil
}

func (w *dnnWorld) fakeUDM(supi string) error {
	w.udmTS = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.udmMu.Lock()
		w.udmQuery = append(w.udmQuery, r.URL.RawQuery)
		st, body := w.udmStatus, w.udmBody
		w.udmMu.Unlock()
		if !strings.Contains(r.URL.Path, "/nudm-sdm/v2/"+supi+"/sm-data") {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		if st == 0 {
			st = http.StatusOK
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(st)
		_, _ = io.WriteString(rw, body)
	}))
	w.srv.cfg.Peers.UDM = strings.TrimPrefix(w.udmTS.URL, "https://")
	return nil
}

func (w *dnnWorld) requestsSlice(sst int, sd string) error {
	w.sst, w.sd = sst, sd
	return nil
}

// setSubscribed makes the UDM serve one entry for the requested slice with the given DNN keys.
func (w *dnnWorld) setSubscribed(dnns ...string) {
	cfgs := map[string]any{}
	for _, d := range dnns {
		cfgs[d] = map[string]any{}
	}
	b, _ := json.Marshal([]any{map[string]any{
		"singleNssai":       map[string]any{"sst": w.sst, "sd": w.sd},
		"dnnConfigurations": cfgs,
	}})
	w.udmMu.Lock()
	w.udmStatus, w.udmBody = 0, string(b)
	w.udmMu.Unlock()
}

func (w *dnnWorld) subscribesDNN(sst int, sd, dnn string) error {
	if sst != w.sst || sd != w.sd {
		return fmt.Errorf("step slice %d/%s differs from requested %d/%s", sst, sd, w.sst, w.sd)
	}
	w.setSubscribed(dnn)
	return nil
}

func (w *dnnWorld) subscribesDNNOnly(sst int, sd, dnn string) error {
	return w.subscribesDNN(sst, sd, dnn)
}

func (w *dnnWorld) subscribesWildcard(sst int, sd string) error {
	return w.subscribesDNN(sst, sd, "*")
}

func (w *dnnWorld) udmAnswers(code int, _ string) error {
	w.udmMu.Lock()
	w.udmStatus, w.udmBody = code, ""
	w.udmMu.Unlock()
	return nil
}

func (w *dnnWorld) sendCreate(supi string, psi, pti int, dnn string) error {
	body, _ := json.Marshal(map[string]any{
		"supi": supi, "dnn": dnn, "pduSessionId": float64(psi),
		"n1SmMsg": base64.StdEncoding.EncodeToString(buildEstablishmentRequest(uint8(psi), uint8(pti))),
		"snssai":  map[string]any{"sst": float64(w.sst), "sd": w.sd},
	})
	r := httptest.NewRequest(http.MethodPost, "/nsmf-pdusession/v1/sm-contexts", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Correlation-Id", "01TESTCORRELATIONID00000000")
	w.resp = httptest.NewRecorder()
	w.srv.handleCreateSMContext(w.resp, r)
	w.srv.sessionMu.Lock()
	for _, s := range w.srv.sessions {
		w.sess = s
	}
	w.srv.sessionMu.Unlock()
	return nil
}

func (w *dnnWorld) status(want int) error {
	if w.resp == nil {
		return fmt.Errorf("no response recorded")
	}
	if w.resp.Code != want {
		return fmt.Errorf("HTTP status = %d, want %d; body %s", w.resp.Code, want, w.resp.Body.String())
	}
	return nil
}

func (w *dnnWorld) createErrorCause(want string) error {
	var got struct {
		Error struct {
			Status int    `json:"status"`
			Cause  string `json:"cause"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.resp.Body.Bytes(), &got); err != nil {
		return fmt.Errorf("decode SmContextCreateError: %w; body %s", err, w.resp.Body.String())
	}
	if got.Error.Cause != want || got.Error.Status != 403 {
		return fmt.Errorf("error = {status %d cause %q}, want {403 %q}", got.Error.Status, got.Error.Cause, want)
	}
	return nil
}

func (w *dnnWorld) n1Is(hexStr string) error {
	var got struct {
		N1 string `json:"n1SmMsg"`
	}
	if err := json.Unmarshal(w.resp.Body.Bytes(), &got); err != nil {
		return fmt.Errorf("decode body: %w", err)
	}
	n1, err := base64.StdEncoding.DecodeString(got.N1)
	if err != nil {
		return fmt.Errorf("n1SmMsg is not base64: %w", err)
	}
	var want []byte
	for _, f := range strings.Fields(hexStr) {
		v, err := strconv.ParseUint(f, 16, 8)
		if err != nil {
			return fmt.Errorf("bad hex octet %q: %w", f, err)
		}
		want = append(want, byte(v))
	}
	if !bytes.Equal(n1, want) {
		return fmt.Errorf("n1SmMsg = % X, want % X", n1, want)
	}
	return nil
}

func (w *dnnWorld) poolOf(name string) (*net.IPNet, error) {
	for _, d := range w.srv.cfg.DNNs {
		if d.Name == name {
			_, n, err := net.ParseCIDR(d.UEIPPool)
			return n, err
		}
	}
	return nil, fmt.Errorf("no configured pool %q", name)
}

func (w *dnnWorld) ueIPInPool(name string) error {
	if w.sess == nil || len(w.sess.UEIP) == 0 {
		return fmt.Errorf("no session with a UE IPv4 address stored")
	}
	n, err := w.poolOf(name)
	if err != nil {
		return err
	}
	if !n.Contains(w.sess.UEIP) {
		return fmt.Errorf("UE IPv4 %s is not in the %q pool %s", w.sess.UEIP, name, n)
	}
	return nil
}

func (w *dnnWorld) allocated(name string) int {
	p := w.srv.ipPools[name]
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.allocated)
}

func (w *dnnWorld) poolHas(name string, want int) error {
	if got := w.allocated(name); got != want {
		return fmt.Errorf("pool %q has %d allocated addresses, want %d", name, got, want)
	}
	return nil
}

func (w *dnnWorld) everyPoolHas(want int) error {
	for name := range w.srv.ipPools {
		if err := w.poolHas(name, want); err != nil {
			return err
		}
	}
	w.srv.sessionMu.Lock()
	n := len(w.srv.sessions)
	w.srv.sessionMu.Unlock()
	if want == 0 && n != 0 {
		return fmt.Errorf("%d SM contexts stored after a reject, want 0", n)
	}
	return nil
}

func (w *dnnWorld) upfCount() int {
	w.upfMu.Lock()
	defer w.upfMu.Unlock()
	return w.upfEst
}

// upfReceived polls (PFCP establishment is sent from a goroutine). For want 0 it observes a
// grace window to prove nothing arrives late.
func (w *dnnWorld) upfReceived(want int) error {
	deadline := time.Now().Add(2 * time.Second)
	if want == 0 {
		deadline = time.Now().Add(300 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		n := w.upfCount()
		if want > 0 && n >= want {
			break
		}
		if want == 0 && n != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := w.upfCount(); got != want {
		return fmt.Errorf("fake UPF received %d PFCP Session Establishment Requests, want %d", got, want)
	}
	return nil
}

func (w *dnnWorld) pcfReceived(want int) error {
	w.pcfMu.Lock()
	defer w.pcfMu.Unlock()
	if w.pcfCalls != want {
		return fmt.Errorf("fake PCF received %d SM policy create requests, want %d", w.pcfCalls, want)
	}
	return nil
}

func (w *dnnWorld) udmReceivedCount(want int) error {
	w.udmMu.Lock()
	defer w.udmMu.Unlock()
	if len(w.udmQuery) != want {
		return fmt.Errorf("UDM received %d sm-data requests %q, want %d", len(w.udmQuery), w.udmQuery, want)
	}
	return nil
}

func (w *dnnWorld) udmReceivedQuery(param string) error {
	k, v, _ := strings.Cut(param, "=")
	w.udmMu.Lock()
	defer w.udmMu.Unlock()
	for _, q := range w.udmQuery {
		vals, err := url.ParseQuery(q)
		if err == nil && vals.Get(k) == v {
			return nil
		}
	}
	return fmt.Errorf("no UDM sm-data request carried %q; queries %q", param, w.udmQuery)
}

func (w *dnnWorld) operatorDefaultQoS() error {
	if w.sess == nil {
		return fmt.Errorf("no session stored")
	}
	s := w.sess
	if s.FiveQI != 9 || s.AMBRULMbps != 100 || s.AMBRDLMbps != 100 || s.QoSSource != QoSSourceOperatorDefault {
		return fmt.Errorf("session QoS = 5QI %d AMBR %d/%d Mbps source %q, want operator default 5QI 9 AMBR 100/100 source %s",
			s.FiveQI, s.AMBRULMbps, s.AMBRDLMbps, s.QoSSource, QoSSourceOperatorDefault)
	}
	return nil
}

func (w *dnnWorld) logsWarnSMData() error {
	for _, l := range w.log.lines() {
		var rec map[string]any
		if json.Unmarshal([]byte(l), &rec) != nil {
			continue
		}
		msg, _ := rec["msg"].(string)
		if rec["level"] == "WARN" && strings.Contains(msg, "sm-data lookup failed") {
			return nil
		}
	}
	return fmt.Errorf("no WARN record for the sm-data lookup failure in the SMF log")
}

func InitializeDNNScenario(ctx *godog.ScenarioContext) {
	w := &dnnWorld{}
	ctx.After(func(c context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		w.close()
		return c, nil
	})
	ctx.Step(`^an SMF with IP pools for DNNs "([^"]*)" and "([^"]*)"$`, w.poolsForDNNs)
	ctx.Step(`^a fake UPF PFCP peer listening on a loopback UDP socket$`, w.fakeUPF)
	ctx.Step(`^a fake PCF recording SM policy create requests$`, w.fakePCF)
	ctx.Step(`^a fake UDM serving sm-data for "([^"]*)"$`, w.fakeUDM)
	ctx.Step(`^the UE requests S-NSSAI SST (\d+) SD "([^"]*)"$`, w.requestsSlice)
	ctx.Step(`^the UDM sm-data for S-NSSAI SST (\d+) SD "([^"]*)" subscribes DNN "([^"]*)" only$`, w.subscribesDNNOnly)
	ctx.Step(`^the UDM sm-data for S-NSSAI SST (\d+) SD "([^"]*)" subscribes DNN "([^"]*)"$`, w.subscribesDNN)
	ctx.Step(`^the UDM sm-data for S-NSSAI SST (\d+) SD "([^"]*)" subscribes only the Wildcard DNN "\*"$`, w.subscribesWildcard)
	ctx.Step(`^the UDM answers (\d+) ([A-Za-z ]+) to every sm-data request$`, w.udmAnswers)
	ctx.Step(`^the AMF sends CreateSMContext for "([^"]*)" PSI (\d+) PTI (\d+) with DNN "([^"]*)"$`, w.sendCreate)
	ctx.Step(`^the SMF responds with HTTP status (\d+)$`, w.status)
	ctx.Step(`^the UE IPv4 address belongs to the "([^"]*)" pool$`, w.ueIPInPool)
	ctx.Step(`^the "([^"]*)" pool has (\d+) allocated address$`, w.poolHas)
	ctx.Step(`^the fake UPF received (\d+) PFCP Session Establishment Requests?$`, w.upfReceived)
	ctx.Step(`^the fake PCF received (\d+) SM policy create requests?$`, w.pcfReceived)
	ctx.Step(`^the UDM received a sm-data request with query parameter "([^"]*)"$`, w.udmReceivedQuery)
	ctx.Step(`^the SmContextCreateError cause is "([^"]*)"$`, w.createErrorCause)
	ctx.Step(`^the n1SmMsg is the PDU SESSION ESTABLISHMENT REJECT bytes "([^"]*)"$`, w.n1Is)
	ctx.Step(`^the UDM received (\d+) sm-data requests$`, w.udmReceivedCount)
	ctx.Step(`^every IP pool has (\d+) allocated addresses$`, w.everyPoolHas)
	ctx.Step(`^the session QoS is the operator default 5QI and Session-AMBR$`, w.operatorDefaultQoS)
	ctx.Step(`^the SMF logs a WARN for the sm-data lookup failure$`, w.logsWarnSMData)
}

func TestPduSessionEstablishmentDNNFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeDNNScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/pdu_session_establishment_dnn.feature"},
			TestingT: t,
			Strict:   true,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
