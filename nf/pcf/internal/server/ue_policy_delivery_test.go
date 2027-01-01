package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"context"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/nrf"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	tSUPI  = "imsi-001010000000001"
	tAMFID = "amf-1"
	tShort = 150 * time.Millisecond
	tLong  = 30 * time.Second
	tWait  = 3 * time.Second
)

type amfReply struct {
	status     int
	cause      string
	retryAfter int
	location   string
	transport  bool
	hold       chan struct{} // the answer waits for this channel
}

type amfTransfer struct {
	at         time.Time
	body       []byte
	failureURI string
	ueContext  string
}

type mockAMF struct {
	srv       *httptest.Server
	subs      chan string // n1NotifyCallbackUri
	unsubs    chan string
	transfers chan amfTransfer

	mu       sync.Mutex
	n        int
	reply    func(n int) amfReply
	subHold  func(n int) chan struct{} // the Subscribe answer waits for it
	subCode  int
	subCount int
}

func newMockAMF(t *testing.T) *mockAMF {
	m := &mockAMF{subs: make(chan string, 64), unsubs: make(chan string, 64), transfers: make(chan amfTransfer, 64),
		reply: func(int) amfReply { return amfReply{status: 200} }, subCode: 201}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /namf-comm/v1/ue-contexts/{ue}/n1-n2-messages/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.subCount++
		id, code := strconv.Itoa(m.subCount), m.subCode
		var hold chan struct{}
		if m.subHold != nil {
			hold = m.subHold(m.subCount)
		}
		m.mu.Unlock()
		if hold != nil {
			m.subs <- req["n1NotifyCallbackUri"].(string)
			<-hold
		}
		if code == 201 {
			w.Header().Set("Location", m.srv.URL+r.URL.Path+"/"+id)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"n1n2NotifySubscriptionId": id})
		} else {
			w.WriteHeader(code)
		}
		if hold == nil {
			m.subs <- req["n1NotifyCallbackUri"].(string)
		}
	})
	mux.HandleFunc("DELETE /namf-comm/v1/ue-contexts/{ue}/n1-n2-messages/subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
		m.unsubs <- r.PathValue("id")
	})
	mux.HandleFunc("POST /namf-comm/v1/ue-contexts/{ue}/n1-n2-messages", func(w http.ResponseWriter, r *http.Request) {
		parts, err := sbi.DecodeRelated(r.Header.Get("Content-Type"), r.Body)
		if err != nil || len(parts) != 2 || parts[1].ContentType != "application/vnd.3gpp.5gnas" {
			t.Errorf("bad transfer multipart: %v %d", err, len(parts))
			w.WriteHeader(400)
			return
		}
		var req struct {
			N1 struct {
				Class   string `json:"n1MessageClass"`
				Content struct {
					ContentID string `json:"contentId"`
				} `json:"n1MessageContent"`
			} `json:"n1MessageContainer"`
			URI string `json:"n1n2FailureTxfNotifURI"`
			PSI *int   `json:"pduSessionId"`
		}
		_ = json.Unmarshal(parts[0].Body, &req)
		if req.N1.Class != "UPDP" || req.N1.Content.ContentID != parts[1].ContentID || req.PSI != nil {
			t.Errorf("bad transfer JSON: %s", parts[0].Body)
		}
		m.mu.Lock()
		m.n++
		rep := m.reply(m.n)
		m.mu.Unlock()
		m.transfers <- amfTransfer{at: time.Now(), body: parts[1].Body, failureURI: req.URI, ueContext: r.PathValue("ue")}
		if rep.hold != nil {
			<-rep.hold
		}
		if rep.transport {
			panic(http.ErrAbortHandler)
		}
		if rep.location != "" {
			w.Header().Set("Location", rep.location)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rep.status)
		if rep.status >= 300 {
			e := map[string]any{"error": map[string]any{"status": rep.status, "cause": rep.cause}}
			if rep.retryAfter > 0 {
				e["errInfo"] = map[string]any{"retryAfter": rep.retryAfter}
			}
			_ = json.NewEncoder(w).Encode(e)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"cause": "N1_N2_TRANSFER_INITIATED"})
	})
	m.srv = httptest.NewUnstartedServer(mux)
	m.srv.EnableHTTP2 = true
	m.srv.StartTLS()
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockAMF) setReply(f func(int) amfReply) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reply = f
}

type fakeDiscovery struct {
	res *nrf.SearchResult
	err error
	mu  sync.Mutex
	q   []nrf.DiscoveryQuery
}

func (f *fakeDiscovery) Discover(_ context.Context, q nrf.DiscoveryQuery) (*nrf.SearchResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.q = append(f.q, q)
	return f.res, f.err
}

func amfProfile(id, apiRoot string) nrf.NFProfile {
	u, _ := url.Parse(apiRoot)
	port, _ := strconv.Atoi(u.Port())
	return nrf.NFProfile{NFInstanceID: id, NFType: "AMF", NFServices: []nrf.NFService{{
		ServiceName: "namf-comm", Scheme: "https",
		IPEndpoints: []nrf.IPEndpoint{{IPv4Address: u.Hostname(), Port: port}},
	}}}
}

type pushPCF struct {
	t    *testing.T
	s    *Server
	amf  *mockAMF
	disc *fakeDiscovery
	logs *syncBuf
}

func newPushPCF(t *testing.T, t3501 time.Duration) *pushPCF {
	t.Helper()
	amf := newMockAMF(t)
	cfg := &config.Config{}
	cfg.PLMN.MCC, cfg.PLMN.MNC = "001", "01"
	cfg.SBI.FQDN, cfg.SBI.Address = "pcf", "0.0.0.0:8006"
	cfg.UEPolicyDelivery = config.UEPolicyDeliveryConfig{T3501: t3501, RetryLimit: 2, RetryBackoff: 20 * time.Millisecond}
	cfg.DefaultURSP.Rules = []config.URSPRuleConfig{{Precedence: 255}}
	cfg.DefaultURSP.Rules[0].TrafficDescriptor.MatchAll = true
	logs := &syncBuf{}
	s, err := New(cfg, slog.New(slog.NewJSONHandler(logs, nil)).With("nf", "PCF"))
	if err != nil {
		t.Fatal(err)
	}
	disc := &fakeDiscovery{res: &nrf.SearchResult{NFInstances: []nrf.NFProfile{
		amfProfile("other-amf", "https://127.0.0.1:1"), amfProfile(tAMFID, amf.srv.URL),
	}}}
	s.WithAMFDiscovery(disc, amf.srv.Client())
	t.Cleanup(s.CloseUEPolicyDelivery)
	return &pushPCF{t: t, s: s, amf: amf, disc: disc, logs: logs}
}

const pushBody = `{"supi":"` + tSUPI + `","notificationUri":"https://amf/n","suppFeat":"0",` +
	`"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"},"servingNfId":"` + tAMFID + `",` +
	`"servingPlmn":{"mcc":"001","mnc":"01"}}`

func (p *pushPCF) create() string {
	p.t.Helper()
	w := serve(p.s, http.MethodPost, "/npcf-ue-policy-control/v1/policies", pushBody)
	if w.Code != 201 || strings.Contains(w.Body.String(), "uePolicy") {
		p.t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	return lastSegment(w.Header().Get("Location"))
}

func (p *pushPCF) transfer() amfTransfer {
	p.t.Helper()
	select {
	case tr := <-p.amf.transfers:
		return tr
	case <-time.After(tWait):
		p.t.Fatal("no N1N2MessageTransfer")
		return amfTransfer{}
	}
}

func (p *pushPCF) sub() string {
	p.t.Helper()
	select {
	case u := <-p.amf.subs:
		return u
	case <-time.After(tWait):
		p.t.Fatal("no N1N2MessageSubscribe")
		return ""
	}
}

func (p *pushPCF) noTransfer(d time.Duration) {
	p.t.Helper()
	select {
	case <-p.amf.transfers:
		p.t.Fatal("unexpected N1N2MessageTransfer")
	case <-time.After(d):
	}
}

func (p *pushPCF) waitState(want string) {
	p.t.Helper()
	deadline := time.After(tWait)
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		st, _ := p.s.UEPolicyDeliveryStatus(tSUPI)
		if st.State == want {
			return
		}
		select {
		case <-tick.C:
		case <-deadline:
			p.t.Fatalf("state = %q, want %q", st.State, want)
		}
	}
}

func (p *pushPCF) callback(uri, contentType string, body []byte) int {
	p.t.Helper()
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.Host != "pcf:8006" {
		p.t.Fatalf("callback URI %q", uri)
	}
	return serveReq(p.s, http.MethodPost, u.Path, string(body), map[string]string{"Content-Type": contentType}).Code
}

func (p *pushPCF) notify(uri string, nas []byte) {
	p.t.Helper()
	ct, body, err := sbi.EncodeRelated("", []sbi.RelatedPart{
		{ContentType: "application/json", Body: []byte(`{"n1NotifySubscriptionId":"1","n1MessageContainer":{"n1MessageClass":"UPDP","n1MessageContent":{"contentId":"n1"}}}`)},
		{ContentType: "application/vnd.3gpp.5gnas", ContentID: "n1", Body: nas},
	})
	if err != nil {
		p.t.Fatal(err)
	}
	if code := p.callback(uri, ct, body); code != 204 {
		p.t.Fatalf("notify: %d", code)
	}
}

func (p *pushPCF) fail(uri, dataURI string) {
	p.t.Helper()
	body := `{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"` + dataURI + `"}`
	if code := p.callback(uri, "application/json", []byte(body)); code != 204 {
		p.t.Fatalf("failure notification: %d", code)
	}
}

func deliveryCount(result string) float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("PCF", "UEPolicyDelivery", result))
}

func (p *pushPCF) logged(substr ...string) bool {
	for _, line := range bytes.Split(p.logs.bytes(), []byte("\n")) {
		all := true
		for _, s := range substr {
			all = all && bytes.Contains(line, []byte(s))
		}
		if all {
			return true
		}
	}
	return false
}

func complete(pti byte) []byte { return []byte{pti, 0x02} }

func TestUEPolicyDelivery_Complete(t *testing.T) {
	p := newPushPCF(t, tShort*4)
	before := deliveryCount("OK")
	p.create()
	cb := p.sub()
	tr := p.transfer()
	if tr.ueContext != tSUPI || tr.body[0] < 0x80 || tr.body[0] > 0xFE || tr.body[1] != 0x01 {
		t.Fatalf("transfer %s % x", tr.ueContext, tr.body)
	}
	p.notify(cb, complete(tr.body[0]))
	p.waitState("delivered")
	p.notify(cb, complete(tr.body[0])) // duplicate answer is ignored
	p.noTransfer(tShort * 6)
	if got := deliveryCount("OK") - before; got != 1 {
		t.Fatalf("OK count %v", got)
	}
	q := p.disc.q[0]
	if q.TargetNFType != "AMF" || q.RequesterNFType != "PCF" || q.ServiceNames[0] != "namf-comm" ||
		q.Extra.Get("target-nf-instance-id") != tAMFID {
		t.Fatalf("query %+v", q)
	}
	if !p.logged(`"procedure":"UEPolicyDelivery"`, `"interface":"Namf"`, `"result":"OK"`, `"pti"`, `"spec_ref"`) {
		t.Fatalf("no delivery log: %s", p.logs.bytes())
	}
}

// The answer of the UE may overtake the 200 of the Transfer.
func TestUEPolicyDelivery_CompleteBeforeTransferResponse(t *testing.T) {
	p := newPushPCF(t, tShort)
	hold := make(chan struct{})
	p.amf.setReply(func(int) amfReply { return amfReply{status: 503, hold: hold} })
	p.create()
	cb := p.sub()
	tr := p.transfer()
	p.notify(cb, complete(tr.body[0]))
	close(hold)
	p.waitState("delivered")
	p.noTransfer(tShort * 3)
}

func TestUEPolicyDelivery_Reject(t *testing.T) {
	p := newPushPCF(t, tShort)
	before := deliveryCount("REJECT")
	p.create()
	cb := p.sub()
	tr := p.transfer()
	p.notify(cb, []byte{tr.body[0], 0x03, 0x00, 0x09, 0x01, 0x00, 0xF1, 0x10, 0x00, 0x01, 0x00, 0x01, 0x6F})
	p.waitState("rejected")
	p.noTransfer(tShort * 3)
	if !p.logged(`"level":"WARN"`, `"upsi":"00101-1"`, `"instruction_order":1`, `"upd_cause":111`) {
		t.Fatalf("no reject WARN: %s", p.logs.bytes())
	}
	if got := deliveryCount("REJECT") - before; got != 1 {
		t.Fatalf("REJECT count %v", got)
	}
}

func TestUEPolicyDelivery_IgnoredUplinkThenT3501(t *testing.T) {
	p := newPushPCF(t, tShort)
	p.create()
	cb := p.sub()
	tr := p.transfer()
	pti := tr.body[0]
	for _, nas := range [][]byte{{pti + 1, 0x02}, {0x00, 0x02}, {pti, 0x55}, {pti}, {pti, 0x03}, nil} {
		p.notify(cb, nas)
	}
	p.waitState("in progress")
	if again := p.transfer(); !bytes.Equal(again.body, tr.body) {
		t.Fatalf("retransmission % x != % x", again.body, tr.body)
	}
}

func TestUEPolicyDelivery_T3501Abort(t *testing.T) {
	p := newPushPCF(t, tShort)
	before := deliveryCount("FAILURE")
	p.create()
	first := p.transfer()
	prev := first
	for i := 0; i < 4; i++ {
		tr := p.transfer()
		if !bytes.Equal(tr.body, first.body) {
			t.Fatal("content or PTI changed")
		}
		if tr.at.Sub(prev.at) < tShort-10*time.Millisecond {
			t.Fatalf("retransmission after %v", tr.at.Sub(prev.at))
		}
		prev = tr
	}
	p.waitState("undelivered")
	p.noTransfer(tShort * 2)
	if got := deliveryCount("FAILURE") - before; got != 1 {
		t.Fatalf("FAILURE count %v", got)
	}
}

func TestUEPolicyDelivery_PushFailureBounded(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply amfReply
		want  int
	}{
		{"409", amfReply{status: 409}, 3},
		{"429", amfReply{status: 429}, 3},
		{"500", amfReply{status: 500}, 3},
		{"503", amfReply{status: 503}, 3},
		{"transport", amfReply{transport: true}, 3},
		{"403", amfReply{status: 403}, 1},
		{"404", amfReply{status: 404, cause: "CONTEXT_NOT_FOUND"}, 1},
		{"504", amfReply{status: 504, cause: "UE_NOT_REACHABLE"}, 1},
		{"retryAfter too long", amfReply{status: 409, retryAfter: 1 << 30}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPushPCF(t, tShort)
			p.amf.setReply(func(int) amfReply { return tc.reply })
			before := deliveryCount("FAILURE")
			id := p.create()
			first := p.transfer()
			for i := 1; i < tc.want; i++ {
				if !bytes.Equal(p.transfer().body, first.body) {
					t.Fatal("content changed")
				}
			}
			p.waitState("undelivered")
			p.noTransfer(tShort * 3)
			if got := deliveryCount("FAILURE") - before; got != 1 {
				t.Fatalf("FAILURE count %v", got)
			}
			if !p.logged(`"level":"WARN"`, `"procedure":"UEPolicyDelivery"`, `"result":"FAILURE"`) {
				t.Fatal("no WARN")
			}
			if w := serve(p.s, http.MethodDelete, "/npcf-ue-policy-control/v1/policies/"+id, ""); w.Code != 204 {
				t.Fatalf("association gone: %d", w.Code)
			}
		})
	}
}

func TestUEPolicyDelivery_AMFNotUsable(t *testing.T) {
	for name, breakIt := range map[string]func(p *pushPCF){
		"unknown to NRF":  func(p *pushPCF) { p.disc.res = &nrf.SearchResult{} },
		"NRF unreachable": func(p *pushPCF) { p.disc.err = io.ErrUnexpectedEOF },
		"no address": func(p *pushPCF) {
			p.disc.res = &nrf.SearchResult{NFInstances: []nrf.NFProfile{{NFInstanceID: tAMFID,
				NFServices: []nrf.NFService{{ServiceName: "namf-comm", Scheme: "https"}}}}}
		},
		"AMF unreachable": func(p *pushPCF) { p.amf.srv.Close() },
		"subscribe 503":   func(p *pushPCF) { p.amf.subCode = 503 },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPushPCF(t, tShort)
			breakIt(p)
			p.create()
			p.waitState("undelivered")
			p.noTransfer(tShort)
		})
	}
}

func TestUEPolicyDelivery_RetryAfter(t *testing.T) {
	p := newPushPCF(t, tLong)
	p.amf.setReply(func(n int) amfReply {
		if n == 1 {
			return amfReply{status: 409, cause: "TEMPORARY_REJECT_REGISTRATION_ONGOING", retryAfter: 1}
		}
		return amfReply{status: 200}
	})
	p.create()
	cb := p.sub()
	a, b := p.transfer(), p.transfer()
	if b.at.Sub(a.at) < time.Second || !bytes.Equal(a.body, b.body) {
		t.Fatalf("retry after %v", b.at.Sub(a.at))
	}
	p.notify(cb, complete(a.body[0]))
	p.waitState("delivered")
}

func TestUEPolicyDelivery_FailureNotification(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run("early="+strconv.FormatBool(early), func(t *testing.T) {
			p := newPushPCF(t, tShort*2)
			const loc = "https://amf/namf-comm/v1/ue-contexts/x/n1-n2-messages/7"
			hold := make(chan struct{})
			if !early {
				close(hold)
			}
			p.amf.setReply(func(n int) amfReply {
				if n == 1 {
					return amfReply{status: 202, location: loc, hold: hold}
				}
				return amfReply{status: 200}
			})
			p.create()
			tr := p.transfer()
			p.fail(tr.failureURI, "https://amf/unknown")
			p.fail(tr.failureURI, loc)
			if early {
				close(hold)
			}
			p.waitState("undelivered")
			p.noTransfer(tShort * 4)
			p.create() // the next Create delivers
			if next := p.transfer(); next.body[0] == tr.body[0] {
				t.Fatal("PTI reused at once")
			}
		})
	}
}

func TestUEPolicyDelivery_DuplicateSameContent(t *testing.T) {
	p := newPushPCF(t, tShort*4)
	before := deliveryCount("OK")
	p.create()
	p.sub()
	tr := p.transfer()
	p.create()
	cb := p.sub()
	p.noTransfer(tShort * 2)
	if again := p.transfer(); !bytes.Equal(again.body, tr.body) {
		t.Fatal("adopted delivery changed content or PTI")
	}
	p.notify(cb, complete(tr.body[0]))
	p.waitState("delivered")
	select {
	case id := <-p.amf.unsubs:
		if id != "1" {
			t.Fatalf("unsubscribed %s", id)
		}
	case <-time.After(tWait):
		t.Fatal("old subscription kept")
	}
	if got := deliveryCount("OK") - before; got != 1 {
		t.Fatalf("OK count %v", got)
	}
}

func TestUEPolicyDelivery_DuplicateDifferentContent(t *testing.T) {
	p := newPushPCF(t, tLong)
	hold := make(chan struct{})
	p.amf.setReply(func(n int) amfReply {
		if n == 1 {
			return amfReply{status: 404, hold: hold} // late answer of the old delivery
		}
		return amfReply{status: 200}
	})
	before := deliveryCount("FAILURE")
	p.create()
	cb := p.sub()
	old := p.transfer()
	p.s.cfg.DefaultURSP.Rules[0].Precedence = 10
	p.create()
	next := p.transfer()
	if next.body[0] == old.body[0] || bytes.Equal(next.body[1:], old.body[1:]) {
		t.Fatalf("old % x new % x", old.body, next.body)
	}
	close(hold)
	p.notify(cb, complete(old.body[0]))
	p.noTransfer(tShort)
	p.waitState("in progress")
	p.notify(cb, complete(next.body[0]))
	p.waitState("delivered")
	if got := deliveryCount("FAILURE") - before; got != 1 {
		t.Fatalf("aborted delivery counted %v times", got)
	}
}

func TestUEPolicyDelivery_Delete(t *testing.T) {
	p := newPushPCF(t, tShort*2)
	const loc = "https://amf/m/1"
	p.amf.setReply(func(int) amfReply { return amfReply{status: 202, location: loc} })
	id := p.create()
	cb := p.sub()
	tr := p.transfer()
	if w := serve(p.s, http.MethodDelete, "/npcf-ue-policy-control/v1/policies/"+id, ""); w.Code != 204 {
		t.Fatalf("delete: %d", w.Code)
	}
	select {
	case got := <-p.amf.unsubs:
		if got != "1" {
			t.Fatalf("unsubscribed %s", got)
		}
	case <-time.After(tWait):
		t.Fatal("no unsubscribe")
	}
	p.notify(cb, complete(tr.body[0]))
	p.fail(tr.failureURI, loc)
	p.noTransfer(tShort * 5)
}

func TestUEPolicyDelivery_NoPolicyAndLegacy(t *testing.T) {
	p := newPushPCF(t, tShort)
	for _, attr := range []string{"notificationUri", "guami", "servingNfId"} {
		var m map[string]any
		_ = json.Unmarshal([]byte(pushBody), &m)
		delete(m, attr)
		b, _ := json.Marshal(m)
		w := serve(p.s, http.MethodPost, "/npcf-ue-policy-control/v1/policies", string(b))
		if w.Code != 201 || !strings.Contains(w.Body.String(), `"uePolicy":"gAE`) {
			t.Fatalf("without %s: %d %s", attr, w.Code, w.Body)
		}
	}
	p.s.cfg.DefaultURSP.Rules = nil
	p.create()
	select {
	case <-p.amf.subs:
		t.Fatal("unexpected subscribe")
	case <-time.After(tShort * 2):
	}
}

func TestUEPolicyDelivery_CloseStopsGoroutines(t *testing.T) {
	p := newPushPCF(t, tLong)
	hold := make(chan struct{})
	defer close(hold)
	p.amf.setReply(func(int) amfReply { return amfReply{status: 200, hold: hold} })
	p.create()
	p.transfer()
	done := make(chan struct{})
	go func() { p.s.CloseUEPolicyDelivery(); close(done) }()
	select {
	case <-done:
	case <-time.After(tWait):
		buf := make([]byte, 1<<16)
		t.Fatalf("Close blocked:\n%s", buf[:runtime.Stack(buf, true)])
	}
	p.create() // after Close: accepted, nothing started
	p.noTransfer(tShort)
}

func TestUEPolicyDelivery_Concurrent(t *testing.T) {
	p := newPushPCF(t, 5*time.Millisecond)
	go func() {
		for range p.amf.transfers {
		}
	}()
	go func() {
		for range p.amf.subs {
		}
	}()
	go func() {
		for range p.amf.unsubs {
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				w := serve(p.s, http.MethodPost, "/npcf-ue-policy-control/v1/policies", pushBody)
				st, _ := p.s.UEPolicyDeliveryStatus(tSUPI)
				serveReq(p.s, http.MethodPost, "/npcf-callback/v1/ue-policy/"+tSUPI+"/transfer-failure/x",
					`{"cause":"X","n1n2MsgDataUri":"y"}`, map[string]string{"Content-Type": "application/json"})
				_ = st
				if (i+j)%3 == 0 {
					serve(p.s, http.MethodDelete, "/npcf-ue-policy-control/v1/policies/"+lastSegment(w.Header().Get("Location")), "")
				}
			}
		}(i)
	}
	wg.Wait()
	p.s.CloseUEPolicyDelivery()
}

func TestPTIPool(t *testing.T) {
	now := time.Now()
	var p ptiPool
	for want := 0x80; want <= 0xFE; want++ {
		got, ok := p.alloc(now)
		if !ok || got != byte(want) {
			t.Fatalf("alloc = %#x %v, want %#x", got, ok, want)
		}
		p.hold(got, now.Add(time.Minute))
	}
	if got, ok := p.alloc(now); ok {
		t.Fatalf("all held, got %#x", got)
	}
	if got, ok := p.alloc(now.Add(2 * time.Minute)); !ok || got != 0x80 {
		t.Fatalf("wrap = %#x %v", got, ok)
	}
}

func TestAMFAPIRoot(t *testing.T) {
	svc := func(ep []nrf.IPEndpoint, extra map[string]json.RawMessage) []nrf.NFService {
		return []nrf.NFService{{ServiceName: "namf-comm", Scheme: "https", IPEndpoints: ep, Extra: extra}}
	}
	for _, tc := range []struct {
		name string
		p    nrf.NFProfile
		want string
	}{
		{"profile fqdn and port", nrf.NFProfile{FQDN: "amf.5gc.local", NFServices: svc([]nrf.IPEndpoint{{Port: 8001}}, nil)}, "https://amf.5gc.local:8001"},
		{"fqdn only", nrf.NFProfile{FQDN: "amf", NFServices: svc(nil, nil)}, "https://amf"},
		{"service fqdn and prefix", nrf.NFProfile{FQDN: "amf", NFServices: svc(nil, map[string]json.RawMessage{
			"fqdn": json.RawMessage(`"comm.amf"`), "apiPrefix": json.RawMessage(`"/p/"`)})}, "https://comm.amf/p"},
		{"ip endpoint", nrf.NFProfile{NFServices: svc([]nrf.IPEndpoint{{IPv4Address: "10.0.0.1", Port: 8001}}, nil)}, "https://10.0.0.1:8001"},
		{"profile ipv4", nrf.NFProfile{IPv4Addresses: []string{"10.0.0.2"}, NFServices: svc(nil, nil)}, "https://10.0.0.2"},
		{"no address", nrf.NFProfile{NFServices: svc(nil, nil)}, ""},
		{"no service", nrf.NFProfile{FQDN: "amf"}, ""},
	} {
		if got := amfAPIRoot(tc.p); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
