//go:build functional

// Step definitions of ursp.feature: the PCF pushes the MANAGE UE POLICY COMMAND
// through the AMF and supervises it with T3501. The PCF runs as a real SBI
// server with the real NRF and UDR clients; the NRF, the AMF
// (Namf_Communication) and the UDR are httptest TLS servers. The mock AMF posts
// its notifications to the callback URIs it received from the PCF.
//
// Ref: TS 23.502 §4.2.4.3, TS 29.525 §4.2.2, §4.2.5, TS 29.518 §5.2.2.3,
// TS 24.501 Annex D.
package features_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cucumber/godog"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/config"
	"github.com/francurieses/claudia-5gc/nf/pcf/internal/policy"
	"github.com/francurieses/claudia-5gc/nf/pcf/internal/server"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/nrf"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

// Test values of the delivery timers; scenario durations are multiples of them.
const (
	ueT3501        = 300 * time.Millisecond
	ueRetryBackoff = 50 * time.Millisecond
	ueRetryLimit   = 2

	ueWait = 5 * time.Second // deadline of an expected event
	uePoll = 5 * time.Millisecond
	// ueTimerSlack absorbs the gap between the start of a timer in the PCF and
	// the arrival time of the request at the mock.
	ueTimerSlack = 20 * time.Millisecond

	ueAMFID      = "00000000-0000-4002-8000-000000000001"
	ueOtherAMFID = "00000000-0000-4002-8000-000000000002"
	uePCFFQDN    = "pcf.5gc.test"
	ueCreatePath = "/npcf-ue-policy-control/v1/policies"

	// ueInternetContainer is the MANAGE UE POLICY COMMAND of the configured
	// default rule (DNN "internet", precedence 255) on PLMN 001/01, as the PCF
	// sends it in the 201 of a legacy AMF. Its traffic descriptor is the DNN
	// component 88 09 08 "internet" (TS 24.526 §5.2, Table 5.2.1).
	ueInternetContainer = "8001002e002c00f1100027000100230100" +
		"20ff000b880908696e7465726e65740010000e01000b040908696e7465726e6574"
)

type ueReply struct {
	status     int
	cause      string
	retryAfter int
	accepted   bool // 202 with a Location
	transport  bool // the stream is aborted without an answer
}

type ueSubscribe struct {
	seq               int
	supi, class, n1ID string
	n1URI             string
}

type ueTransfer struct {
	seq         int
	at          time.Time
	supi        string
	contentType string
	req         map[string]any
	partType    string
	nas         []byte
	failureURI  string
	location    string
}

// uePolicyWorld is the per-scenario state; mu guards what the mocks write.
type uePolicyWorld struct {
	amf, otherAMF, nrf *httptest.Server
	client             *http.Client

	mu           sync.Mutex
	seq          int
	subs         []ueSubscribe
	transfers    []ueTransfer
	unsubs       []string // "supi/subscriptionId"
	mockErrs     []string
	firstReplies []ueReply
	defReply     ueReply
	subStatus    int // status answered to Subscribe
	amfUnknown   bool

	// scenario-goroutine only
	assocIDs     []string
	createSeq    int // mock sequence number before the latest Create
	seen         int // Transfer count asserted so far
	mustExist    []string
	notifyStatus int
}

func (u *uePolicyWorld) close() {
	if u == nil {
		return
	}
	for _, s := range []*httptest.Server{u.amf, u.otherAMF, u.nrf} {
		if s != nil {
			s.CloseClientConnections()
			s.Close()
		}
	}
	if u.client != nil {
		u.client.CloseIdleConnections()
	}
}

func (u *uePolicyWorld) mockError(format string, args ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.mockErrs = append(u.mockErrs, fmt.Sprintf(format, args...))
}

func tlsMock(h http.Handler) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.StartTLS()
	return s
}

// ---- mock AMF ---------------------------------------------------------------

func (u *uePolicyWorld) amfHandler() http.Handler {
	const base = "/namf-comm/v1/ue-contexts/{ue}/n1-n2-messages"
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+base+"/subscriptions", u.handleSubscribe)
	mux.HandleFunc("DELETE "+base+"/subscriptions/{id}", func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.unsubs = append(u.unsubs, r.PathValue("ue")+"/"+r.PathValue("id"))
		u.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST "+base, u.handleTransfer)
	return mux
}

func (u *uePolicyWorld) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Class string `json:"n1MessageClass"`
		URI   string `json:"n1NotifyCallbackUri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		u.mockError("Subscribe body: %v", err)
	}
	u.mu.Lock()
	u.seq++
	id := strconv.Itoa(u.seq)
	status := u.subStatus
	u.subs = append(u.subs, ueSubscribe{seq: u.seq, supi: r.PathValue("ue"), class: req.Class, n1URI: req.URI, n1ID: id})
	u.mu.Unlock()
	if status != http.StatusCreated {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", u.amf.URL+r.URL.EscapedPath()+"/"+id)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"n1n2NotifySubscriptionId": id})
}

func (u *uePolicyWorld) handleTransfer(w http.ResponseWriter, r *http.Request) {
	tr := ueTransfer{at: time.Now(), supi: r.PathValue("ue"), contentType: r.Header.Get("Content-Type")}
	parts, err := sbi.DecodeRelated(tr.contentType, r.Body)
	if err != nil || len(parts) != 2 {
		u.mockError("Transfer multipart: %d parts, err %v", len(parts), err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(parts[0].Body, &tr.req); err != nil {
		u.mockError("Transfer JSON part: %v", err)
	}
	container, _ := tr.req["n1MessageContainer"].(map[string]any)
	content, _ := container["n1MessageContent"].(map[string]any)
	if id, _ := content["contentId"].(string); id == "" || id != parts[1].ContentID {
		u.mockError("Transfer contentId %q does not match the binary part %q", id, parts[1].ContentID)
	}
	tr.partType, tr.nas = parts[1].ContentType, parts[1].Body
	tr.failureURI, _ = tr.req["n1n2FailureTxfNotifURI"].(string)

	u.mu.Lock()
	u.seq++
	tr.seq = u.seq
	rep := u.defReply
	if len(u.firstReplies) > 0 {
		rep, u.firstReplies = u.firstReplies[0], u.firstReplies[1:]
	}
	if rep.accepted {
		tr.location = u.amf.URL + r.URL.EscapedPath() + "/" + strconv.Itoa(tr.seq)
	}
	u.transfers = append(u.transfers, tr)
	u.mu.Unlock()

	if rep.transport {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	if rep.accepted {
		w.Header().Set("Location", tr.location)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"cause": "ATTEMPTING_TO_REACH_UE"})
		return
	}
	w.WriteHeader(rep.status)
	if rep.status >= 300 {
		body := map[string]any{"error": map[string]any{"status": rep.status, "cause": rep.cause}}
		if rep.retryAfter > 0 {
			body["errInfo"] = map[string]any{"retryAfter": rep.retryAfter}
		}
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"cause": "N1_N2_TRANSFER_INITIATED"})
}

// ---- mock NRF ---------------------------------------------------------------

func ueAMFProfile(id, apiRoot string) nrf.NFProfile {
	p := nrf.NFProfile{NFInstanceID: id, NFType: "AMF", NFStatus: "REGISTERED"}
	u, err := url.Parse(apiRoot)
	if err != nil {
		return p
	}
	port, _ := strconv.Atoi(u.Port())
	p.NFServices = []nrf.NFService{{ServiceInstanceID: "1", ServiceName: "namf-comm", Scheme: "https",
		IPEndpoints: []nrf.IPEndpoint{{IPv4Address: u.Hostname(), Port: port}}}}
	return p
}

func (u *uePolicyWorld) nrfHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+nrf.DiscoveryPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("target-nf-type") != "AMF" || q.Get("requester-nf-type") != "PCF" {
			u.mockError("NFDiscover query %q", r.URL.RawQuery)
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		// The other instance comes first and target-nf-instance-id is ignored.
		res := nrf.SearchResult{NFInstances: []nrf.NFProfile{ueAMFProfile(ueOtherAMFID, u.otherAMF.URL)}}
		if !u.amfUnknown {
			res.NFInstances = append(res.NFInstances, ueAMFProfile(ueAMFID, u.amf.URL))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	return mux
}

// ---- Background -------------------------------------------------------------

func (w *world) uePCFShortTimers() error {
	if err := w.defaultConfig(); err != nil {
		return err
	}
	w.cfg.SBI.FQDN = uePCFFQDN
	w.cfg.UEPolicyDelivery = config.UEPolicyDeliveryConfig{
		T3501: ueT3501, RetryLimit: ueRetryLimit, RetryBackoff: ueRetryBackoff}
	u := &uePolicyWorld{defReply: ueReply{status: http.StatusOK}, subStatus: http.StatusCreated}
	w.ue = u
	u.amf = tlsMock(u.amfHandler())
	u.otherAMF = tlsMock(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		u.mockError("request sent to the wrong AMF instance: %s %s", r.Method, r.URL.Path)
		rw.WriteHeader(http.StatusInternalServerError)
	}))
	if err := w.serveUDRMock("new", testSUPI, false); err != nil {
		return err
	}
	// All httptest TLS servers share one certificate.
	base, ok := u.amf.Client().Transport.(*http.Transport)
	if !ok {
		return errors.New("unexpected httptest client transport")
	}
	u.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: base.TLSClientConfig.Clone(), ForceAttemptHTTP2: true}}
	w.beforeServe = append(w.beforeServe, func(s *server.Server) error {
		logger := slog.New(slog.NewJSONHandler(w.logs, nil)).With("nf", "PCF")
		p, err := capability.NewProfile(capability.ReleaseConfig{Profile: w.profile}, func(string) string { return "" })
		if err != nil {
			return fmt.Errorf("release profile %q: %w", w.profile, err)
		}
		s.WithUDRClient(server.NewHTTPUDRClient(w.udr.srv.URL, w.udr.srv.Client()).WithFeatures(p, logger))
		s.WithAMFDiscovery(nrf.New(u.nrf.URL, u.client, logger), u.client)
		return nil
	})
	return nil
}

func (w *world) ueMockNRF() error {
	w.ue.nrf = tlsMock(w.ue.nrfHandler())
	return nil
}

func (w *world) ueOtherAMFListedFirst() error {
	resp, err := w.ue.client.Get(w.ue.nrf.URL + nrf.DiscoveryPath + "?target-nf-type=AMF&requester-nf-type=PCF")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var res nrf.SearchResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return err
	}
	if len(res.NFInstances) != 2 || res.NFInstances[0].NFInstanceID != ueOtherAMFID {
		return fmt.Errorf("mock NRF profile list: %+v", res.NFInstances)
	}
	return nil
}

func (w *world) ueDefaultRule(dnn string, precedence int) error {
	rule := config.URSPRuleConfig{Precedence: uint8(precedence)}
	rule.TrafficDescriptor.DNNs = []string{dnn}
	rule.RouteDescriptors = []config.URSPRouteDescriptorConfig{{Precedence: 1, DNN: &dnn}}
	w.cfg.DefaultURSP.Rules = []config.URSPRuleConfig{rule}
	return nil
}

// ---- mock behaviour Givens --------------------------------------------------

func (w *world) ueSetReplies(set func(u *uePolicyWorld)) error {
	w.ue.mu.Lock()
	defer w.ue.mu.Unlock()
	set(w.ue)
	return nil
}

func ueParseReply(result string) (ueReply, error) {
	if result == "transport error" {
		return ueReply{transport: true}, nil
	}
	status, err := strconv.Atoi(result)
	if err != nil {
		return ueReply{}, fmt.Errorf("unknown Transfer result %q", result)
	}
	return ueReply{status: status}, nil
}

func (w *world) ueEveryTransfer(result string) error {
	rep, err := ueParseReply(result)
	if err != nil {
		return err
	}
	return w.ueSetReplies(func(u *uePolicyWorld) { u.defReply = rep })
}

func (w *world) ueFirstReply(rep ueReply) error {
	return w.ueSetReplies(func(u *uePolicyWorld) { u.firstReplies = append(u.firstReplies, rep) })
}

func (w *world) ueNRFUnreachable() error {
	w.ue.nrf.Close()
	return nil
}

func (w *world) ueAMFUnreachable() error {
	w.ue.amf.Close()
	return nil
}

func (w *world) ueNoRule() error {
	w.cfg.DefaultURSP.Rules = nil
	return nil
}

func (w *world) ueUDROverride(dnn string, precedence int) error {
	r := udrUEPolicyRules()[0]
	if r.TrafficDescriptor.DNNs[0] != dnn || int(r.Precedence) != precedence {
		return fmt.Errorf("the mock UDR override is DNN %q precedence %d", r.TrafficDescriptor.DNNs[0], r.Precedence)
	}
	return w.udrSet(func(m *udrMock) { m.hasData = true })
}

func (w *world) ueUDRNoData() error {
	return w.udrSet(func(m *udrMock) { m.hasData = false })
}

// ueRulesChange gives the subscriber another rule set in the UDR.
func (w *world) ueRulesChange() error {
	return w.udrSet(func(m *udrMock) { m.hasData = true })
}

// ---- N15 requests -----------------------------------------------------------

func (w *world) ueCreate(without string, servingPlmn any) error {
	body := map[string]any{
		"supi":            testSUPI,
		"notificationUri": "https://amf.5gc.test/namf-callback/v1/ue-policy/1",
		"suppFeat":        "0",
		"guami":           map[string]any{"plmnId": map[string]any{"mcc": "001", "mnc": "01"}, "amfId": "020040"},
		"servingNfId":     ueAMFID,
		"servingPlmn":     servingPlmn,
	}
	if without != "" {
		if _, ok := body[without]; !ok {
			return fmt.Errorf("unknown attribute %q", without)
		}
		delete(body, without)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	w.ue.mu.Lock()
	w.ue.createSeq = w.ue.seq
	w.ue.mu.Unlock()
	if err := w.do(http.MethodPost, ueCreatePath, raw, ""); err != nil {
		return err
	}
	if w.status == http.StatusCreated {
		w.ue.assocIDs = append(w.ue.assocIDs, lastSegment(w.header.Get("Location")))
	}
	return nil
}

var ueServingPlmnObject = map[string]any{"mcc": "001", "mnc": "01"}

func (w *world) ueCreatePush() error { return w.ueCreate("", ueServingPlmnObject) }

func (w *world) ueCreateWithout(attr string) error { return w.ueCreate(attr, ueServingPlmnObject) }

func (w *world) ueCreateServingPlmn(form string) error {
	switch form {
	case "object":
		return w.ueCreate("", ueServingPlmnObject)
	case "string":
		return w.ueCreate("", "00101")
	}
	return fmt.Errorf("unknown servingPlmn form %q", form)
}

// ueCreateNew creates a further association; the PCF must accept it.
func (w *world) ueCreateNew() error {
	if err := w.ueCreatePush(); err != nil {
		return err
	}
	return w.statusIs(http.StatusCreated)
}

func (w *world) ueCreateBeforeAnswer() error {
	if _, err := w.ueWaitTransfers(1); err != nil {
		return err
	}
	return w.ueCreateNew()
}

func (w *world) ueDelete() error {
	// The AMF releases the association once the push has reached it.
	if _, err := w.ueWaitTransfers(1); err != nil {
		return err
	}
	if len(w.ue.assocIDs) == 0 {
		return errors.New("no UE policy association to delete")
	}
	return w.do(http.MethodDelete, ueCreatePath+"/"+w.ue.assocIDs[len(w.ue.assocIDs)-1], nil, "")
}

func (w *world) ueStatusAndLocation(status int) error {
	if err := w.statusIs(status); err != nil {
		return err
	}
	loc := w.header.Get("Location")
	if !strings.Contains(loc, ueCreatePath+"/") || lastSegment(loc) == "" {
		return fmt.Errorf("Location %q", loc)
	}
	return nil
}

func (w *world) ueLegacyContainer() error {
	got, ok := w.obj["uePolicy"].(string)
	if !ok {
		return fmt.Errorf("201 body has no uePolicy: %s", w.body)
	}
	raw, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		return fmt.Errorf("uePolicy is not base64: %w", err)
	}
	want, err := hex.DecodeString(ueInternetContainer)
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, want) || raw[0] != 0x80 {
		return fmt.Errorf("uePolicy\n%x\nwant\n%x", raw, want)
	}
	return nil
}

// ---- mock observations ------------------------------------------------------

func (u *uePolicyWorld) snapshot() (subs []ueSubscribe, transfers []ueTransfer, unsubs []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append(subs, u.subs...), append(transfers, u.transfers...), append(unsubs, u.unsubs...)
}

// ueEventually polls check until it succeeds or the deadline passes.
func ueEventually(within time.Duration, check func() error) error {
	deadline := time.Now().Add(within)
	for {
		err := check()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after %s: %w", within, err)
		}
		time.Sleep(uePoll) // poll with a deadline
	}
}

// ueDuring fails as soon as check fails within the window.
func ueDuring(window time.Duration, check func() error) error {
	deadline := time.Now().Add(window)
	for {
		if err := check(); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(uePoll) // observation window
	}
}

func (w *world) ueWaitTransfers(n int) ([]ueTransfer, error) {
	var out []ueTransfer
	err := ueEventually(ueWait, func() error {
		_, out, _ = w.ue.snapshot()
		if len(out) < n {
			return fmt.Errorf("mock AMF received %d Transfers, want %d", len(out), n)
		}
		return nil
	})
	return out, err
}

// ueCountStays asserts that the Transfer count is n during the whole window.
func (w *world) ueCountStays(n int, window time.Duration) error {
	w.ue.seen = n
	return ueDuring(window, func() error {
		if _, tr, _ := w.ue.snapshot(); len(tr) != n {
			return fmt.Errorf("mock AMF received %d Transfers, want %d", len(tr), n)
		}
		return nil
	})
}

func (w *world) ueOneSubscribe(class string) error {
	if _, err := w.ueWaitTransfers(1); err != nil {
		return err
	}
	subs, _, _ := w.ue.snapshot()
	if len(subs) != 1 {
		return fmt.Errorf("mock AMF received %d Subscribes, want 1", len(subs))
	}
	if subs[0].class != class || subs[0].supi != testSUPI {
		return fmt.Errorf("Subscribe %+v", subs[0])
	}
	_, err := w.ueCallbackURL(subs[0].n1URI)
	return err
}

func (w *world) ueOneTransfer() error {
	if _, err := w.ueWaitTransfers(1); err != nil {
		return err
	}
	return w.ueCountStays(1, ueT3501/2)
}

func (w *world) ueTransferAfterSubscribe() error {
	if err := w.ueOneTransfer(); err != nil {
		return err
	}
	subs, tr, _ := w.ue.snapshot()
	if len(subs) == 0 || subs[0].seq > tr[0].seq || tr[0].supi != testSUPI {
		return fmt.Errorf("Transfer not after the Subscribe: %+v", subs)
	}
	return nil
}

func (w *world) ueTransferShape(class string) error {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return err
	}
	mt, _, err := mime.ParseMediaType(tr[0].contentType)
	if err != nil || mt != "multipart/related" {
		return fmt.Errorf("Content-Type %q", tr[0].contentType)
	}
	c, _ := tr[0].req["n1MessageContainer"].(map[string]any)
	if c["n1MessageClass"] != class {
		return fmt.Errorf("n1MessageClass %v", c["n1MessageClass"])
	}
	_, err = w.ueCallbackURL(tr[0].failureURI)
	return err
}

func (w *world) ueTransferHasNo(attr string) error {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return err
	}
	if _, ok := tr[0].req[attr]; ok {
		return fmt.Errorf("Transfer carries %q", attr)
	}
	return nil
}

func (w *world) ueBinaryIsCommand(contentType string) error {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return err
	}
	nas := tr[0].nas
	if tr[0].partType != contentType {
		return fmt.Errorf("binary part content type %q", tr[0].partType)
	}
	// PTI, message type 0x01, UE policy section management list (LV-E).
	if len(nas) < 4 || nas[1] != 0x01 || int(nas[2])<<8|int(nas[3]) != len(nas)-4 {
		return fmt.Errorf("not a MANAGE UE POLICY COMMAND: %x", nas)
	}
	return nil
}

func (w *world) uePTIInRange() error {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return err
	}
	if len(tr[0].nas) == 0 || tr[0].nas[0] < 0x80 || tr[0].nas[0] > 0xFE {
		return fmt.Errorf("PTI out of range: %x", tr[0].nas)
	}
	return nil
}

func (w *world) ueNothingSent(times int) error {
	return ueDuring(time.Duration(times)*ueT3501, func() error {
		if subs, tr, _ := w.ue.snapshot(); len(subs) != 0 || len(tr) != 0 {
			return fmt.Errorf("mock AMF received %d Subscribes and %d Transfers", len(subs), len(tr))
		}
		return nil
	})
}

func (w *world) ueNoTransfer() error { return w.ueCountStays(0, 3*ueT3501) }

func (w *world) ueNoFurtherTransfer(times int) error {
	n := w.ue.seen
	if n == 0 {
		return errors.New("no earlier step asserted a Transfer count")
	}
	return w.ueCountStays(n, time.Duration(times)*ueT3501)
}

func (w *world) ueExactlyAfter(n, times int) error {
	if _, err := w.ueWaitTransfers(n); err != nil {
		return err
	}
	return w.ueCountStays(n, time.Duration(times)*ueT3501)
}

func (w *world) ueExactly(n int) error { return w.ueExactlyAfter(n, 2) }

func (w *world) ueFirstPlusRetries() error {
	_, tr, _ := w.ue.snapshot()
	want := 1 + ueRetryLimit
	if len(tr) != want {
		return fmt.Errorf("mock AMF received %d Transfers, want %d", len(tr), want)
	}
	w.ue.seen = want
	return nil
}

func (w *world) ueSamePTI() error {
	_, tr, _ := w.ue.snapshot()
	if len(tr) < 2 {
		return fmt.Errorf("only %d Transfers", len(tr))
	}
	for _, t := range tr[1:] {
		if t.nas[0] != tr[0].nas[0] {
			return fmt.Errorf("PTI changed: %#x then %#x", tr[0].nas[0], t.nas[0])
		}
	}
	return nil
}

func (w *world) ueSameContent() error {
	_, tr, _ := w.ue.snapshot()
	if len(tr) < 2 {
		return fmt.Errorf("only %d Transfers", len(tr))
	}
	for _, t := range tr[1:] {
		if !bytes.Equal(t.nas, tr[0].nas) {
			return fmt.Errorf("container changed:\n%x\n%x", tr[0].nas, t.nas)
		}
	}
	return nil
}

func (w *world) ueSecondNotEarlier(seconds int) error {
	tr, err := w.ueWaitTransfers(2)
	if err != nil {
		return err
	}
	w.ue.seen = 2
	if gap, min := tr[1].at.Sub(tr[0].at), time.Duration(seconds)*time.Second; gap < min {
		return fmt.Errorf("second Transfer %s after the first, want at least %s", gap, min)
	}
	return nil
}

func (w *world) ueSecondTransfer() error {
	_, err := w.ueWaitTransfers(2)
	w.ue.seen = 2
	return err
}

func (w *world) ueFiveWithin(n, times int) error {
	var tr []ueTransfer
	err := ueEventually(time.Duration(times)*ueT3501, func() error {
		_, tr, _ = w.ue.snapshot()
		if len(tr) < n {
			return fmt.Errorf("mock AMF received %d Transfers, want %d", len(tr), n)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Exactly n: the rest of the window stays without another one.
	return w.ueCountStays(n, time.Until(tr[0].at.Add(time.Duration(times)*ueT3501)))
}

func (w *world) ueSpacedByT3501() error {
	_, tr, _ := w.ue.snapshot()
	if len(tr) < 2 {
		return fmt.Errorf("only %d Transfers", len(tr))
	}
	for i := 1; i < len(tr); i++ {
		if gap := tr[i].at.Sub(tr[i-1].at); gap < ueT3501-ueTimerSlack {
			return fmt.Errorf("Transfers %d and %d only %s apart", i, i+1, gap)
		}
	}
	return nil
}

func (w *world) ueNoImmediateSecond() error { return w.ueCountStays(1, ueT3501/2) }

func (w *world) ueSubscribedForCurrentContext() error {
	return ueEventually(ueT3501, func() error {
		subs, _, _ := w.ue.snapshot()
		for _, s := range subs {
			if s.seq > w.ue.createSeq && s.supi == testSUPI && s.class == "UPDP" {
				return nil
			}
		}
		return fmt.Errorf("no Subscribe since the latest Create: %+v", subs)
	})
}

func (w *world) ueT3501ExpiresOnce() error { return w.ueSecondTransfer() }

func (w *world) ueRetransmittedPTI() error {
	_, tr, _ := w.ue.snapshot()
	if len(tr) != 2 {
		return fmt.Errorf("%d Transfers, want 2", len(tr))
	}
	return w.ueSamePTI()
}

func (w *world) ueSecondDifferent() error {
	if err := w.ueSecondTransfer(); err != nil {
		return err
	}
	_, tr, _ := w.ue.snapshot()
	if tr[1].nas[0] == tr[0].nas[0] {
		return fmt.Errorf("same PTI %#x", tr[0].nas[0])
	}
	if bytes.Equal(tr[1].nas[1:], tr[0].nas[1:]) || !bytes.Contains(tr[1].nas, []byte("ims")) {
		return fmt.Errorf("second Transfer does not carry the new content: %x", tr[1].nas)
	}
	return nil
}

func (w *world) ueRetransmissionOriginalPTI() error {
	if err := w.ueSecondTransfer(); err != nil {
		return err
	}
	if err := w.ueSpacedByT3501(); err != nil {
		return err
	}
	return w.ueSameContent()
}

func (w *world) ueOneUnsubscribe() error {
	check := func() error {
		subs, _, unsubs := w.ue.snapshot()
		if len(subs) != 1 || len(unsubs) != 1 || unsubs[0] != testSUPI+"/"+subs[0].n1ID {
			return fmt.Errorf("subscriptions %+v, unsubscribes %v", subs, unsubs)
		}
		return nil
	}
	if err := ueEventually(ueWait, check); err != nil {
		return err
	}
	return ueDuring(ueT3501, check)
}

// ---- pushed content ---------------------------------------------------------

// ueCheckPushed compares the pushed command, PTI apart, with want.
func (w *world) ueCheckPushed(want []byte) error {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return err
	}
	if len(tr[0].nas) < 2 || !bytes.Equal(tr[0].nas[1:], want[1:]) {
		return fmt.Errorf("pushed UE policy\n%x\nwant (PTI apart)\n%x", tr[0].nas, want)
	}
	return nil
}

func (w *world) uePushedUDRRule(dnn, notDNN string) error {
	want, err := policy.EncodeURSPRules(udrUEPolicyRules(), "00101")
	if err != nil {
		return err
	}
	if err := w.ueCheckPushed(want); err != nil {
		return err
	}
	_, tr, _ := w.ue.snapshot()
	if !bytes.Contains(tr[0].nas, []byte(dnn)) || bytes.Contains(tr[0].nas, []byte(notDNN)) {
		return fmt.Errorf("want DNN %q and not %q in %x", dnn, notDNN, tr[0].nas)
	}
	return nil
}

func (w *world) uePushedDefaultRule(dnn string) error {
	want, err := hex.DecodeString(ueInternetContainer)
	if err != nil {
		return err
	}
	if !bytes.Contains(want, []byte(dnn)) {
		return fmt.Errorf("the default rule is not for DNN %q", dnn)
	}
	return w.ueCheckPushed(want)
}

// ---- AMF callbacks ----------------------------------------------------------

// ueCallbackURL validates a callback URI given to the AMF and returns the
// address the in-process PCF serves it on (plain h2c, like the whole suite).
func (w *world) ueCallbackURL(uri string) (string, error) {
	prefix := fmt.Sprintf("https://%s:%d/", uePCFFQDN, w.port)
	if !strings.HasPrefix(uri, prefix) || !strings.Contains(uri, testSUPI) {
		return "", fmt.Errorf("callback URI %q, want prefix %q and the SUPI", uri, prefix)
	}
	return "http://" + w.addr + "/" + strings.TrimPrefix(uri, prefix), nil
}

func (w *world) uePost(uri, contentType string, body []byte) error {
	target, err := w.ueCallbackURL(uri)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), ueWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Correlation-Id", testCorrID)
	resp, err := plainClient.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", target, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	w.ue.notifyStatus = resp.StatusCode
	return nil
}

// ueNotify is N1MessageNotify to the callback of the latest subscription.
func (w *world) ueNotify(nas []byte) error {
	subs, _, _ := w.ue.snapshot()
	if len(subs) == 0 {
		return errors.New("the PCF never subscribed")
	}
	meta, err := json.Marshal(map[string]any{
		"n1NotifySubscriptionId": subs[len(subs)-1].n1ID,
		"n1MessageContainer": map[string]any{"n1MessageClass": "UPDP",
			"n1MessageContent": map[string]any{"contentId": "n1msg"}},
	})
	if err != nil {
		return err
	}
	ct, body, err := sbi.EncodeRelated("", []sbi.RelatedPart{
		{ContentType: "application/json", Body: meta},
		{ContentType: "application/vnd.3gpp.5gnas", ContentID: "n1msg", Body: nas},
	})
	if err != nil {
		return err
	}
	return w.uePost(subs[len(subs)-1].n1URI, ct, body)
}

// uePTI returns the PTI of the first or the latest Transfer.
func (w *world) uePTI(first bool) (byte, error) {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return 0, err
	}
	i := len(tr) - 1
	if first {
		i = 0
	}
	return tr[i].nas[0], nil
}

func (w *world) ueComplete(which string) error {
	pti, err := w.uePTI(which == "first")
	if err != nil {
		return err
	}
	return w.ueNotify([]byte{pti, 0x02})
}

func (w *world) ueReject(plmn string, upsc, order, cause int) error {
	if plmn != "00101" {
		return fmt.Errorf("unsupported PLMN %q", plmn)
	}
	pti, err := w.uePTI(false)
	if err != nil {
		return err
	}
	// Result IE (TS 24.501 §D.6.3): count, PLMN 001/01, UPSC, order, cause.
	ie := []byte{0x01, 0x00, 0xF1, 0x10, byte(upsc >> 8), byte(upsc), byte(order >> 8), byte(order), byte(cause)}
	return w.ueNotify(append([]byte{pti, 0x03, 0x00, byte(len(ie))}, ie...))
}

func (w *world) ueDefect(defect string) error {
	pti, err := w.uePTI(false)
	if err != nil {
		return err
	}
	unknown := pti + 1
	if unknown > 0xFE {
		unknown = 0x80
	}
	nas, ok := map[string][]byte{
		"an unknown PTI":          {unknown, 0x02},
		"the reserved PTI 0x00":   {0x00, 0x02},
		"an unknown message type": {pti, 0x55},
		"a length of one octet":   {pti},
	}[defect]
	if !ok {
		return fmt.Errorf("unknown defect %q", defect)
	}
	return w.ueNotify(nas)
}

func (w *world) ueFailureNotification(cause string) error {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return err
	}
	last := tr[len(tr)-1]
	if last.location == "" {
		return errors.New("the mock AMF issued no Location")
	}
	body, err := json.Marshal(map[string]any{"cause": cause, "n1n2MsgDataUri": last.location})
	if err != nil {
		return err
	}
	return w.uePost(last.failureURI, "application/json", body)
}

func (w *world) ueNotificationStatus(want int) error {
	if w.ue.notifyStatus != want {
		return fmt.Errorf("notification answered %d, want %d", w.ue.notifyStatus, want)
	}
	return nil
}

// ---- delivery state and logs ------------------------------------------------

func (w *world) ueState(want string, within time.Duration) error {
	return ueEventually(within, func() error {
		st, ok := w.srv.UEPolicyDeliveryStatus(testSUPI)
		if !ok || st.State != want {
			return fmt.Errorf("delivery state %q (present %v), want %q", st.State, ok, want)
		}
		return nil
	})
}

func (w *world) ueStateIs(want string) error { return w.ueState(want, ueWait) }

// ueBoundedRetryTime covers every retry plus the request time.
func (w *world) ueUndeliveredBounded() error {
	return w.ueState(server.UEPolicyUndelivered, (ueRetryLimit+1)*ueRetryBackoff+2*time.Second)
}

func (w *world) ueStillInProgress() error {
	st, ok := w.srv.UEPolicyDeliveryStatus(testSUPI)
	if !ok || st.State != server.UEPolicyInProgress {
		return fmt.Errorf("delivery state %q (present %v), want in progress", st.State, ok)
	}
	return nil
}

func (w *world) ueFinished() error { return w.ueStateIs(server.UEPolicyRejected) }

func (w *world) ueLogged(want map[string]any) error {
	return ueEventually(ueWait, func() error {
		recs, err := w.logRecords()
		if err != nil {
			return err
		}
	next:
		for _, r := range recs {
			for k, v := range want {
				if r[k] != v {
					continue next
				}
			}
			return nil
		}
		return fmt.Errorf("no log line with %v", want)
	})
}

func (w *world) ueWarnUndelivered() error {
	return w.ueLogged(map[string]any{"level": "WARN", "procedure": "UEPolicyDelivery",
		"result": "FAILURE", "supi": testSUPI, "msg": "UE policy undelivered, it is sent at the next Create"})
}

func (w *world) ueWarnRejected(order, cause int) error {
	return w.ueLogged(map[string]any{"level": "WARN", "procedure": "UEPolicyDelivery", "upsi": "00101-1",
		"instruction_order": float64(order), "upd_cause": float64(cause)})
}

// ueAssociationExists checks the delivery still belongs to the association; the
// resource itself is deleted after the scenario, which must answer 204.
func (w *world) ueAssociationExists() error {
	if len(w.ue.assocIDs) == 0 {
		return errors.New("no UE policy association")
	}
	id := w.ue.assocIDs[len(w.ue.assocIDs)-1]
	st, ok := w.srv.UEPolicyDeliveryStatus(testSUPI)
	if !ok || st.PolAssoID != id {
		return fmt.Errorf("delivery status %+v (present %v), want association %s", st, ok, id)
	}
	w.ue.mustExist = append(w.ue.mustExist, id)
	return nil
}

// ueAfterScenario runs the deferred checks of a UE policy scenario.
func (w *world) ueAfterScenario() error {
	if w.ue == nil {
		return nil
	}
	var errs []error
	for _, id := range w.ue.mustExist {
		if err := w.do(http.MethodDelete, ueCreatePath+"/"+id, nil, ""); err != nil {
			errs = append(errs, err)
		} else if w.status != http.StatusNoContent {
			errs = append(errs, fmt.Errorf("association %s did not exist: DELETE answered %d", id, w.status))
		}
	}
	w.ue.mu.Lock()
	defer w.ue.mu.Unlock()
	for _, e := range w.ue.mockErrs {
		errs = append(errs, errors.New(e))
	}
	return errors.Join(errs...)
}

// ---- registration -----------------------------------------------------------

func registerUEPolicySteps(sc *godog.ScenarioContext, w *world) {
	sc.After(func(ctx context.Context, _ *godog.Scenario, scErr error) (context.Context, error) {
		if scErr != nil {
			return ctx, nil // keep the first failure
		}
		return ctx, w.ueAfterScenario()
	})

	sc.Step(`^a PCF instance with short UE policy delivery timers$`, w.uePCFShortTimers)
	sc.Step(`^a mock NRF that returns the mock AMF profile for its NF instance ID$`, w.ueMockNRF)
	sc.Step(`^the NRF profile list also holds another AMF instance listed first$`, w.ueOtherAMFListedFirst)
	sc.Step(`^a URSP default rule is configured for DNN "([^"]*)" with precedence (\d+)$`, w.ueDefaultRule)

	sc.Step(`^the mock AMF answers the first Transfer with 409 "([^"]*)" and retryAfter (\d+) second$`,
		func(cause string, after int) error {
			return w.ueFirstReply(ueReply{status: http.StatusConflict, cause: cause, retryAfter: after})
		})
	sc.Step(`^the mock AMF answers the first Transfer with status (\d+) and cause "([^"]*)"$`,
		func(status int, cause string) error { return w.ueFirstReply(ueReply{status: status, cause: cause}) })
	sc.Step(`^the mock AMF answers the first Transfer with 202 "ATTEMPTING_TO_REACH_UE" and a Location$`,
		func() error { return w.ueFirstReply(ueReply{accepted: true}) })
	sc.Step(`^the mock AMF answers the next Transfer with 200$`,
		func() error { return w.ueFirstReply(ueReply{status: http.StatusOK}) })
	sc.Step(`^the mock AMF answers every Transfer with "([^"]*)"$`, w.ueEveryTransfer)
	sc.Step(`^the mock AMF answers every Transfer with status (\d+)$`, w.ueEveryTransfer)
	sc.Step(`^the mock AMF answers every Transfer with 200$`, func() error { return w.ueEveryTransfer("200") })
	sc.Step(`^the mock AMF answers every Transfer with 202 "ATTEMPTING_TO_REACH_UE" and a Location$`,
		func() error {
			return w.ueSetReplies(func(u *uePolicyWorld) { u.defReply = ueReply{accepted: true} })
		})
	sc.Step(`^the NRF does not know the serving AMF$`, func() error {
		return w.ueSetReplies(func(u *uePolicyWorld) { u.amfUnknown = true })
	})
	sc.Step(`^the NRF is unreachable$`, w.ueNRFUnreachable)
	sc.Step(`^the mock AMF is unreachable$`, w.ueAMFUnreachable)
	sc.Step(`^the mock AMF answers 503 to every Subscribe$`, func() error {
		return w.ueSetReplies(func(u *uePolicyWorld) { u.subStatus = http.StatusServiceUnavailable })
	})
	sc.Step(`^the PCF has no URSP rule for the SUPI$`, w.ueNoRule)
	sc.Step(`^the mock UDR holds a URSP override for the SUPI with DNN "([^"]*)" and precedence (\d+)$`, w.ueUDROverride)
	sc.Step(`^the mock UDR holds no UE policy data for the SUPI$`, w.ueUDRNoData)
	sc.Step(`^the URSP rules of the SUPI change$`, w.ueRulesChange)

	sc.Step(`^the AMF creates a UE policy association with all push attributes$`, w.ueCreatePush)
	sc.Step(`^the AMF creates a UE policy association without "([^"]*)"$`, w.ueCreateWithout)
	sc.Step(`^the AMF creates a UE policy association with all push attributes and servingPlmn as "([^"]*)"$`, w.ueCreateServingPlmn)
	sc.Step(`^the AMF creates a new UE policy association for the same SUPI$`, w.ueCreateNew)
	sc.Step(`^the AMF creates a new UE policy association for the same SUPI before the UE answers$`, w.ueCreateBeforeAnswer)
	sc.Step(`^the AMF deletes the UE policy association$`, w.ueDelete)
	sc.Step(`^the PCF responds with status (\d+) and a Location header$`, w.ueStatusAndLocation)
	sc.Step(`^the 201 body has no "([^"]*)"$`, w.bodyHasNo)
	sc.Step(`^the 201 body carries "uePolicy" byte-identical to the legacy encoding with PTI 0x80$`, w.ueLegacyContainer)

	sc.Step(`^the mock AMF receives one N1N2MessageSubscribe with n1MessageClass "([^"]*)" and a n1NotifyCallbackUri$`, w.ueOneSubscribe)
	sc.Step(`^the mock AMF receives one N1N2MessageTransfer after the Subscribe$`, w.ueTransferAfterSubscribe)
	sc.Step(`^the mock AMF receives one N1N2MessageTransfer$`, w.ueOneTransfer)
	sc.Step(`^the Transfer is multipart/related with n1MessageClass "([^"]*)" and a n1n2FailureTxfNotifURI$`, w.ueTransferShape)
	sc.Step(`^the Transfer has no "([^"]*)"$`, w.ueTransferHasNo)
	sc.Step(`^the binary part has content type "([^"]*)" and is a MANAGE UE POLICY COMMAND$`, w.ueBinaryIsCommand)
	sc.Step(`^the PTI of the command is between 0x80 and 0xFE$`, w.uePTIInRange)
	sc.Step(`^the mock AMF receives no N1N2MessageSubscribe and no N1N2MessageTransfer for (\d+) times T3501$`, w.ueNothingSent)
	sc.Step(`^the mock AMF receives no N1N2MessageTransfer$`, w.ueNoTransfer)
	sc.Step(`^the mock AMF receives no further N1N2MessageTransfer for (\d+) times T3501$`, w.ueNoFurtherTransfer)
	sc.Step(`^the mock AMF received exactly (\d+) Transfers? after (\d+) times T3501$`, w.ueExactlyAfter)
	sc.Step(`^the mock AMF received exactly (\d+) Transfers$`, w.ueExactly)
	sc.Step(`^the mock AMF receives exactly (\d+) Transfers within (\d+) times T3501$`, w.ueFiveWithin)
	sc.Step(`^the number of Transfers equals the first attempt plus the retry limit$`, w.ueFirstPlusRetries)
	sc.Step(`^all Transfers carry the same PTI$`, w.ueSamePTI)
	sc.Step(`^all Transfers carry the same PTI and the same container$`, w.ueSameContent)
	sc.Step(`^both Transfers carry the same PTI and the same container$`, w.ueSameContent)
	sc.Step(`^consecutive Transfers are at least T3501 apart$`, w.ueSpacedByT3501)
	sc.Step(`^the mock AMF receives a second Transfer not earlier than (\d+) second after the first$`, w.ueSecondNotEarlier)
	sc.Step(`^the mock AMF receives a second Transfer$`, w.ueSecondTransfer)
	sc.Step(`^the mock AMF receives no immediate second Transfer within half of T3501$`, w.ueNoImmediateSecond)
	sc.Step(`^the mock AMF received at least one N1N2MessageSubscribe for the current UE context$`, w.ueSubscribedForCurrentContext)
	sc.Step(`^T3501 expires once$`, w.ueT3501ExpiresOnce)
	sc.Step(`^the retransmitted Transfer carries the PTI of the first Transfer$`, w.ueRetransmittedPTI)
	sc.Step(`^the mock AMF receives a second Transfer with a different PTI and the new content$`, w.ueSecondDifferent)
	sc.Step(`^the mock AMF receives a T3501 retransmission with the original PTI$`, w.ueRetransmissionOriginalPTI)
	sc.Step(`^the mock AMF receives one N1N2MessageUnSubscribe for the subscription it issued$`, w.ueOneUnsubscribe)
	sc.Step(`^the pushed UE policy holds the rule for DNN "([^"]*)" and not the rule for DNN "([^"]*)"$`, w.uePushedUDRRule)
	sc.Step(`^the pushed UE policy holds the configured default rule for DNN "([^"]*)"$`, w.uePushedDefaultRule)

	sc.Step(`^the mock AMF notifies MANAGE UE POLICY COMPLETE with the (same|first) PTI$`, w.ueComplete)
	sc.Step(`^the mock AMF notifies MANAGE UE POLICY COMMAND REJECT with the same PTI, PLMN "([^"]*)", UPSC (\d+), failed instruction order (\d+) and cause (\d+)$`, w.ueReject)
	sc.Step(`^the mock AMF notifies a UE policy container with (.+)$`, w.ueDefect)
	sc.Step(`^the mock AMF posts a failure notification "([^"]*)" to the n1n2FailureTxfNotifURI with that Location as n1n2MsgDataUri$`, w.ueFailureNotification)
	sc.Step(`^the notification is answered with status (\d+)$`, w.ueNotificationStatus)

	sc.Step(`^the delivery for the SUPI is marked "([^"]*)"$`, w.ueStateIs)
	sc.Step(`^the delivery for the SUPI becomes "([^"]*)"$`, w.ueStateIs)
	sc.Step(`^the delivery for the SUPI becomes "undelivered" within the bounded retry time$`, w.ueUndeliveredBounded)
	sc.Step(`^the delivery for the SUPI is still "in progress"$`, w.ueStillInProgress)
	sc.Step(`^the delivery for the SUPI is finished$`, w.ueFinished)
	sc.Step(`^the PCF logs a WARN for the undelivered UE policy$`, w.ueWarnUndelivered)
	sc.Step(`^the PCF logs a WARN with the UPSI, instruction order (\d+) and UPD cause (\d+)$`, w.ueWarnRejected)
	sc.Step(`^the UE policy association still exists$`, w.ueAssociationExists)
}
