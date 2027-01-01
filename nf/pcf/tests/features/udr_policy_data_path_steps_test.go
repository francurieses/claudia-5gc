//go:build functional

// Step definitions of udr_policy_data_path.feature: the PCF's real HTTPUDRClient
// against a mock UDR served by a real http.ServeMux. The "old" UDR registers only
// the deprecated routes, so its 404 on the canonical path is the genuine Go
// text/plain one. Ref: TS 29.519 §5.2.4, §5.2.5.
package features_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"

	"github.com/cucumber/godog"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/policy"
	"github.com/francurieses/claudia-5gc/nf/pcf/internal/server"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/types"
)

// udrMock is the per-scenario mock UDR; mu guards everything the handlers touch.
type udrMock struct {
	srv *httptest.Server

	mu         sync.Mutex
	requests   []string // "METHOD path query"
	supi       string
	hasData    bool
	failAll    int // status answered to every request, 0 = off
	failPut    int // status answered to PUT sm-data, 0 = off
	noSMWrite  bool
	storedData []byte // body of the last accepted PUT sm-data
}

func (m *udrMock) close() {
	if m != nil && m.srv != nil {
		m.srv.Close()
	}
}

// udrUEPolicyRules is the per-subscriber UE policy set of the mock UDR.
func udrUEPolicyRules() []types.URSPRule {
	dnn := "ims"
	return []types.URSPRule{{
		Precedence:          10,
		TrafficDescriptor:   types.TrafficDescriptor{DNNs: []string{dnn}},
		RouteSelDescriptors: []types.RouteSelectionDescriptor{{Precedence: 1, DNN: &dnn}},
	}}
}

func udrJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func udrProblem(w http.ResponseWriter, status int, cause string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "cause": cause})
}

// register adds the three policy-data routes under prefix ("ues/" is canonical).
func (m *udrMock) register(mux *http.ServeMux, prefix string) {
	base := "/nudr-dr/v2/policy-data/" + prefix + "{ueId}/"
	get := func(body func() any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if !m.hasData || r.PathValue("ueId") != m.supi {
				udrProblem(w, http.StatusNotFound, "DATA_NOT_FOUND")
				return
			}
			udrJSON(w, body())
		}
	}
	mux.HandleFunc("GET "+base+"ue-policy-set", get(func() any {
		return types.PolicySubscription{ID: "ue-set", SUPI: m.supi, Rules: udrUEPolicyRules()}
	}))
	mux.HandleFunc("GET "+base+"sm-data", get(func() any {
		return types.SmPolicyData{SUPI: m.supi, SmPolicySnssaiData: map[string]types.SmPolicySnssaiData{
			"1": {SNSSAI: types.SNSSAI{SST: 1}, SmPolicyDnnData: map[string]types.SmPolicyDnnData{
				"internet": {DNN: "internet", FiveQI: 7},
			}},
		}}
	}))
	mux.HandleFunc("PUT "+base+"sm-data", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		m.mu.Lock()
		defer m.mu.Unlock()
		switch {
		case err != nil:
			udrProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT")
		case m.noSMWrite:
			http.NotFound(w, r)
		case m.failPut != 0:
			udrProblem(w, m.failPut, "SYSTEM_FAILURE")
		default:
			m.storedData = body
			w.WriteHeader(http.StatusNoContent)
		}
	})
}

// attachUDR points the PCF's real UDR client at url, under the scenario profile.
// It runs before the first request reaches the PCF.
func (w *world) attachUDR(url string, client *http.Client) error {
	if err := w.start(); err != nil {
		return err
	}
	p, err := capability.NewProfile(capability.ReleaseConfig{Profile: w.profile}, func(string) string { return "" })
	if err != nil {
		return fmt.Errorf("release profile %q: %w", w.profile, err)
	}
	logger := slog.New(slog.NewJSONHandler(w.logs, nil)).With("nf", "PCF")
	w.srv.WithUDRClient(server.NewHTTPUDRClient(url, client).WithFeatures(p, logger))
	return nil
}

func (w *world) newUDRMock(kind, supi string, hasData bool) error {
	if err := w.serveUDRMock(kind, supi, hasData); err != nil {
		return err
	}
	return w.attachUDR(w.udr.srv.URL, w.udr.srv.Client())
}

// serveUDRMock starts the mock UDR without attaching the PCF to it.
func (w *world) serveUDRMock(kind, supi string, hasData bool) error {
	m := &udrMock{supi: supi, hasData: hasData}
	mux := http.NewServeMux()
	switch kind {
	case "new":
		m.register(mux, "ues/")
		m.register(mux, "")
	case "old":
		m.register(mux, "")
	default:
		return fmt.Errorf("unknown mock UDR kind %q", kind)
	}
	m.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.requests = append(m.requests, r.Method+" "+r.URL.EscapedPath()+" "+r.URL.RawQuery)
		fail := m.failAll
		m.mu.Unlock()
		if fail != 0 {
			udrProblem(rw, fail, "SYSTEM_FAILURE")
			return
		}
		mux.ServeHTTP(rw, r)
	}))
	m.srv.EnableHTTP2 = true
	m.srv.StartTLS()
	w.udr = m
	return nil
}

func (w *world) udrUnreachable() error {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	url, client := srv.URL, srv.Client()
	srv.Close()
	return w.attachUDR(url, client)
}

func (w *world) udrSet(set func(m *udrMock)) error {
	if w.udr == nil {
		return errors.New("no mock UDR in this scenario")
	}
	w.udr.mu.Lock()
	defer w.udr.mu.Unlock()
	set(w.udr)
	return nil
}

func (w *world) udrReceivedExactly(table *godog.Table) error {
	if w.udr == nil || len(table.Rows) < 2 {
		return errors.New("needs a mock UDR and at least one expected request")
	}
	var want []string
	for _, row := range table.Rows[1:] {
		want = append(want, row.Cells[0].Value+" "+row.Cells[1].Value+" "+row.Cells[2].Value)
	}
	w.udr.mu.Lock()
	defer w.udr.mu.Unlock()
	if !slices.Equal(w.udr.requests, want) {
		return fmt.Errorf("mock UDR requests:\n%q\nwant:\n%q", w.udr.requests, want)
	}
	return nil
}

func (w *world) udrStored5QI(want int) error {
	if w.udr == nil {
		return errors.New("no mock UDR in this scenario")
	}
	w.udr.mu.Lock()
	defer w.udr.mu.Unlock()
	var data types.SmPolicyData
	if err := json.Unmarshal(w.udr.storedData, &data); err != nil {
		return fmt.Errorf("no stored SM policy data (%q): %w", w.udr.storedData, err)
	}
	if data.SUPI != w.udr.supi && w.udr.supi != "" {
		return fmt.Errorf("stored supi %q, want %q", data.SUPI, w.udr.supi)
	}
	for _, s := range data.SmPolicySnssaiData {
		for _, d := range s.SmPolicyDnnData {
			if d.FiveQI == want {
				return nil
			}
		}
	}
	return fmt.Errorf("stored SM policy data has no 5qi %d: %s", want, w.udr.storedData)
}

// uePolicyEncodings returns the delivered UE policy, the encoding of the UDR rule
// and the encoding of the configured default URSP.
func (w *world) uePolicyEncodings() (got, sub, def []byte, err error) {
	s, ok := w.obj["uePolicy"].(string)
	if !ok {
		return nil, nil, nil, fmt.Errorf("body has no uePolicy: %s", w.body)
	}
	if got, err = base64.StdEncoding.DecodeString(s); err != nil {
		return nil, nil, nil, fmt.Errorf("uePolicy is not base64: %w", err)
	}
	plmn := w.cfg.PLMN.MCC + w.cfg.PLMN.MNC
	if sub, err = policy.EncodeURSPRules(udrUEPolicyRules(), plmn); err != nil {
		return nil, nil, nil, err
	}
	// The default is the Background rule: precedence 255, match-all, no route descriptor.
	def, err = policy.EncodeURSPRules([]types.URSPRule{{
		Precedence:        255,
		TrafficDescriptor: types.TrafficDescriptor{MatchAll: true},
	}}, plmn)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(sub) == 0 || len(def) == 0 || bytes.Equal(sub, def) {
		return nil, nil, nil, fmt.Errorf("reference encodings are not distinct: %x / %x", sub, def)
	}
	return got, sub, def, nil
}

func (w *world) deliveredSubscriberPolicy() error {
	got, sub, _, err := w.uePolicyEncodings()
	if err != nil {
		return err
	}
	if !bytes.Equal(got, sub) {
		return fmt.Errorf("uePolicy = %x, want the UDR rule %x", got, sub)
	}
	return nil
}

func (w *world) deliveredDefaultPolicy() error {
	got, _, def, err := w.uePolicyEncodings()
	if err != nil {
		return err
	}
	if !bytes.Equal(got, def) {
		return fmt.Errorf("uePolicy = %x, want the default URSP %x", got, def)
	}
	return nil
}

func (w *world) logsN36Failure(msg string) error {
	recs, err := w.logRecords()
	if err != nil {
		return err
	}
	for _, r := range recs {
		m, _ := r["msg"].(string)
		if r["interface"] == "N36" && r["result"] == "FAILURE" && strings.HasPrefix(m, msg) {
			return checkMandatory(r)
		}
	}
	return fmt.Errorf("no N36 FAILURE log %q in:\n%s", msg, w.logs.bytes())
}

func registerUDRPolicyDataPathSteps(sc *godog.ScenarioContext, w *world) {
	sc.Step(`^a mock "(new|old)" UDR holds policy data for "([^"]*)"$`, func(kind, supi string) error {
		return w.newUDRMock(kind, supi, true)
	})
	sc.Step(`^a mock "(new|old)" UDR holds no policy data$`, func(kind string) error {
		return w.newUDRMock(kind, testSUPI, false)
	})
	sc.Step(`^the UDR is unreachable$`, w.udrUnreachable)
	sc.Step(`^the mock UDR answers (\d+) on every policy-data request$`, func(s string) error {
		return w.udrSet(func(m *udrMock) { m.failAll = atoi(s) })
	})
	sc.Step(`^the mock UDR answers (\d+) to PUT sm-data$`, func(s string) error {
		return w.udrSet(func(m *udrMock) { m.failPut = atoi(s) })
	})
	sc.Step(`^the mock UDR has no sm-data write resource$`, func() error {
		return w.udrSet(func(m *udrMock) { m.noSMWrite = true })
	})
	sc.Step(`^the mock UDR received exactly these requests$`, w.udrReceivedExactly)
	sc.Step(`^the mock UDR stored SM policy data with 5qi (\d+)$`, func(s string) error { return w.udrStored5QI(atoi(s)) })
	sc.Step(`^the delivered UE policy is the per-subscriber one from the UDR$`, w.deliveredSubscriberPolicy)
	sc.Step(`^the delivered UE policy is the configured default URSP$`, w.deliveredDefaultPolicy)
	sc.Step(`^the PCF logs an N36 failure "([^"]*)"$`, w.logsN36Failure)
}
