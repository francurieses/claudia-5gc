package main

// sdm_notify_get_steps_test.go - godog runner for the @sdm-notify-get scenarios
// of ../../tests/features/sdm_modification_notification.feature: the production
// Nudm_SDM_Get client and N2/SMF sender of package main behind the real SBI
// callback, against a TLS UDM (or SEPP, roaming) peer that fails the re-fetch.
// Ref: TS 29.503 §5.2.2.2, §5.2.2.5.2; TS 29.500 §6.1.4.3.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"github.com/ishidawataru/sctp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/roaming"
	amfsbi "github.com/francurieses/claudia-5gc/nf/amf/internal/sbi"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

const (
	sngSUPI = "imsi-001010000000001"
	sngProc = "SdmModificationNotification"
)

type sngTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

func (t *sngTimer) Stop() bool { t.stopped = true; return true }

type sngWorld struct {
	udm     *httptest.Server
	smf     *scsSMF
	cb      *httptest.Server
	ue      *amfctx.UEContext
	roaming bool

	mu       sync.Mutex
	failure  string
	requests []string // "path target-apiRoot" of every UDM request
	n2       int
	timers   []*sngTimer

	before   float64
	snapshot string
	status   int
	body     string
}

func sngFailures() float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues("AMF", sngProc, "FAILURE"))
}

func (w *sngWorld) close() {
	if w.cb != nil {
		w.cb.Close()
	}
	if w.udm != nil {
		w.udm.Close()
	}
	if w.smf != nil {
		w.smf.srv.Close()
	}
}

func (w *sngWorld) serveUDM(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.requests = append(w.requests, r.URL.Path+" "+r.Header.Get(roaming.TargetAPIRootHeader))
	failure := w.failure
	w.mu.Unlock()
	status := http.StatusNotFound
	switch {
	case strings.HasPrefix(failure, "500"):
		status = http.StatusInternalServerError
	case failure == "no answer before the client timeout":
		<-r.Context().Done()
		return
	}
	rw.Header().Set("Content-Type", "application/problem+json")
	rw.WriteHeader(status)
	_, _ = fmt.Fprintf(rw, `{"status":%d,"cause":"SYSTEM_FAILURE"}`, status)
}

func (w *sngWorld) dump() string {
	w.ue.Lock()
	defer w.ue.Unlock()
	return fmt.Sprintf("%v %v %v %v %v %v %q %v", w.ue.State, w.ue.AllowedNSSAI, w.ue.SubscribedNSSAI,
		w.ue.DefaultNSSAI, w.ue.SubscribedAMBR, w.ue.AMData, w.ue.GPSI, w.ue.UEAMBRSentToRAN)
}

func (w *sngWorld) given(who, failure string) error {
	w.failure, w.roaming = failure, who == "a roaming"
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	profile, err := capability.NewProfile(capability.ReleaseConfig{Profile: "rel19"}, func(string) string { return "" })
	if err != nil {
		return err
	}
	w.udm = httptest.NewUnstartedServer(http.HandlerFunc(w.serveUDM))
	w.udm.EnableHTTP2 = true
	w.udm.StartTLS()
	hc := w.udm.Client()
	hc.Timeout = 200 * time.Millisecond
	addr := strings.TrimPrefix(w.udm.URL, "https://")
	udm := &HTTPUDMClient{address: addr, client: hc, profile: profile, logger: logger}

	w.smf = newSCSSMF()
	smf := &HTTPSMFClient{address: strings.TrimPrefix(w.smf.srv.URL, "https://"),
		client: w.smf.srv.Client(), profile: profile, logger: logger}

	mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01"}, nil, nil, logger)
	ngapSrv := amfngap.NewServer("", mgr, nil, amfngap.AMFConfig{MCC: "001", MNC: "01"}, logger)
	sender := &NGAPSenderWithSMF{ngap: ngapSrv, smf: smf}
	reg := procedures.NewRegistrationHandler(mgr, nil, udm, nil, "amf-001", "001", "01", logger)
	reg.WithAMDataSpecLiteral(true)
	reg.WithNSSAASpecLiteral(true)
	h := nasmsg.NewHandler(sender, reg, logger)
	h.SetTimerSchedulerForTest(func(d time.Duration, f func()) amfctx.TimerStopper {
		w.mu.Lock()
		defer w.mu.Unlock()
		t := &sngTimer{d: d, f: f}
		w.timers = append(w.timers, t)
		return t
	})
	ngapSrv.SetNASHandler(h)

	ue := mgr.AllocateUEContext(1)
	mgr.SetSUPI(ue, sngSUPI)
	slice := []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}
	ue.AllowedNSSAI, ue.SubscribedNSSAI, ue.DefaultNSSAI = slice, slice, slice
	ue.SubscribedAMBR.UL, ue.SubscribedAMBR.DL = 1_000_000, 2_000_000
	ue.UEAMBRSentToRAN = true
	ue.AMData = &amfctx.AMData{}
	ue.RANUENGAPId = 1
	ue.State = amfctx.GMMRegistered
	ue.SetCMState(amfctx.CMConnected)
	ue.SetSDMSubscriptionID("sdm-1")
	if w.roaming {
		ue.SetHomeRoute(&roaming.Route{ViaSEPP: addr, UDMAPIRoot: "https://udm.home.example",
			HomePLMN: roaming.PLMN{MCC: "001", MNC: "01"}, ServingPLMN: roaming.PLMN{MCC: "001", MNC: "02"}})
		udm.address = "local-udm.invalid:1" // a roaming fetch never goes to the local UDM
	}
	const gnbAddr = "10.0.0.1:38412"
	gnb := &amfngap.GNBContext{Name: "gnb", UEs: map[int64]*amfctx.UEContext{1: ue},
		IdleUEs: map[int64]*amfctx.UEContext{}}
	gnb.SetTransportForTest(gnbAddr, func(pdu []byte, _ *sctp.SndRcvInfo) (int, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.n2++
		return len(pdu), nil
	})
	ngapSrv.AddGNBForTest(gnbAddr, gnb)
	ngapSrv.CompleteNGSetupForTest(gnb)
	ue.GNBAddr = gnbAddr
	w.ue = ue
	w.snapshot = w.dump()

	sbiSrv, err := amfsbi.New(amfsbi.Config{Address: "127.0.0.1:0"}, mgr, logger)
	if err != nil {
		return err
	}
	sbiSrv.SetProfile(profile)
	sbiSrv.SetSDMChangeHandler(h.HandleSDMChange)
	w.cb = httptest.NewServer(sbiSrv.HTTPHandler())
	return nil
}

func (w *sngWorld) barrier() error {
	done := make(chan struct{})
	w.ue.EnqueueSerial(func() { close(done) })
	select {
	case <-done:
		return nil
	case <-time.After(smrWait):
		return fmt.Errorf("UE serial queue did not drain")
	}
}

func (w *sngWorld) notify() error {
	body := `{"subscriptionId":"sdm-1","notifyItems":[{"resourceId":"https://udm/nudm-sdm/v2/` + sngSUPI +
		`/am-data","changes":[{"op":"REPLACE","path":"/nssai","newValue":{}}]}]}`
	resp, err := w.cb.Client().Post(w.cb.URL+amfsbi.UDMSDMCallbackPath, "application/json",
		bytes.NewReader([]byte(body)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	w.status, w.body = resp.StatusCode, string(raw)
	return w.barrier()
}

func (w *sngWorld) emptyAnswer() error {
	if w.status != http.StatusNoContent || w.body != "" {
		return fmt.Errorf("answer %d %q", w.status, w.body)
	}
	return nil
}

func (w *sngWorld) udmRequests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.requests...)
}

// attempts fires the retry timers until none is left, checking the backoff.
func (w *sngWorld) attempts(n int) error {
	for fired := 0; ; fired++ {
		w.mu.Lock()
		var t *sngTimer
		if fired < len(w.timers) {
			t = w.timers[fired]
		}
		w.mu.Unlock()
		if t == nil {
			break
		}
		if fired >= n {
			return fmt.Errorf("more than %d retries scheduled", n-1)
		}
		if want := time.Duration(fired+1) * nasmsg.SDMRefreshBackoff; t.d != want || t.stopped {
			return fmt.Errorf("retry %d after %s (stopped=%v), want %s", fired+1, t.d, t.stopped, want)
		}
		t.f()
		if err := w.barrier(); err != nil {
			return err
		}
	}
	reqs := w.udmRequests()
	if len(reqs) != n {
		return fmt.Errorf("%d Nudm_SDM_Get attempts, want %d: %v", len(reqs), n, reqs)
	}
	want := "/nudm-sdm/v2/" + sngSUPI + "/am-data "
	if w.roaming {
		want += "https://udm.home.example"
	}
	for _, r := range reqs {
		if r != want {
			return fmt.Errorf("request %q, want %q", r, want)
		}
	}
	return nil
}

func (w *sngWorld) unchanged() error {
	if got := w.dump(); got != w.snapshot {
		return fmt.Errorf("UE context changed:\n%s\n%s", w.snapshot, got)
	}
	return nil
}

func (w *sngWorld) nothingSent() error {
	creates, other := w.smf.seen()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n2 != 0 || len(creates)+len(other) != 0 {
		return fmt.Errorf("%d NGAP messages, SMF requests %v %v", w.n2, creates, other)
	}
	return nil
}

func (w *sngWorld) counted(n int, proc, result string) error {
	if proc != sngProc || result != "FAILURE" {
		return fmt.Errorf("unexpected counter %s/%s", proc, result)
	}
	if got := sngFailures() - w.before; got != float64(n) {
		return fmt.Errorf("counted %v times, want %d", got, n)
	}
	return nil
}

func initSDMNotifyGetSteps(sc *godog.ScenarioContext) {
	w := &sngWorld{}
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = sngWorld{before: sngFailures()}
		return ctx, nil
	})
	sc.After(func(ctx context.Context, _ *godog.Scenario, _ error) (context.Context, error) {
		w.close()
		return ctx, nil
	})
	sc.Step(`^(a non-roaming|a roaming) UE whose UDM answers the am-data Get with (.+)$`, w.given)
	sc.Step(`^the UDM notifies a REPLACE of "/nssai" for the current SDM subscription$`, w.notify)
	sc.Step(`^the SDM callback answer is 204 with an empty body$`, w.emptyAnswer)
	sc.Step(`^the AMF makes (\d+) Nudm_SDM_Get attempts and then gives up$`, w.attempts)
	sc.Step(`^the stored am-data and Allowed NSSAI are unchanged$`, w.unchanged)
	sc.Step(`^the AMF sends no NGAP or NAS message and no SM context request$`, w.nothingSent)
	sc.Step(`^the AMF counts (\d+) "([^"]+)" procedure with result "([^"]+)"$`, w.counted)
}

func TestSDMNotifyGetFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: initSDMNotifyGetSteps,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{"../../tests/features/sdm_modification_notification.feature"},
			Tags:     "@sdm-notify-get",
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("godog scenarios failed")
	}
}
