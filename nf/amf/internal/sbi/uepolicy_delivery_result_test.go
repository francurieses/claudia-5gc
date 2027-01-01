package sbi

// uepolicy_delivery_result_test.go - a container accepted with 200 and not
// delivered is notified, one delivery has one terminal result, and the
// notification queue is bounded and stops with the server
// (TS 29.518 §5.2.2.3.2, §6.1.6.2.30).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

type uepFailSender struct{ nasmsg.Sender }

func (uepFailSender) SendDownlinkNASTransport(*amfctx.UEContext, []byte) error {
	return errors.New("ngap down")
}

func uepCount(proc, result string) float64 {
	return testutil.ToFloat64(metrics.ProcedureTotal.WithLabelValues(nfName, proc, result))
}

func TestUPDPTransfer_AcceptedThenNotDelivered(t *testing.T) {
	for _, removed := range []bool{false, true} {
		pcf := newUEPConsumer(t)
		srv, mgr := newTestServer(t)
		srv.SetCallbackClient(pcf.srv.Client())
		h := nasmsg.NewHandler(uepFailSender{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
		srv.SetUEPolicyDeliverer(h)
		ue := uepRegisteredUE(mgr, amfctx.CMConnected)
		gate := make(chan struct{})
		ue.EnqueueSerial(func() { <-gate })
		ok, failed := uepCount(procUEPolicy, "OK"), uepCount(procUEPolicy, "FAILURE")

		ct, body := updpBody(t, uepContainer, pcf.srv.URL+"/fail")
		resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
		}
		if removed {
			mgr.Remove(context.Background(), ue)
		}
		close(gate)

		got := pcf.wait(t, 1)
		var n N1N2MsgTxfrFailureNotification
		if err := json.Unmarshal(got[0].body, &n); err != nil {
			t.Fatal(err)
		}
		if n.Cause != "FAILURE_CAUSE_UNSPECIFIED" || n.N1n2MsgDataURI != "http:" {
			t.Errorf("removed=%v: notification = %+v", removed, n)
		}
		if o, f := uepCount(procUEPolicy, "OK")-ok, uepCount(procUEPolicy, "FAILURE")-failed; o != 0 || f != 1 {
			t.Errorf("removed=%v: OK=%v FAILURE=%v, want 0/1", removed, o, f)
		}
	}
}

func TestUEPolicy_OnlyTheDeliveryCountsAsUEPolicyDelivery(t *testing.T) {
	srv, mgr := newTestServer(t)
	srv.SetPager(&fakePager{})
	uepWireDeliverer(srv)
	uepRegisteredUE(mgr, amfctx.CMIdle)
	ok := uepCount(procUEPolicy, "OK")
	sub, unsub := uepCount("UEPolicySubscribe", "OK"), uepCount("UEPolicyUnsubscribe", "REJECT")

	uepDo(t, srv, http.MethodPost, uepN1N2Path+"/subscriptions", "application/json",
		[]byte(`{"n1MessageClass":"UPDP","n1NotifyCallbackUri":"https://pcf/cb"}`))
	uepDo(t, srv, http.MethodDelete, uepN1N2Path+"/subscriptions/none", "", nil)
	ct, body := updpBody(t, uepContainer, "")
	uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)

	if d := uepCount(procUEPolicy, "OK") - ok; d != 0 {
		t.Errorf("UEPolicyDelivery OK = %v before anything reached the UE", d)
	}
	if uepCount("UEPolicySubscribe", "OK")-sub != 1 || uepCount("UEPolicyUnsubscribe", "REJECT")-unsub != 1 {
		t.Error("subscribe/unsubscribe not counted under their own labels")
	}
}

func TestUEPolicyNotifications_CancelledOnShutdown(t *testing.T) {
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	pcf := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		select {
		case <-r.Context().Done():
			close(cancelled)
		case <-release:
		}
	}))
	defer pcf.Close()
	defer close(release)
	srv, mgr := newTestServer(t)
	srv.SetCallbackClient(pcf.Client())
	ue := uepRegisteredUE(mgr, amfctx.CMConnected)
	ue.AddN1Subscription(amfctx.N1Subscription{ID: "s", Class: n1ClassUPDP, CallbackURI: pcf.URL})
	srv.NotifyUEPolicy(context.Background(), ue, uepContainer)
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	go func() { _ = srv.Start(ctx) }()
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("notification not cancelled at shutdown")
	}
}
