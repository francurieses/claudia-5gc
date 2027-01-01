package sbi

// uepolicy_test.go - AMF side of UE Policy Delivery on Namf_Communication
// (TS 23.502 §4.2.4.3; TS 29.518 §5.2.2.3; docs/procedures/UEPolicyDelivery.md §7).

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	sharedsbi "github.com/francurieses/claudia-5gc/shared/sbi"
)

// uepDeliverer records the containers handed to N1.
type uepDeliverer struct {
	mu    sync.Mutex
	sent  [][]byte
	guard time.Duration
}

func (d *uepDeliverer) DeliverUEPolicy(_ context.Context, _ *amfctx.UEContext, c []byte, _ func(string)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sent = append(d.sent, c)
}
func (d *uepDeliverer) DeliverStoredUEPolicy(*amfctx.UEContext) {}
func (d *uepDeliverer) UEPolicyPagingGuard() time.Duration      { return d.guard }

func uepWireDeliverer(srv *Server) *uepDeliverer {
	d := &uepDeliverer{guard: time.Minute}
	srv.SetUEPolicyDeliverer(d)
	return d
}

const uepSUPI = "imsi-001010000000001"

var uepContainer = []byte{0x80, 0x01, 0x00, 0x02, 0xaa, 0xbb}

func updpBody(t *testing.T, container []byte, failureURI string) (string, []byte) {
	t.Helper()
	root := `{"n1MessageContainer":{"n1MessageClass":"UPDP","n1MessageContent":{"contentId":"n1msg"}},"n1n2FailureTxfNotifURI":"` + failureURI + `"}`
	ct, body, err := sharedsbi.EncodeRelated("", []sharedsbi.RelatedPart{
		{ContentType: "application/json", Body: []byte(root)},
		{ContentType: "application/vnd.3gpp.5gnas", ContentID: "n1msg", Body: container},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ct, body
}

func uepDo(t *testing.T, srv *Server, method, path, ct string, body []byte) (*http.Response, string) {
	t.Helper()
	ts := httptest.NewServer(srv.HTTPHandler())
	defer ts.Close()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

const uepN1N2Path = "/namf-comm/v1/ue-contexts/" + uepSUPI + "/n1-n2-messages"

func uepRegisteredUE(mgr *amfctx.Manager, cm amfctx.CMState) *amfctx.UEContext {
	ue := seedRegisteredUE(mgr, uepSUPI)
	ue.State = amfctx.GMMRegistered
	ue.CMState = cm
	return ue
}

func TestUPDPTransfer_IdleStoredWithLocation(t *testing.T) {
	srv, mgr := newTestServer(t)
	srv.SetPager(&fakePager{})
	uepWireDeliverer(srv)
	uepRegisteredUE(mgr, amfctx.CMIdle)
	ct, body := updpBody(t, uepContainer, "")
	resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)
	if resp.StatusCode != http.StatusAccepted || !strings.Contains(raw, CauseAttemptingToReachUE) {
		t.Fatalf("status=%d body=%s, want 202 ATTEMPTING_TO_REACH_UE", resp.StatusCode, raw)
	}
	if resp.Header.Get("Location") == "" {
		t.Fatal("202 without Location")
	}
}

func TestUPDPTransfer_RegistrationOngoing409(t *testing.T) {
	srv, mgr := newTestServer(t)
	srv.SetPager(&fakePager{})
	uepWireDeliverer(srv)
	ue := uepRegisteredUE(mgr, amfctx.CMConnected)
	ue.SetRegStage(amfctx.RegStageAcceptSent)
	ct, body := updpBody(t, uepContainer, "")
	resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(raw, "TEMPORARY_REJECT_REGISTRATION_ONGOING") ||
		!strings.Contains(raw, `"retryAfter"`) {
		t.Fatalf("status=%d body=%s, want 409 TEMPORARY_REJECT_REGISTRATION_ONGOING", resp.StatusCode, raw)
	}
}

func TestN1N2Subscribe_Created(t *testing.T) {
	srv, mgr := newTestServer(t)
	uepRegisteredUE(mgr, amfctx.CMConnected)
	resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path+"/subscriptions", "application/json",
		[]byte(`{"n1MessageClass":"UPDP","n1NotifyCallbackUri":"https://pcf/cb"}`))
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Location") == "" {
		t.Fatalf("status=%d body=%s, want 201 with Location", resp.StatusCode, raw)
	}
}

// uepConsumer is the PCF callback: it records the notifications.
type uepConsumer struct {
	mu     sync.Mutex
	got    []uepReceived
	status int
	srv    *httptest.Server
}

type uepReceived struct {
	ct   string
	body []byte
}

func newUEPConsumer(t *testing.T) *uepConsumer {
	t.Helper()
	c := &uepConsumer{status: http.StatusNoContent}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.got = append(c.got, uepReceived{r.Header.Get("Content-Type"), b})
		c.mu.Unlock()
		w.WriteHeader(c.status)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *uepConsumer) wait(t *testing.T, n int) []uepReceived {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.mu.Lock()
		got := append([]uepReceived(nil), c.got...)
		c.mu.Unlock()
		if len(got) >= n || time.Now().After(deadline) {
			time.Sleep(20 * time.Millisecond) // catch an extra one
			c.mu.Lock()
			defer c.mu.Unlock()
			if len(c.got) != n {
				t.Fatalf("notifications = %d, want %d", len(c.got), n)
			}
			return c.got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUPDPTransfer_ByState(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(mgr *amfctx.Manager, srv *Server)
		status int
		want   string
		sent   int
	}{
		{"connected", func(m *amfctx.Manager, _ *Server) { uepRegisteredUE(m, amfctx.CMConnected) }, 200, CauseN1N2TransferInitiated, 1},
		{"unknown", func(*amfctx.Manager, *Server) {}, 404, "CONTEXT_NOT_FOUND", 0},
		{"not registered", func(m *amfctx.Manager, _ *Server) {
			uepRegisteredUE(m, amfctx.CMConnected).State = amfctx.GMMDeregistered
		}, 504, CauseUENotReachable, 0},
		{"idle, no pager", func(m *amfctx.Manager, _ *Server) { uepRegisteredUE(m, amfctx.CMIdle) }, 504, CauseUENotReachable, 0},
		{"registration message in process", func(m *amfctx.Manager, _ *Server) {
			uepRegisteredUE(m, amfctx.CMConnected).BeginRegistrationMessage()
		}, 409, CauseRegistrationOngoing, 0},
	}
	for _, profile := range []string{"", "rel19"} {
		for _, tt := range tests {
			t.Run(tt.name+" "+profile, func(t *testing.T) {
				srv, mgr := newTestServer(t)
				if profile == "rel19" {
					srv.SetProfile(rel19Profile(t))
				}
				d := uepWireDeliverer(srv)
				tt.setup(mgr, srv)
				ct, body := updpBody(t, uepContainer, "")
				resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)
				if resp.StatusCode != tt.status || !strings.Contains(raw, tt.want) {
					t.Fatalf("status=%d body=%s, want %d %s", resp.StatusCode, raw, tt.status, tt.want)
				}
				if len(d.sent) != tt.sent || (tt.sent == 1 && !bytes.Equal(d.sent[0], uepContainer)) {
					t.Errorf("delivered = %x, want %d unchanged", d.sent, tt.sent)
				}
			})
		}
	}
}

func TestUPDPTransfer_BadBody400(t *testing.T) {
	ct, noPart, err := sharedsbi.EncodeRelated("", []sharedsbi.RelatedPart{{ContentType: "application/json",
		Body: []byte(`{"n1MessageContainer":{"n1MessageClass":"UPDP","n1MessageContent":{"contentId":"n1msg"}}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	badCT, good := updpBody(t, uepContainer, "")
	wrongID := bytes.Replace(good, []byte(`"contentId":"n1msg"`), []byte(`"contentId":"other"`), 1)
	for name, c := range map[string]struct {
		ct   string
		body []byte
	}{
		"no part":   {ct, noPart},
		"wrong id":  {badCT, wrongID},
		"truncated": {badCT, good[:len(good)/3]},
		"json only": {"application/json", []byte(`{"n1MessageContainer":{"n1MessageClass":"UPDP","n1MessageContent":{"contentId":"n1msg"}}}`)},
	} {
		t.Run(name, func(t *testing.T) {
			srv, mgr := newTestServer(t)
			d := uepWireDeliverer(srv)
			uepRegisteredUE(mgr, amfctx.CMConnected)
			resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path, c.ct, c.body)
			if resp.StatusCode != http.StatusBadRequest || len(d.sent) != 0 {
				t.Fatalf("status=%d body=%s sent=%d, want 400 and nothing sent", resp.StatusCode, raw, len(d.sent))
			}
		})
	}
}

func TestUPDPTransfer_StoredFailureNotification(t *testing.T) {
	for _, tt := range []struct{ name, cause string }{
		{"guard expiry", "UE_NOT_RESPONDING"},
		{"context removed", "FAILURE_CAUSE_UNSPECIFIED"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pcf := newUEPConsumer(t)
			srv, mgr := newTestServer(t)
			fp := &fakePager{}
			srv.SetPager(fp)
			srv.SetCallbackClient(pcf.srv.Client())
			d := uepWireDeliverer(srv)
			if tt.cause == "UE_NOT_RESPONDING" {
				d.guard = 50 * time.Millisecond
			}
			ue := uepRegisteredUE(mgr, amfctx.CMIdle)
			ct, body := updpBody(t, uepContainer, pcf.srv.URL+"/fail")
			resp, raw := uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)
			if resp.StatusCode != http.StatusAccepted || fp.paged != 1 {
				t.Fatalf("status=%d paged=%d body=%s", resp.StatusCode, fp.paged, raw)
			}
			loc := resp.Header.Get("Location")
			if tt.cause == "FAILURE_CAUSE_UNSPECIFIED" {
				resp2, raw2 := uepDo(t, srv, http.MethodPost, uepN1N2Path, ct, body)
				if resp2.StatusCode != http.StatusConflict || !strings.Contains(raw2, CauseHigherPriorityOngoing) ||
					!strings.Contains(raw2, `"retryAfter":60`) {
					t.Fatalf("second transfer: %d %s", resp2.StatusCode, raw2)
				}
				mgr.Remove(context.Background(), ue)
				mgr.Remove(context.Background(), ue)
			}
			got := pcf.wait(t, 1)
			var n N1N2MsgTxfrFailureNotification
			if err := json.Unmarshal(got[0].body, &n); err != nil {
				t.Fatal(err)
			}
			if n.Cause != tt.cause || n.N1n2MsgDataURI != loc {
				t.Errorf("notification = %+v, want cause %s uri %s", n, tt.cause, loc)
			}
			if ue.HasStoredUEPolicy() {
				t.Error("container still stored")
			}
		})
	}
}

func TestN1N2SubscribeAndNotify(t *testing.T) {
	pcf := newUEPConsumer(t)
	srv, mgr := newTestServer(t)
	srv.SetCallbackClient(pcf.srv.Client())
	ue := uepRegisteredUE(mgr, amfctx.CMConnected)
	if srv.NotifyUEPolicy(context.Background(), ue, uepContainer) {
		t.Fatal("notified without a subscription")
	}
	subs := uepN1N2Path + "/subscriptions"
	for body, want := range map[string]int{
		`{"n1NotifyCallbackUri":"https://pcf/cb"}`: 400,
		`{"n1MessageClass":"UPDP"}`:                400,
	} {
		if resp, raw := uepDo(t, srv, http.MethodPost, subs, "application/json", []byte(body)); resp.StatusCode != want {
			t.Errorf("subscribe %s: %d %s", body, resp.StatusCode, raw)
		}
	}
	resp, raw := uepDo(t, srv, http.MethodPost, subs, "application/json",
		[]byte(`{"n1MessageClass":"UPDP","n1NotifyCallbackUri":"`+pcf.srv.URL+`/cb"}`))
	var created UeN1N2InfoSubscriptionCreatedData
	_ = json.Unmarshal([]byte(raw), &created)
	id := created.N1n2NotifySubscriptionID
	if resp.StatusCode != 201 || id == "" || !strings.HasSuffix(resp.Header.Get("Location"), "/subscriptions/"+id) {
		t.Fatalf("subscribe: %d %s %s", resp.StatusCode, raw, resp.Header.Get("Location"))
	}
	complete := []byte{0x80, 0x02}
	if !srv.NotifyUEPolicy(context.Background(), ue, complete) {
		t.Fatal("not notified")
	}
	got := pcf.wait(t, 1)
	parts, err := sharedsbi.DecodeRelated(got[0].ct, bytes.NewReader(got[0].body))
	if err != nil || len(parts) != 2 {
		t.Fatalf("parts=%d err=%v", len(parts), err)
	}
	var n N1MessageNotification
	_ = json.Unmarshal(parts[0].Body, &n)
	if n.N1NotifySubscriptionID != id || n.N1MessageContainer.N1MessageClass != "UPDP" ||
		parts[1].ContentID != n.N1MessageContainer.N1MessageContent.ContentID || !bytes.Equal(parts[1].Body, complete) {
		t.Errorf("notification = %+v part %x", n, parts[1].Body)
	}
	for _, tt := range []struct {
		id   string
		want int
	}{{"no-such-subscription", 404}, {id, 204}, {id, 404}} {
		if resp, _ := uepDo(t, srv, http.MethodDelete, subs+"/"+tt.id, "", nil); resp.StatusCode != tt.want {
			t.Errorf("unsubscribe %s: %d, want %d", tt.id, resp.StatusCode, tt.want)
		}
	}
	if srv.NotifyUEPolicy(context.Background(), ue, complete) {
		t.Error("notified after unsubscribe")
	}
}
