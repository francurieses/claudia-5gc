package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/oklog/ulid/v2"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/capability"
)

// captureStatusCreate sends CreateSMContext through a per-slice copy of the
// client and returns the raw body and the notifyId reported to the caller.
func captureStatusCreate(t *testing.T, profile *capability.Profile, apiRoot string) (string, string) {
	t.Helper()
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = string(raw)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"smContextRef":"ref-1"}`))
	}))
	t.Cleanup(srv.Close)
	base := &HTTPSMFClient{client: srv.Client(), profile: profile, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	base.SetSelf(apiRoot, "001", "01", 1, 1, 0)
	c := base.withAddress(strings.TrimPrefix(srv.URL, "https://"))
	ctx, sub := amfctx.WithStatusSubscription(context.Background())
	if _, _, _, _, err := c.CreateSMContext(ctx, "imsi-001010000000001", "internet", 5, []byte{1, 2, 3},
		amfctx.SNSSAISubscribed{SST: 1, SD: "000001"}); err != nil {
		t.Fatalf("CreateSMContext: %v", err)
	}
	return got, sub.NotifyID
}

func TestCreateSMContext_StatusSubscriptionRel19(t *testing.T) {
	raw, notifyID := captureStatusCreate(t, testProfile(t, "rel19"), "https://amf:8001")
	var body struct {
		URI     string `json:"smContextStatusUri"`
		Serving struct {
			MCC string `json:"mcc"`
			MNC string `json:"mnc"`
		} `json:"servingNetwork"`
		GUAMI struct {
			PLMN struct {
				MCC string `json:"mcc"`
			} `json:"plmnId"`
			AMFID string `json:"amfId"`
		} `json:"guami"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatal(err)
	}
	if _, err := ulid.Parse(notifyID); err != nil {
		t.Fatalf("notifyId %q: %v", notifyID, err)
	}
	want := "https://amf:8001/namf-callback/v1/sm-context-status/imsi-001010000000001/5/" + notifyID
	if body.URI != want {
		t.Errorf("uri = %s, want %s", body.URI, want)
	}
	if body.Serving.MCC != "001" || body.Serving.MNC != "01" || body.GUAMI.PLMN.MCC != "001" || body.GUAMI.AMFID != "010040" {
		t.Errorf("servingNetwork/guami = %+v %+v", body.Serving, body.GUAMI)
	}
	if _, second := captureStatusCreate(t, testProfile(t, "rel19"), "https://amf:8001"); second == notifyID {
		t.Error("notifyId reused")
	}
}

func TestCreateSMContext_NoStatusSubscription(t *testing.T) {
	golden, err := os.ReadFile("testdata/golden_hr_nonroaming_createsmcontext_rel17.txt")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		profile *capability.Profile
		apiRoot string
	}{
		"rel17":                  {testProfile(t, "rel17"), "https://amf:8001"},
		"no profile":             {nil, "https://amf:8001"},
		"rel19 without identity": {testProfile(t, "rel19"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			raw, notifyID := captureStatusCreate(t, tc.profile, tc.apiRoot)
			if notifyID != "" || strings.Contains(raw, "smContextStatusUri") || strings.Contains(raw, "guami") {
				t.Fatalf("subscription sent: %s (%q)", raw, notifyID)
			}
			if name != "rel19 without identity" && raw != string(golden) {
				t.Fatalf("body changed: %s", raw)
			}
		})
	}
}
