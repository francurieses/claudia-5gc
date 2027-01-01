package sbi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/shared/capability"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

func rel19Profile(t *testing.T) *capability.Profile {
	t.Helper()
	p, err := capability.NewProfile(capability.ReleaseConfig{Profile: "rel19"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func postSDM(s *Server, body string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	s.HTTPHandler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, UDMSDMCallbackPath, strings.NewReader(body)))
	return rr
}

func TestSDMNotifyRel19(t *testing.T) {
	s, mgr := newTestServer(t)
	s.SetProfile(rel19Profile(t))
	ue := seedRegisteredUE(mgr, "imsi-001010000000001")
	ue.SetSDMSubscriptionID("sub-1")
	seedRegisteredUE(mgr, "imsi-001010000000002")
	var got []amfctx.SDMChange
	s.SetSDMChangeHandler(func(_ context.Context, u *amfctx.UEContext, c amfctx.SDMChange) bool {
		if u != ue {
			t.Errorf("wrong UE %s", u.SUPI)
		}
		got = append(got, c)
		return false
	})
	const rid = `"resourceId":"https://udm/nudm-sdm/v2/imsi-001010000000001/am-data"`
	item := func(changes, sub string) string {
		return `{"notifyItems":[{` + rid + `,"changes":[` + changes + `]}],"subscriptionId":"` + sub + `"}`
	}
	ok := `{"op":"REPLACE","path":"/nssai","newValue":null}`
	for _, tc := range []struct {
		name, body string
		status     int
		cause      string
		calls      int
	}{
		{"null newValue", item(ok, "sub-1"), 204, "", 1},
		{"whole resource path", item(`{"op":"REMOVE","path":""}`, "sub-1"), 204, "", 1},
		{"move", item(`{"op":"MOVE","path":"/a","from":"/b"}`, "sub-1"), 204, "", 1},
		{"unknown op", item(`{"op":"FROB","path":"/a"}`, "sub-1"), 204, "", 1},
		{"no subscriptionId", `{"notifyItems":[{` + rid + `,"changes":[` + ok + `]}]}`, 204, "", 1},
		{"legacy pointer", `{"resourceChanges":[{"changeType":"REPLACE","resourcePath":"/x"}],"subscriptionId":"sub-1"}`, 204, "", 1},
		{"legacy uri", `{"resourceChanges":[{"changeType":"REPLACE","resourcePath":"/nudm-sdm/v2/imsi-001010000000001/am-data"}]}`, 204, "", 1},
		{"sm-data ignored", `{"notifyItems":[{"resourceId":"https://udm/nudm-sdm/v2/imsi-001010000000001/sm-data","changes":[` + ok + `]}],"subscriptionId":"sub-1"}`, 204, "", 0},
		{"stale subscription", item(ok, "old"), 404, "CONTEXT_NOT_FOUND", 0},
		{"supi of another UE", `{"notifyItems":[{"resourceId":"/nudm-sdm/v2/imsi-001010000000002/am-data","changes":[` + ok + `]}],"subscriptionId":"sub-1"}`, 404, "CONTEXT_NOT_FOUND", 0},
		{"unknown supi", `{"notifyItems":[{"resourceId":"/nudm-sdm/v2/imsi-999/am-data","changes":[` + ok + `]}]}`, 404, "CONTEXT_NOT_FOUND", 0},
		{"truncated", `{"notifyItems":[`, 400, "INVALID_MSG_FORMAT", 0},
		{"nothing", `{}`, 400, "MANDATORY_IE_MISSING", 0},
		{"empty changes", item("", "sub-1"), 400, "MANDATORY_IE_MISSING", 0},
		{"no resourceId", `{"notifyItems":[{"changes":[` + ok + `]}]}`, 400, "MANDATORY_IE_MISSING", 0},
		{"no op", item(`{"path":"/a"}`, "sub-1"), 400, "MANDATORY_IE_MISSING", 0},
		{"no path", item(`{"op":"REMOVE"}`, "sub-1"), 400, "MANDATORY_IE_MISSING", 0},
		{"move without from", item(`{"op":"MOVE","path":"/a"}`, "sub-1"), 400, "MANDATORY_IE_MISSING", 0},
		{"add without newValue", item(`{"op":"ADD","path":"/a"}`, "sub-1"), 400, "MANDATORY_IE_MISSING", 0},
		{"one bad item applies nothing", item(ok+`,{"op":"ADD","path":"/a"}`, "sub-1"), 400, "MANDATORY_IE_MISSING", 0},
	} {
		got = nil
		rr := postSDM(s, tc.body)
		if rr.Code != tc.status || len(got) != tc.calls || !strings.Contains(rr.Body.String(), tc.cause) {
			t.Errorf("%s: status %d body %s calls %d", tc.name, rr.Code, rr.Body.String(), len(got))
		}
	}
}

// Golden: without the rel19 profile the answers are exactly the legacy ones and
// nothing is handed over.
func TestSDMNotifyLegacyGolden(t *testing.T) {
	rel17, err := capability.NewProfile(capability.ReleaseConfig{Profile: "rel17"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]*capability.Profile{"none": nil, "rel17": rel17} {
		s, mgr := newTestServer(t)
		s.SetProfile(p)
		seedRegisteredUE(mgr, "imsi-001010000000001")
		s.SetSDMChangeHandler(func(context.Context, *amfctx.UEContext, amfctx.SDMChange) bool {
			t.Error("handler called under legacy profile")
			return false
		})
		for _, body := range []string{
			`{"resourceChanges":[{"changeType":"REPLACE","resourcePath":"/x"}]}`,
			`{"notifyItems":[{"resourceId":"r","changes":[]}],"subscriptionId":"unknown"}`,
		} {
			if rr := postSDM(s, body); rr.Code != 204 || rr.Body.Len() != 0 {
				t.Errorf("%s: %d %q", name, rr.Code, rr.Body.String())
			}
		}
		const want = `{"title":"Bad Request","status":400,"detail":"notifyItems is mandatory","cause":"MANDATORY_IE_MISSING"}`
		rr := postSDM(s, `{}`)
		ref := httptest.NewRecorder()
		s.problem(ref, 400, "MANDATORY_IE_MISSING", "notifyItems is mandatory")
		if rr.Code != 400 || rr.Body.String() != ref.Body.String() {
			t.Errorf("%s: %d %q, want %q", name, rr.Code, rr.Body.String(), want)
		}
	}
}
