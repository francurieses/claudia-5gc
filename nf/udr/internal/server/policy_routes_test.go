package server

// policy_routes_test.go - canonical and deprecated policy-data routes.
// Ref: TS 29.519 §5.2.4, §5.2.5; TS 29.504 Table 6.1.6-2.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/udr/internal/store"
)

const (
	uesURL     = "/nudr-dr/v2/policy-data/ues/" + supi
	uesUnknown = "/nudr-dr/v2/policy-data/ues/imsi-001019999999999"
	uePolBody  = `{"precedence":10,"rules":[]}`
	smPolBody  = `{"smPolicySnssaiData":{"1":{"snssai":{"sst":1}}}}`
)

// failingPolicyStore fails every policy-data store call.
type failingPolicyStore struct{ store.Store }

var errPolicyStore = errors.New("boom")

func (failingPolicyStore) GetPolicySubscription(string) (*store.PolicySubscription, error) {
	return nil, errPolicyStore
}
func (failingPolicyStore) PutPolicySubscription(*store.PolicySubscription) error {
	return errPolicyStore
}
func (failingPolicyStore) GetSmPolicyData(string) (*store.SmPolicyData, error) {
	return nil, errPolicyStore
}
func (failingPolicyStore) PutSmPolicyData(*store.SmPolicyData) error           { return errPolicyStore }
func (failingPolicyStore) PatchSmPolicyData(string, *store.SmPolicyData) error { return errPolicyStore }

func TestCanonicalPolicyRoutesErrors(t *testing.T) {
	broken, err := New(":0", TLSConfig{}, failingPolicyStore{store.NewInMemory()},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	empty, _ := newFeatureUDR(t, profileNamed(t, "rel19"), nil)

	for _, tc := range []struct {
		name         string
		srv          *Server
		method, path string
		body         string
		status       int
		cause        string
	}{
		{"get ue-policy-set 404", empty, http.MethodGet, uesUnknown + "/ue-policy-set", "", 404, "DATA_NOT_FOUND"},
		{"legacy get ue-policy-set 404", empty, http.MethodGet, "/nudr-dr/v2/policy-data/imsi-001019999999999/ue-policy-set", "", 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND"},
		// A legacy request whose SUPI is literally "ues" stays legacy.
		{"legacy supi ues", empty, http.MethodGet, "/nudr-dr/v2/policy-data/ues/ue-policy-set", "", 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND"},
		{"get sm-data 404", empty, http.MethodGet, uesUnknown + "/sm-data", "", 404, "DATA_NOT_FOUND"},
		{"patch ue-policy-set 404", empty, http.MethodPatch, uesUnknown + "/ue-policy-set", `{"precedence":5}`, 404, "DATA_NOT_FOUND"},
		{"patch sm-data 404", empty, http.MethodPatch, uesUnknown + "/sm-data", smPolBody, 404, "DATA_NOT_FOUND"},
		{"put ue-policy-set 400", empty, http.MethodPut, uesURL + "/ue-policy-set", `{`, 400, "MANDATORY_IE_INCORRECT"},
		{"put sm-data 400", empty, http.MethodPut, uesURL + "/sm-data", `{`, 400, "MANDATORY_IE_INCORRECT"},
		{"patch sm-data 400", empty, http.MethodPatch, uesURL + "/sm-data", `{`, 400, "MANDATORY_IE_INCORRECT"},
		{"get ue-policy-set 500", broken, http.MethodGet, uesURL + "/ue-policy-set", "", 500, "SYSTEM_FAILURE"},
		{"put ue-policy-set 500", broken, http.MethodPut, uesURL + "/ue-policy-set", uePolBody, 500, "SYSTEM_FAILURE"},
		{"patch ue-policy-set 500", broken, http.MethodPatch, uesURL + "/ue-policy-set", uePolBody, 500, "SYSTEM_FAILURE"},
		{"get sm-data 500", broken, http.MethodGet, uesURL + "/sm-data", "", 500, "SYSTEM_FAILURE"},
		{"put sm-data 500", broken, http.MethodPut, uesURL + "/sm-data", smPolBody, 500, "SYSTEM_FAILURE"},
		{"patch sm-data 500", broken, http.MethodPatch, uesURL + "/sm-data", smPolBody, 500, "SYSTEM_FAILURE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := call(tc.srv, tc.method, tc.path, tc.body, "")
			var pd problemBody
			_ = json.Unmarshal(rec.Body.Bytes(), &pd)
			if rec.Code != tc.status || pd.Cause != tc.cause {
				t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.cause)
			}
		})
	}

	if rec := call(empty, http.MethodDelete, uesURL+"/ue-policy-set", "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("canonical DELETE: %d, want 405", rec.Code)
	}
}

func warnRecords(logs *syncBuf) []map[string]any {
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(logs.bytes()), []byte("\n")) {
		var rec map[string]any
		if json.Unmarshal(line, &rec) == nil && rec["msg"] == "deprecated policy-data path used" {
			out = append(out, rec)
		}
	}
	return out
}

func TestDeprecatedPolicyPathWarn(t *testing.T) {
	for _, tc := range []struct {
		method, resource, body, procedure string
		status, canonicalStatus           int
	}{
		{http.MethodGet, "ue-policy-set", "", "GetUEPolicySet", 200, 200},
		{http.MethodPut, "ue-policy-set", uePolBody, "PutUEPolicySet", 204, 204},
		{http.MethodPatch, "ue-policy-set", `{"precedence":5}`, "PatchUEPolicySet", 204, 204},
		// DELETE is not in the YAML: the canonical URI answers 405.
		{http.MethodDelete, "ue-policy-set", "", "DeleteUEPolicySet", 204, 405},
		{http.MethodGet, "sm-data", "", "GetSmPolicyData", 200, 200},
		{http.MethodPut, "sm-data", smPolBody, "PutSmPolicyData", 204, 204},
		{http.MethodPatch, "sm-data", smPolBody, "PatchSmPolicyData", 204, 204},
	} {
		t.Run(tc.method+" "+tc.resource, func(t *testing.T) {
			s, logs := newFeatureUDR(t, profileNamed(t, "rel19"), nil)
			// Seed on the canonical routes: seedPolicy uses the aliases,
			// which would log WARN lines of their own.
			for resource, body := range map[string]string{"ue-policy-set": uePolBody, "sm-data": smPolBody} {
				if rec := call(s, http.MethodPut, uesURL+"/"+resource, body, ""); rec.Code != http.StatusNoContent {
					t.Fatalf("seed %s: %d %s", resource, rec.Code, rec.Body)
				}
			}

			canonical := uesURL + "/" + tc.resource
			if rec := call(s, tc.method, canonical, tc.body, ""); rec.Code != tc.canonicalStatus {
				t.Fatalf("canonical: %d %s, want %d", rec.Code, rec.Body, tc.canonicalStatus)
			}
			if n := len(warnRecords(logs)); n != 0 {
				t.Fatalf("canonical request logged %d WARN", n)
			}
			if tc.method == http.MethodGet && !strings.Contains(string(logs.bytes()), `"path":"`+canonical+`"`) {
				t.Errorf("GET line lacks path: %s", logs.bytes())
			}

			legacy := polURL + "/" + tc.resource
			if rec := call(s, tc.method, legacy, tc.body, ""); rec.Code != tc.status {
				t.Fatalf("alias: %d %s, want %d", rec.Code, rec.Body, tc.status)
			}
			recs := warnRecords(logs)
			if len(recs) != 1 {
				t.Fatalf("WARN lines = %d, want 1", len(recs))
			}
			for k, want := range map[string]string{
				"level": "WARN", "nf": "UDR", "interface": "Nudr", "direction": "IN", "supi": supi,
				"procedure":       tc.procedure,
				"correlation_id":  "01TESTCORRELATIONID00000000",
				"deprecated_path": legacy,
				"canonical_path":  canonical,
			} {
				if recs[0][k] != want {
					t.Errorf("%s = %v, want %s", k, recs[0][k], want)
				}
			}
			if recs[0]["spec_ref"] == nil {
				t.Errorf("missing spec_ref: %v", recs[0])
			}
		})
	}
}

func TestCanonicalPolicySuppFeat(t *testing.T) {
	for _, tc := range []struct {
		profile, query, want string
	}{
		{"rel17", "", ""},
		{"rel17", "?supp-feat=101", "101"},
		{"rel19", "", "0"},
		{"rel19", "?supp-feat=101", "101"},
	} {
		s, _ := newFeatureUDR(t, profileNamed(t, tc.profile), implCatalog())
		seedPolicy(t, s)
		for _, resource := range []string{"/ue-policy-set", "/sm-data"} {
			canon := call(s, http.MethodGet, uesURL+resource+tc.query, "", "")
			legacy := call(s, http.MethodGet, polURL+resource+tc.query, "", "")
			if canon.Code != http.StatusOK || canon.Body.String() != legacy.Body.String() {
				t.Errorf("%s %s%s: canonical %d %s, legacy %s", tc.profile, resource, tc.query,
					canon.Code, canon.Body, legacy.Body)
			}
			// An empty want means the attribute must be absent.
			got, present := bodyMap(t, canon)["suppFeat"]
			if present != (tc.want != "") || (present && got != tc.want) {
				t.Errorf("%s %s%s: suppFeat = %v (present %t), want %q",
					tc.profile, resource, tc.query, got, present, tc.want)
			}
		}
	}
}

// TestGolden_CanonicalPolicyRoutes: the canonical routes answer the legacy
// goldens byte for byte, except the ue-policy-set 404 cause. Never run it with
// UPDATE_GOLDEN=1 to change a shared file.
func TestGolden_CanonicalPolicyRoutes(t *testing.T) {
	putUE := goldenReq{http.MethodPut, "/ue-policy-set", uePolBody}
	putSM := goldenReq{http.MethodPut, "/sm-data",
		`{"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}}`}
	for _, tc := range []struct {
		golden string
		setup  []goldenReq
		goldenReq
	}{
		{"golden_udr_uepol_ues_get_404.txt", nil, goldenReq{http.MethodGet, "/ue-policy-set", ""}},
		{"golden_udr_uepol_get_200.txt", []goldenReq{putUE}, goldenReq{http.MethodGet, "/ue-policy-set", ""}},
		{"golden_udr_uepol_put_204.txt", nil, putUE},
		{"golden_udr_uepol_patch_204.txt", []goldenReq{putUE}, goldenReq{http.MethodPatch, "/ue-policy-set", `{"precedence":5}`}},
		{"golden_udr_smpol_get_404.txt", nil, goldenReq{http.MethodGet, "/sm-data", ""}},
		{"golden_udr_smpol_get_200.txt", []goldenReq{putSM}, goldenReq{http.MethodGet, "/sm-data", ""}},
		{"golden_udr_smpol_put_204.txt", nil, putSM},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			ts := goldenServer(t, nil)
			const base = "/nudr-dr/v2/policy-data/ues/" + goldenSUPI
			for _, pre := range tc.setup {
				renderResp(t, ts, pre.method, base+pre.path, pre.body)
			}
			checkGolden(t, tc.golden, renderResp(t, ts, tc.method, base+tc.path, tc.body))
		})
	}
}
