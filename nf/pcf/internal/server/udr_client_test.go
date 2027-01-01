package server

// Tests of the policy-data/ues paths and of the single repeat on the deprecated
// path against an old UDR. Ref: TS 29.519 §5.2.4, §5.2.5.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/types"
)

// pathReply is one canned UDR answer.
type pathReply struct {
	status      int
	contentType string // "" sends no Content-Type
	body        string
}

var (
	replyOK        = pathReply{http.StatusOK, "application/json", `{"supi":"` + udrTestSUPI + `"}`}
	replyNoContent = pathReply{status: http.StatusNoContent}
	replyProblem   = pathReply{http.StatusNotFound, "application/problem+json", `{"cause":"DATA_NOT_FOUND"}`}
	replyCharset   = pathReply{http.StatusNotFound, "application/problem+json; charset=utf-8", `{}`}
	replyMux404    = pathReply{http.StatusNotFound, "text/plain; charset=utf-8", "404 page not found\n"}
	replyBare404   = pathReply{status: http.StatusNotFound}
	reply500       = pathReply{http.StatusInternalServerError, "application/problem+json", `{}`}
)

type pathCall struct {
	name, method, resource string
	// call returns whether data came back (always false for PUT).
	call func(c *HTTPUDRClient, ctx context.Context) (bool, error)
}

var pathCalls = []pathCall{
	{"GetPolicySubscription", http.MethodGet, "ue-policy-set", func(c *HTTPUDRClient, ctx context.Context) (bool, error) {
		v, err := c.GetPolicySubscription(ctx, udrTestSUPI)
		return v != nil, err
	}},
	{"GetSmPolicyData", http.MethodGet, "sm-data", func(c *HTTPUDRClient, ctx context.Context) (bool, error) {
		v, err := c.GetSmPolicyData(ctx, udrTestSUPI)
		return v != nil, err
	}},
	{"PutSmPolicyData", http.MethodPut, "sm-data", func(c *HTTPUDRClient, ctx context.Context) (bool, error) {
		return false, c.PutSmPolicyData(ctx, &types.SmPolicyData{SUPI: udrTestSUPI})
	}},
}

func TestUDRClientPolicyDataPaths(t *testing.T) {
	const newPrefix = "/nudr-dr/v2/policy-data/ues/" + udrTestSUPI + "/"
	const oldPrefix = "/nudr-dr/v2/policy-data/" + udrTestSUPI + "/"
	cases := []struct {
		name            string
		canonical       pathReply // zero value: serve success
		legacy          pathReply // zero value: serve success
		oldUDR          bool      // real ServeMux with the legacy routes only
		wantRepeat      bool
		wantData        bool // GET only
		wantErr, putErr bool
	}{
		{name: "new UDR", wantData: true},
		{name: "old UDR mux", oldUDR: true, wantRepeat: true, wantData: true},
		{name: "problem 404", canonical: replyProblem, putErr: true},
		{name: "problem 404 with charset", canonical: replyCharset, putErr: true},
		{name: "404 without content type", canonical: replyBare404, wantRepeat: true, wantData: true},
		{name: "500", canonical: reply500, wantErr: true, putErr: true},
		{name: "repeat fails 500", canonical: replyMux404, legacy: reply500, wantRepeat: true, wantErr: true, putErr: true},
		{name: "repeat 404 mux", canonical: replyMux404, legacy: replyMux404, wantRepeat: true, putErr: true},
		{name: "repeat 404 problem", canonical: replyMux404, legacy: replyProblem, wantRepeat: true, putErr: true},
	}
	profiles := []struct {
		name, query string
		p           *capability.Profile
	}{
		{capability.ProfileRel17, "", udrTestProfile(t, capability.ProfileRel17)},
		{capability.ProfileRel19, "?supp-feat=0", udrTestProfile(t, capability.ProfileRel19)},
	}
	for _, tc := range cases {
		for _, pr := range profiles {
			for _, op := range pathCalls {
				t.Run(tc.name+"/"+pr.name+"/"+op.name, func(t *testing.T) {
					var mu sync.Mutex
					var got []string
					var bodies []string
					reply := func(rep pathReply) http.HandlerFunc {
						return func(w http.ResponseWriter, r *http.Request) {
							if rep.status == 0 {
								rep = replyOK
								if r.Method == http.MethodPut {
									rep = replyNoContent
								}
							}
							if rep.contentType != "" {
								w.Header().Set("Content-Type", rep.contentType)
							} else {
								w.Header()["Content-Type"] = nil
							}
							w.WriteHeader(rep.status)
							_, _ = io.WriteString(w, rep.body)
						}
					}
					mux := http.NewServeMux()
					if tc.oldUDR {
						mux.Handle("GET /nudr-dr/v2/policy-data/{supi}/ue-policy-set", reply(tc.legacy))
						mux.Handle("GET /nudr-dr/v2/policy-data/{supi}/sm-data", reply(tc.legacy))
						mux.Handle("PUT /nudr-dr/v2/policy-data/{supi}/sm-data", reply(tc.legacy))
					} else {
						mux.Handle("/nudr-dr/v2/policy-data/ues/", reply(tc.canonical))
						mux.Handle("/nudr-dr/v2/policy-data/", reply(tc.legacy))
					}
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						b, err := io.ReadAll(r.Body)
						if err != nil {
							t.Errorf("read body: %v", err)
						}
						mu.Lock()
						got = append(got, r.Method+" "+r.URL.RequestURI())
						bodies = append(bodies, string(b))
						mu.Unlock()
						mux.ServeHTTP(w, r)
					}))
					defer srv.Close()

					logs := &bytes.Buffer{}
					c := NewHTTPUDRClient(srv.URL, srv.Client()).
						WithFeatures(pr.p, slog.New(slog.NewJSONHandler(logs, nil)).With("nf", "PCF"))
					data, err := op.call(c, logging.WithCorrelationID(context.Background(), "corr-1"))

					wantErr, wantData := tc.wantErr, tc.wantData
					query := pr.query
					if op.method == http.MethodPut {
						wantErr, wantData, query = tc.putErr, false, ""
					}
					if (err != nil) != wantErr || data != wantData {
						t.Fatalf("data=%v err=%v, want data=%v err=%v", data, err, wantData, wantErr)
					}
					want := []string{op.method + " " + newPrefix + op.resource + query}
					if tc.wantRepeat {
						want = append(want, op.method+" "+oldPrefix+op.resource+query)
					}
					mu.Lock()
					defer mu.Unlock()
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("requests = %v, want %v", got, want)
					}
					wantBody := ""
					if op.method == http.MethodPut {
						wantBody = `{"supi":"` + udrTestSUPI + `"}`
					}
					for _, b := range bodies {
						if b != wantBody {
							t.Errorf("body = %q, want %q", b, wantBody)
						}
					}
					warned := strings.Contains(logs.String(), "deprecated path")
					if warned != tc.wantRepeat {
						t.Fatalf("fallback WARN = %v, want %v: %s", warned, tc.wantRepeat, logs)
					}
					if !tc.wantRepeat {
						return
					}
					for _, field := range []string{`"level":"WARN"`, `"nf":"PCF"`, `"procedure":"PolicyDataAccess"`,
						`"correlation_id":"corr-1"`, `"interface":"N36"`, `"direction":"OUT"`,
						`"spec_ref":"TS 29.519 §5.2.`, `"supi":"` + udrTestSUPI + `"`} {
						if !strings.Contains(logs.String(), field) {
							t.Errorf("log lacks %s: %s", field, logs)
						}
					}
				})
			}
		}
	}
}

// TestUDRClientFallbackNilLogger: the repeat works without a configured logger.
func TestUDRClientFallbackNilLogger(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /nudr-dr/v2/policy-data/{supi}/sm-data", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	data, err := NewHTTPUDRClient(srv.URL, srv.Client()).GetSmPolicyData(context.Background(), udrTestSUPI)
	if err != nil || data == nil {
		t.Fatalf("GetSmPolicyData = %+v, %v", data, err)
	}
}

// TestUDRClientFallbackWarnCorrelationID: against a UDR that only serves the
// deprecated policy-data path, the fallback WARN carries the correlation_id of
// the Npcf request that triggered the UDR query.
// Ref: TS 29.519 §5.2.4, §5.2.5.
func TestUDRClientFallbackWarnCorrelationID(t *testing.T) {
	const corr = "01TESTCORRELATIONID00000000"
	for _, tc := range []struct{ name, path, body, resource string }{
		{"UE policy create", "/npcf-ue-policy-control/v1/policies",
			`{"supi":"` + udrTestSUPI + `","servingPlmn":"00101"}`, udrResUEPolicySet},
		{"SM policy create", "/npcf-smpolicycontrol/v1/sm-policies",
			`{"supi":"` + udrTestSUPI + `","dnn":"internet"}`, "sm-data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("GET /nudr-dr/v2/policy-data/{supi}/"+tc.resource, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{}`)
			})
			udr := httptest.NewServer(mux)
			defer udr.Close()

			s, logs := newFeaturePCF(t, nil, Catalogs{})
			s.WithUDRClient(NewHTTPUDRClient(udr.URL, udr.Client()).
				WithFeatures(nil, slog.New(slog.NewJSONHandler(logs, nil)).With("nf", "PCF")))
			resp := serveWithCorr(s, http.MethodPost, tc.path, tc.body)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("status = %d, want 201", resp.StatusCode)
			}

			warns := 0
			for _, rec := range logRecords(t, logs) {
				msg, _ := rec["msg"].(string)
				if !strings.Contains(msg, "deprecated path") {
					continue
				}
				warns++
				if rec["correlation_id"] != corr {
					t.Errorf("correlation_id = %v, want %s", rec["correlation_id"], corr)
				}
			}
			if warns != 1 {
				t.Fatalf("fallback WARN lines = %d, want 1: %s", warns, logs.bytes())
			}
		})
	}
}
