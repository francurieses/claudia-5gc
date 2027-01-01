package main

// golden_smf_release_test.go - the wire form of the SM context release. The
// rel17 / no-profile bytes were captured from the DELETE client before the
// release custom operation was added and must never change.
// Ref: TS 29.502 §5.2.2.4, §6.1.3.3.4.3, §6.1.6.2.6.

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
)

func TestGoldenSMContextReleaseRequest(t *testing.T) {
	type wire struct {
		proto, method, uri string
		header             http.Header
		body               string
		length             int64
	}
	legacy := wire{
		proto: "HTTP/2.0", method: "DELETE", uri: "/nsmf-pdusession/v1/sm-contexts/ctx-1",
		header: http.Header{"Accept-Encoding": {"gzip"}, "User-Agent": {"Go-http-client/2.0"}},
	}
	post := func(body, length string) wire {
		return wire{
			proto: "HTTP/2.0", method: "POST", uri: "/nsmf-pdusession/v1/sm-contexts/ctx-1/release",
			header: http.Header{"Accept-Encoding": {"gzip"}, "User-Agent": {"Go-http-client/2.0"},
				"Content-Type": {"application/json"}, "Content-Length": {length}},
			body: body, length: int64(len(body)),
		}
	}
	mismatch := nasmsg.SMContextReleaseData{Cause: nasmsg.SMReleaseCausePDUSessionStatusMismatch}

	cases := []struct {
		name    string
		profile *capability.Profile
		data    nasmsg.SMContextReleaseData
		want    wire
	}{
		{"no profile", nil, mismatch, legacy},
		{"rel17", testProfile(t, "rel17"), mismatch, legacy},
		{"rel19 with cause", testProfile(t, "rel19"), mismatch, post(`{"cause":"PDU_SESSION_STATUS_MISMATCH"}`, "39")},
		{"rel19 without cause", testProfile(t, "rel19"), nasmsg.SMContextReleaseData{}, post(`{}`, "2")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []wire
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				got = append(got, wire{r.Proto, r.Method, r.RequestURI, r.Header.Clone(), string(b), r.ContentLength})
				w.WriteHeader(http.StatusNoContent)
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			defer srv.Close()
			c := &HTTPSMFClient{address: strings.TrimPrefix(srv.URL, "https://"), client: srv.Client(),
				profile: tc.profile, logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
			ctx := t.Context()
			if tc.want.method == http.MethodDelete {
				// a correlation id must not change the frozen legacy bytes
				ctx = logging.WithCorrelationID(ctx, "corr-1")
			}
			if err := c.ReleaseSMContext(ctx, "ctx-1", tc.data); err != nil {
				t.Fatalf("ReleaseSMContext: %v", err)
			}
			if len(got) != 1 || !reflect.DeepEqual(got[0], tc.want) {
				t.Errorf("wire = %#v\nwant %#v", got, tc.want)
			}
		})
	}
}
