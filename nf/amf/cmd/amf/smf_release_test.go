package main

// smf_release_test.go - the AMF handling of every answer to the release custom
// operation (docs/procedures/PduSessionRelease.md §5.3) and the releases wired
// in main.go (§6 e4-e7).
// Ref: TS 29.502 §5.2.2.4; TS 29.500 §5.2.7.2.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

const (
	relPost   = "POST /nsmf-pdusession/v1/sm-contexts/ctx-1/release {}"
	relDelete = "DELETE /nsmf-pdusession/v1/sm-contexts/ctx-1 "
)

type relAnswer struct {
	status          int
	mediaType, body string
}

func (a relAnswer) write(w http.ResponseWriter) {
	if a.mediaType != "" {
		w.Header().Set("Content-Type", a.mediaType)
	} else {
		w.Header()["Content-Type"] = nil // no sniffed type
	}
	w.WriteHeader(a.status)
	_, _ = io.WriteString(w, a.body)
}

// releaseClient returns a rel19 client against an SMF answering POST with post
// and DELETE with del, and the client's log.
func releaseClient(t *testing.T, post, del relAnswer) (*mockSMF, *HTTPSMFClient, *bytes.Buffer) {
	t.Helper()
	smf := newMockSMF(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			del.write(w)
			return
		}
		post.write(w)
	})
	logs := &bytes.Buffer{}
	return smf, &HTTPSMFClient{address: smf.addr(), client: smf.srv.Client(),
		profile: testProfile(t, "rel19"), logger: slog.New(slog.NewJSONHandler(logs, nil))}, logs
}

func TestReleaseSMContextAnswers(t *testing.T) {
	const problem = "application/problem+json"
	noContent := relAnswer{status: 204}
	type result int
	const (
		ok result = iota
		notFound
		failed
	)
	cases := []struct {
		name      string
		post, del relAnswer
		fallback  bool
		want      result
	}{
		{"204", noContent, noContent, false, ok},
		{"200 body ignored", relAnswer{200, "application/json", `{"apnRateStatus":{}}`}, noContent, false, ok},
		{"404 problem CONTEXT_NOT_FOUND", relAnswer{404, problem, `{"cause":"CONTEXT_NOT_FOUND"}`}, noContent, false, notFound},
		{"404 problem with parameters", relAnswer{404, "Application/Problem+JSON; charset=utf-8", `{}`}, noContent, false, notFound},
		{"404 problem unreadable body", relAnswer{404, problem, `{`}, noContent, false, notFound},
		{"404 RESOURCE_URI_STRUCTURE_NOT_FOUND", relAnswer{404, problem, `{"cause":"RESOURCE_URI_STRUCTURE_NOT_FOUND"}`}, noContent, false, failed},
		{"404 text/plain", relAnswer{404, "text/plain", "404 page not found"}, noContent, true, ok},
		{"404 application/json", relAnswer{404, "application/json", `{}`}, noContent, true, ok},
		{"404 no media type", relAnswer{status: 404}, noContent, true, ok},
		{"405", relAnswer{status: 405, mediaType: "text/plain"}, noContent, true, ok},
		{"405 then DELETE 200", relAnswer{status: 405}, relAnswer{status: 200}, true, ok},
		{"405 then DELETE 404", relAnswer{status: 405}, relAnswer{status: 404}, true, notFound},
		{"405 then DELETE 405 once", relAnswer{status: 405}, relAnswer{status: 405}, true, failed},
		{"400", relAnswer{400, problem, `{"cause":"INVALID_MSG_FORMAT"}`}, noContent, false, failed},
		{"500", relAnswer{500, problem, `{"cause":"SYSTEM_FAILURE"}`}, noContent, false, failed},
		{"503", relAnswer{503, problem, `{"cause":"NF_CONGESTION"}`}, noContent, false, failed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			smf, c, logs := releaseClient(t, tc.post, tc.del)
			okCount := metrics.ProcedureTotal.WithLabelValues("AMF", "PduSessionRelease", "OK")
			failCount := metrics.ProcedureTotal.WithLabelValues("AMF", "PduSessionRelease", "FAILURE")
			okBefore, failBefore := testutil.ToFloat64(okCount), testutil.ToFloat64(failCount)
			err := c.ReleaseSMContext(t.Context(), "ctx-1", nasmsg.SMContextReleaseData{})
			got := ok
			if errors.Is(err, nasmsg.ErrSMContextNotFound) {
				got = notFound
			} else if err != nil {
				got = failed
			}
			if got != tc.want {
				t.Errorf("err = %v, want result %d", err, tc.want)
			}
			wantOK, wantFail := 1.0, 0.0
			if tc.want == failed {
				wantOK, wantFail = 0, 1
			}
			if o, f := testutil.ToFloat64(okCount)-okBefore, testutil.ToFloat64(failCount)-failBefore; o != wantOK || f != wantFail {
				t.Errorf("counter delta OK=%v FAILURE=%v, want %v/%v", o, f, wantOK, wantFail)
			}
			want := []string{relPost}
			if tc.fallback {
				want = append(want, relDelete)
			}
			if reqs := smf.got(); strings.Join(reqs, "|") != strings.Join(want, "|") {
				t.Errorf("requests = %q, want %q", reqs, want)
			}
			if warned := strings.Contains(logs.String(), `"level":"WARN","msg":"SMF has no release custom operation`); warned != tc.fallback {
				t.Errorf("fallback WARN = %v, want %v\n%s", warned, tc.fallback, logs)
			}
			if !strings.Contains(logs.String(), `"spec_ref":"TS 29.502 §5.2.2.4"`) {
				t.Errorf("no spec_ref in %s", logs)
			}
		})
	}
}

func TestReleaseSMContextFallbackNotRemembered(t *testing.T) {
	upgraded := false
	smf := newMockSMF(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && !upgraded {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	c := &HTTPSMFClient{address: smf.addr(), client: smf.srv.Client(), profile: testProfile(t, "rel19"),
		logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	for range 2 {
		if err := c.ReleaseSMContext(t.Context(), "ctx-1", nasmsg.SMContextReleaseData{}); err != nil {
			t.Fatal(err)
		}
		upgraded = true
	}
	if got, want := smf.got(), []string{relPost, relDelete, relPost}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("requests = %q, want %q", got, want)
	}
}

func TestReleaseSMContextUnreachableAndCancelled(t *testing.T) {
	smf, c, logs := releaseClient(t, relAnswer{status: 204}, relAnswer{status: 204})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.ReleaseSMContext(ctx, "ctx-1", nasmsg.SMContextReleaseData{}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	smf.srv.Close()
	err := c.ReleaseSMContext(t.Context(), "ctx-1", nasmsg.SMContextReleaseData{})
	if err == nil || errors.Is(err, nasmsg.ErrSMContextNotFound) {
		t.Errorf("unreachable SMF: err = %v", err)
	}
	if len(smf.got()) != 0 || !strings.Contains(logs.String(), `"result":"FAILURE"`) {
		t.Errorf("requests = %q, logs = %s", smf.got(), logs)
	}
}

func TestReleaseSMContextRedirectKeepsMethodAndBody(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		a, b, c := redirectingSMFs(t, status, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		c.profile = testProfile(t, "rel19")
		sbi.ApplyRedirectPolicy(c.client, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		data := nasmsg.SMContextReleaseData{Cause: nasmsg.SMReleaseCauseReactivation}
		if err := c.ReleaseSMContext(t.Context(), "ctx-1", data); err != nil {
			t.Fatalf("%d: %v", status, err)
		}
		want := `POST /nsmf-pdusession/v1/sm-contexts/ctx-1/release {"cause":"REL_DUE_TO_REACTIVATION"}`
		if ga, gb := a.got(), b.got(); len(ga) != 1 || len(gb) != 1 || gb[0] != want || ga[0] != want {
			t.Errorf("%d: A=%q B=%q", status, ga, gb)
		}
	}
}

// The restart purge, gNB setup failure, gNB loss and implicit detach send no
// cause, and an unknown SM context is not an error for them.
func TestReleaseSMContextNoCause(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	for _, tc := range []struct {
		answer  relAnswer
		wantErr bool
	}{
		{relAnswer{status: 204}, false},
		{relAnswer{404, "application/problem+json", `{"cause":"CONTEXT_NOT_FOUND"}`}, false},
		{relAnswer{status: 500}, true},
	} {
		smf, c, _ := releaseClient(t, tc.answer, tc.answer)
		sender := &NGAPSenderWithSMF{smf: c}
		if err := releaseSMContextNoCause(t.Context(), sender, logger, "ctx-1"); (err != nil) != tc.wantErr {
			t.Errorf("%d: err = %v", tc.answer.status, err)
		}
		if got := smf.got(); len(got) != 1 || got[0] != relPost {
			t.Errorf("%d: requests = %q", tc.answer.status, got)
		}
	}
}

// The release log lines carry every JSON key once with the production logger
// (which already holds nf), the POST carries X-Correlation-Id and the sent cause
// is logged.
func TestReleaseSMContextLogKeysAndCorrelation(t *testing.T) {
	gotID := make(chan string, 4)
	smf := newMockSMF(t, func(w http.ResponseWriter, r *http.Request) {
		gotID <- r.Header.Get("X-Correlation-Id")
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"cause":"CONTEXT_NOT_FOUND"}`)
	})
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil)).With("nf", nfName)
	c := &HTTPSMFClient{address: smf.addr(), client: smf.srv.Client(),
		profile: testProfile(t, "rel19"), logger: logger}
	ctx := logging.WithCorrelationID(t.Context(), "corr-1")
	data := nasmsg.SMContextReleaseData{Cause: nasmsg.SMReleaseCauseReactivation}
	if err := c.ReleaseSMContext(ctx, "ctx-1", data); !errors.Is(err, nasmsg.ErrSMContextNotFound) {
		t.Fatalf("err = %v", err)
	}
	if err := releaseSMContextNoCause(ctx, c, logger, "ctx-1"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if id := <-gotID; id != "corr-1" {
			t.Errorf("X-Correlation-Id = %q", id)
		}
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], `"cause":"REL_DUE_TO_REACTIVATION"`) ||
		!strings.Contains(lines[2], `"cause":"ALREADY_RELEASED"`) {
		t.Fatalf("log lines = %q", lines)
	}
	for _, line := range lines {
		dec := json.NewDecoder(strings.NewReader(line))
		seen := map[string]int{}
		if _, err := dec.Token(); err != nil {
			t.Fatal(err)
		}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				t.Fatal(err)
			}
			seen[key.(string)]++
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				t.Fatal(err)
			}
		}
		for k, n := range seen {
			if n != 1 {
				t.Errorf("key %q appears %d times in %s", k, n, line)
			}
		}
		if seen["nf"] != 1 {
			t.Errorf("nf missing in %s", line)
		}
	}
}

// An expired deadline on the POST is returned as is: no DELETE retry.
func TestReleaseSMContextDeadlineNoDeleteRetry(t *testing.T) {
	release := make(chan struct{})
	smf := newMockSMF(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	t.Cleanup(func() { close(release) }) // runs before the server's Close
	c := &HTTPSMFClient{address: smf.addr(), client: smf.srv.Client(),
		profile: testProfile(t, "rel19"), logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if err := c.ReleaseSMContext(ctx, "ctx-1", nasmsg.SMContextReleaseData{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if got := smf.got(); len(got) != 1 || got[0] != relPost {
		t.Errorf("requests = %q, want only the POST", got)
	}
}
