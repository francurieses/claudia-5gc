package mgmt

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

const (
	keysSUPI      = "imsi-001010000000001"
	keysNoCtxSUPI = "imsi-001010000000002"
)

type ueMap map[string]*amfctx.UEContext

func (m ueMap) GetBySUPI(s string) (*amfctx.UEContext, bool) { ue, ok := m[s]; return ue, ok }
func (m ueMap) ListContexts() []amfctx.UESnapshot            { return []amfctx.UESnapshot{} }

type fakeActions struct {
	fakeReleaser
	deregs int
}

func (f *fakeActions) SendNetworkDeregistration(context.Context, *amfctx.UEContext, byte, uint8, bool) error {
	f.deregs++
	return nil
}

// Synthetic test keys, not real key material.
var (
	testKEnc = bytes.Repeat([]byte{0xa5}, 16)
	testKInt = bytes.Repeat([]byte{0x3c}, 16)
	testKAMF = bytes.Repeat([]byte{0x7d}, 32)
)

func keysUEs() ueMap {
	ue := &amfctx.UEContext{}
	ue.SecurityCtx = amfctx.SecurityContext{Active: true, CipheringAlgID: 2,
		KNASenc: testKEnc, KNASint: testKInt, KAMF: testKAMF, DownlinkCount: 3, UplinkCount: 4}
	return ueMap{keysSUPI: ue, keysNoCtxSUPI: &amfctx.UEContext{}}
}

func keysMux(ues ueMap, act *fakeActions, enabled bool, logs io.Writer) *http.ServeMux {
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /amf/v1/ue-contexts/{supi}", func(w http.ResponseWriter, _ *http.Request) {})
	RegisterUESubtree(mux, ues, act, logger)
	RegisterNASKeys(mux, ues, enabled, logger)
	return mux
}

func mgmtReq(mux *http.ServeMux, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func assertNoKeys(t *testing.T, logs string) {
	t.Helper()
	for i, k := range [][]byte{testKEnc, testKInt, testKAMF} {
		// slog's JSON handler writes a raw []byte as base64.
		if strings.Contains(strings.ToLower(logs), hex.EncodeToString(k)) ||
			strings.Contains(logs, base64.RawStdEncoding.EncodeToString(k)) {
			t.Errorf("key #%d value found in logs", i)
		}
	}
}

// TestNASKeysDisabledIsUnknownPath: with the switch off the nas-keys path
// answers exactly like any other unknown path, and nothing is logged.
func TestNASKeysDisabledIsUnknownPath(t *testing.T) {
	var logs bytes.Buffer
	mux := keysMux(keysUEs(), &fakeActions{}, false, &logs)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodDelete, http.MethodPost, http.MethodPut} {
		got := mgmtReq(mux, method, "/amf/v1/ue-contexts/"+keysSUPI+"/nas-keys")
		want := mgmtReq(mux, method, "/amf/v1/ue-contexts/"+keysSUPI+"/no-such-thing")
		if got.Code != http.StatusNotFound || want.Code != http.StatusNotFound {
			t.Errorf("%s: status nas-keys=%d unknown=%d, want 404/404", method, got.Code, want.Code)
		}
		if got.Body.String() != want.Body.String() || got.Header().Get("Content-Type") != want.Header().Get("Content-Type") {
			t.Errorf("%s: response differs from an unknown path", method)
		}
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected log output with the switch off (%d bytes)", logs.Len())
	}
}

// TestNASKeysEnabled: same JSON fields as before, no-store, 404/409, WARN lines
// without key values.
func TestNASKeysEnabled(t *testing.T) {
	var logs bytes.Buffer
	mux := keysMux(keysUEs(), &fakeActions{}, true, &logs)

	var start map[string]any
	if err := json.Unmarshal(logs.Bytes(), &start); err != nil {
		t.Fatalf("want one start-up log line: %v", err)
	}
	if start["level"] != "WARN" || start["nf"] != "AMF" || start["interface"] != "OAM" || start["procedure"] == nil ||
		!strings.Contains(start["msg"].(string), EnvExposeNASKeys) ||
		!strings.Contains(start["msg"].(string), "without authentication") {
		t.Errorf("start-up log = %v", start)
	}

	for _, tc := range []struct {
		supi, result string
		code         int
	}{
		{keysSUPI, "OK", http.StatusOK},
		{"imsi-001010000000999", "REJECT", http.StatusNotFound},
		{keysNoCtxSUPI, "REJECT", http.StatusConflict},
	} {
		logs.Reset()
		rec := mgmtReq(mux, http.MethodGet, "/amf/v1/ue-contexts/"+tc.supi+"/nas-keys")
		if rec.Code != tc.code {
			t.Fatalf("%s: status=%d, want %d", tc.supi, rec.Code, tc.code)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: Cache-Control not no-store", tc.supi)
		}
		var line map[string]any
		if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
			t.Fatalf("%s: want one log line: %v", tc.supi, err)
		}
		if line["level"] != "WARN" || line["supi"] != tc.supi || line["result"] != tc.result {
			t.Errorf("%s: log = %v", tc.supi, line)
		}
		assertNoKeys(t, logs.String())
		if tc.code != http.StatusOK {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal("response is not JSON")
		}
		for _, f := range []string{"supi", "cipher_alg_id", "cipher_alg_name", "k_nasenc_hex",
			"k_nasint_hex", "nas_dl_count", "nas_ul_count", "wireshark_hint"} {
			if _, ok := body[f]; !ok {
				t.Errorf("field %s missing", f)
			}
		}
		if len(body) != 8 || body["k_nasenc_hex"] != hex.EncodeToString(testKEnc) ||
			body["k_nasint_hex"] != hex.EncodeToString(testKInt) {
			t.Errorf("unexpected response content (%d fields)", len(body))
		}
	}
}

// TestResolveExposeNASKeys: default off, env wins both ways, fail closed.
func TestResolveExposeNASKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		yaml, env string
		want      bool
		wantErr   bool
	}{
		"default":        {},
		"yaml true":      {yaml: "true", want: true},
		"yaml false":     {yaml: "false"},
		"env true":       {yaml: "false", env: "true", want: true},
		"env false":      {yaml: "true", env: "false"},
		"env 1":          {env: "1", want: true},
		"invalid env":    {env: "yes", wantErr: true},
		"invalid env on": {yaml: "true", env: "on", wantErr: true},
		"blank env":      {env: " ", wantErr: true},
		"invalid yaml":   {yaml: "enabled", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvExposeNASKeys, tc.env)
			got, err := ResolveExposeNASKeys(tc.yaml)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("got %v, err %v; want %v, err %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
