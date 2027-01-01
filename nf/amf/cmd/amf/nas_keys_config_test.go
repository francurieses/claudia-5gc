package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/mgmt"
)

// TestNASKeysOffByDefault: neither a zero config nor the shipped dev.yaml, in
// either release profile, serves the NAS keys of a registered UE.
func TestNASKeysOffByDefault(t *testing.T) {
	dev, err := os.ReadFile("../../config/dev.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, yaml := range map[string][]byte{
		"zero config":    []byte("nf_instance_id: x\n"),
		"dev.yaml":       dev,
		"dev.yaml rel17": append(bytes.Clone(dev), "\nrelease:\n  profile: rel17\n"...),
		"dev.yaml rel19": append(bytes.Clone(dev), "\nrelease:\n  profile: rel19\n"...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(mgmt.EnvExposeNASKeys, "")
			p := filepath.Join(t.TempDir(), "c.yaml")
			if err := os.WriteFile(p, yaml, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Security.exposeNASKeys {
				t.Error("expose_nas_keys resolved to true")
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			mgr := amfctx.NewManager(amfctx.AMFIdentity{}, nil, nil, logger)
			ue := mgr.AllocateUEContext(1)
			mgr.SetSUPI(ue, "imsi-001010000000001")
			ue.SecurityCtx.Active = true
			mux := http.NewServeMux()
			mgmt.RegisterUESubtree(mux, mgr, nil, logger)
			mgmt.RegisterNASKeys(mux, mgr, cfg.Security.exposeNASKeys, logger)
			get := func(sub string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/amf/v1/ue-contexts/imsi-001010000000001/"+sub, nil))
				return rec
			}
			got, want := get("nas-keys"), get("no-such-thing")
			if got.Code != http.StatusNotFound || want.Code != got.Code || got.Body.String() != want.Body.String() {
				t.Errorf("status nas-keys=%d unknown=%d, want identical 404", got.Code, want.Code)
			}
		})
	}
}

// TestLoadConfig_ExposeNASKeys: env wins over YAML; anything that is not a
// boolean is a start-up error.
func TestLoadConfig_ExposeNASKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		yaml, env     string
		want, wantErr bool
	}{
		"yaml true":    {yaml: "security:\n  expose_nas_keys: true\n", want: true},
		"env true":     {yaml: "security:\n  expose_nas_keys: false\n", env: "true", want: true},
		"env false":    {yaml: "security:\n  expose_nas_keys: true\n", env: "false"},
		"invalid env":  {yaml: "nf_instance_id: x\n", env: "enabled", wantErr: true},
		"invalid yaml": {yaml: "security:\n  expose_nas_keys: on\n", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(mgmt.EnvExposeNASKeys, tc.env)
			p := filepath.Join(t.TempDir(), "c.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfig(p)
			if tc.wantErr {
				if err == nil {
					t.Fatal("want startup error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.Security.exposeNASKeys != tc.want {
				t.Fatalf("got %v, want %v", cfg.Security.exposeNASKeys, tc.want)
			}
		})
	}
}
