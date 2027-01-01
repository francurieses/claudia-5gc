package server_test

// Byte-identity golden for the duplicate-register 403. Captured from the code
// before binding replacement was added (git worktree at HEAD); it must pass
// unchanged under no profile and under rel17, also when the same pcfId sends a
// newer recoveryTime. Ref: TS 29.521 §4.2.2.2, §5.7.3.

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/francurieses/claudia-5gc/nf/bsf/internal/config"
	"github.com/francurieses/claudia-5gc/nf/bsf/internal/server"
	"github.com/francurieses/claudia-5gc/shared/capability"
)

func TestGolden_RegisterDuplicate403(t *testing.T) {
	for _, profile := range []string{"", "rel17"} {
		t.Run("profile="+profile, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.NFInstanceID = "test-bsf-001"
			cfg.SBI.Address = "127.0.0.1:0"
			cfg.SBI.FQDN = "bsf.test.local"
			s := server.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if profile != "" {
				p, err := capability.NewProfile(capability.ReleaseConfig{Profile: profile},
					func(string) string { return "" })
				if err != nil {
					t.Fatal(err)
				}
				s.SetProfile(p)
			}
			h := s.Handler()

			b := goldenBinding()
			b["recoveryTime"] = "2026-12-26T10:00:00Z"
			first := do(t, h, http.MethodPost, "/nbsf-management/v1/pcfBindings", b)
			if first.StatusCode != http.StatusCreated {
				t.Fatalf("first register: %d", first.StatusCode)
			}
			b["recoveryTime"] = "2026-12-26T10:05:00Z"
			checkGolden(t, "golden_register_403.txt",
				snapshot(do(t, h, http.MethodPost, "/nbsf-management/v1/pcfBindings", b)))
		})
	}
}
