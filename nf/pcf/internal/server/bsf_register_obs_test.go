package server

// bsf_register_obs_test.go - log and counter of the BSF binding register.
// Ref: TS 29.521 §4.2.2.2.

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

type stubBSF struct {
	id  string
	err error
}

func (b stubBSF) RegisterBinding(context.Context, *PcfBindingRequest) (string, error) {
	return b.id, b.err
}

func (b stubBSF) DeregisterBinding(context.Context, string) error { return nil }

func TestRegisterBSFBindingCounter(t *testing.T) {
	tests := []struct {
		name, result string
		bsf          stubBSF
	}{
		{"created", "OK", stubBSF{id: "b-1"}},
		{"existing binding", "REJECT", stubBSF{err: &BindingRejectedError{Cause: causeExistingBindingInfoFound}}},
		{"unreachable", "FAILURE", stubBSF{err: errors.New("connection refused")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newFeaturePCF(t, nil, Catalogs{})
			s.WithBSFClient(tc.bsf)
			ctr := metrics.ProcedureTotal.WithLabelValues("PCF", procPcfBindingRegister, tc.result)
			before := testutil.ToFloat64(ctr)
			s.registerBSFBinding(slog.New(slog.DiscardHandler), "p-1", &PcfBindingRequest{})
			if got := testutil.ToFloat64(ctr) - before; got != 1 {
				t.Errorf("counter %s delta = %v, want 1", tc.result, got)
			}
		})
	}
}

func TestBSFPortNotAdvertisedWarn(t *testing.T) {
	const msg = "PCF SBI port not advertised"
	tests := []struct {
		name    string
		profile *capability.Profile
		address string
		want    int
	}{
		{"rel19 no port", profileNamed(t, "rel19"), "0.0.0.0", 1},
		{"rel19 with port", profileNamed(t, "rel19"), "0.0.0.0:8006", 0},
		{"rel17 no port", profileNamed(t, "rel17"), "0.0.0.0", 0},
		{"no profile", nil, "0.0.0.0", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, logs := newFeaturePCF(t, tc.profile, Catalogs{})
			s.cfg.SBI.Address = tc.address
			s.cfg.SBI.FQDN = "pcf.test.local"
			s.WithBSFClient(stubBSF{id: "b-1"})
			// The warning is emitted before the handler returns.
			postSmPolicyWithIP(t, s, "imsi-001010000000001", "internet", "10.60.0.1")
			out := string(logs.bytes())
			if got := strings.Count(out, msg); got != tc.want {
				t.Fatalf("warnings = %d, want %d", got, tc.want)
			}
			if tc.want == 0 {
				return
			}
			for _, line := range strings.Split(out, "\n") {
				if !strings.Contains(line, msg) {
					continue
				}
				for _, field := range []string{`"level":"WARN"`, `"sbi_address":"0.0.0.0"`,
					`"cause":"PCF_PORT_NOT_ADVERTISED"`, `"spec_ref":"TS 29.521 §4.2.2.2"`} {
					if !strings.Contains(line, field) {
						t.Errorf("warning lacks %s: %s", field, line)
					}
				}
			}
		})
	}
}
