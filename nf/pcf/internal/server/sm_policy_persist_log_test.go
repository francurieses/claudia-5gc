package server

// The N36 write-through failure lines of the SM policy override set/delete
// carry "supi" exactly once. Ref: root CLAUDE.md "Logging - Required Format".

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/francurieses/claudia-5gc/shared/types"
)

type failingUDR struct {
	UDRClient
	getErr, putErr error
}

func (f failingUDR) GetSmPolicyData(context.Context, string) (*types.SmPolicyData, error) {
	return nil, f.getErr
}

func (f failingUDR) PutSmPolicyData(context.Context, *types.SmPolicyData) error { return f.putErr }

func TestSmPolicyOverrideUDRFailure_SingleSUPIKey(t *testing.T) {
	const path = "/pcf-internal/v1/subscribers/" + udrTestSUPI + "/sm-policy-override"
	boom := errors.New("udr down")
	for name, udr := range map[string]failingUDR{
		"read fails":  {getErr: boom},
		"write fails": {putErr: boom},
	} {
		t.Run(name, func(t *testing.T) {
			s, logs := newFeaturePCF(t, nil, Catalogs{})
			s.udrClient = udr
			if res := serveWithCorr(s, http.MethodPut, path, `{"5qi":7}`); res.StatusCode != http.StatusOK {
				t.Fatalf("set status %d", res.StatusCode)
			}
			if res := serveWithCorr(s, http.MethodDelete, path, ""); res.StatusCode != http.StatusNoContent {
				t.Fatalf("delete status %d", res.StatusCode)
			}
			n36 := 0
			for _, line := range bytes.Split(bytes.TrimSpace(logs.bytes()), []byte("\n")) {
				if !bytes.Contains(line, []byte(`"procedure"`)) {
					continue // startup lines from New
				}
				if got := bytes.Count(line, []byte(`"supi"`)); got != 1 {
					t.Errorf("%d \"supi\" keys, want 1: %s", got, line)
				}
				if bytes.Contains(line, []byte(`"interface":"N36"`)) {
					n36++
				}
			}
			if n36 != 2 {
				t.Errorf("N36 failure lines = %d, want 2 (set and delete)", n36)
			}
		})
	}
}
