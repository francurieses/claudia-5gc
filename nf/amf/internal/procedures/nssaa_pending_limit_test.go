package procedures

// nssaa_pending_limit_test.go - the Pending NSSAI holds up to 16 S-NSSAIs, and
// the retry and start guards of a UE without NSSAA capability.
// Ref: TS 24.501 §4.6.2.2, §5.4.7.1, §9.11.3.37

import (
	"context"
	"io"
	"log/slog"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

func limitHandler() *RegistrationHandler {
	h := &RegistrationHandler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h.WithNSSAA(&fakeNSSAA{})
	h.WithNSSAASpecLiteral(true)
	return h
}

func TestPendingNSSAILimit(t *testing.T) {
	for _, n := range []int{8, 9, 16, 17} {
		ue := &amfctx.UEContext{}
		for i := range n {
			ue.PendingNSSAA = append(ue.PendingNSSAA, amfctx.SNSSAISubscribed{SST: uint8(i + 1), SD: "000001"})
		}
		ra := &nas.RegistrationAccept{RegistrationResult: 1}
		limitHandler().applyNSSAAAcceptIEs(ra, ue)
		b, err := nas.EncodeRegistrationAccept(ra)
		if err != nil {
			t.Fatal(err)
		}
		got, err := nas.DecodeRegistrationAccept(b)
		if err != nil {
			t.Fatal(err)
		}
		want := min(n, 16)
		if got.PendingNSSAI == nil || len(got.PendingNSSAI.SNSSAIs) != want || len(ue.PendingNSSAA) != want {
			t.Errorf("n=%d: announced=%+v queued=%d, want %d", n, got.PendingNSSAI, len(ue.PendingNSSAA), want)
		}
	}
}

func TestNoNSSAASignallingWhenDeclined(t *testing.T) {
	s := amfctx.SNSSAISubscribed{SST: 1, SD: "000002", SubjectToNSSAA: true}
	ue := &amfctx.UEContext{Capability5GMM: &nas.FiveGMMCapability{},
		NSSAAPendingStatus: []amfctx.SNSSAISubscribed{s}}
	h := limitHandler()
	if h.RetryPendingNSSAA(ue) {
		t.Error("PENDING slice retried")
	}
	ue.PendingNSSAA = []amfctx.SNSSAISubscribed{s}
	if _, started := h.StartNSSAA(context.Background(), ue); started {
		t.Error("exchange started")
	}
}
