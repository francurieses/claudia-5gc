package ngap

// handover_abort_gaps_test.go — AMF-013: aborts while the PREPARING SMF leg is in flight,
// the serving-association guard of a weak tombstone, terminated answers that hit a
// tombstone and NG RESET pruning of tombstones. Ref: docs/procedures/N2Handover.md
// §10.3-§10.5; TS 38.413 §8.7.4, §10.3.4.2, §10.6.

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

// preparingTriggers are the gNB events that abort a handover in phase PREPARING.
var preparingTriggers = []struct {
	name   string
	fire   func(t *testing.T, h *abHarness)
	srcMsg []string
	tgtMsg []string
	result string
}{
	{"source loss", func(t *testing.T, h *abHarness) { h.gnbEvent(t, h.src, "loss", h.ranOld) },
		nil, nil, smfResultFailure},
	{"source NG RESET all", func(t *testing.T, h *abHarness) { h.gnbEvent(t, h.src, "reset-all", h.ranOld) },
		[]string{"NGResetAcknowledge"}, nil, smfResultFailure},
	{"source NG RESET partial", func(t *testing.T, h *abHarness) { h.gnbEvent(t, h.src, "reset-part", h.ranOld) },
		[]string{"NGResetAcknowledge"}, nil, smfResultFailure},
	{"target loss", func(t *testing.T, h *abHarness) { h.gnbEvent(t, h.tgt, "loss", 0) },
		[]string{"HandoverPreparationFailure"}, nil, smfResultReject},
	{"target NG RESET all", func(t *testing.T, h *abHarness) { h.gnbEvent(t, h.tgt, "reset-all", 0) },
		[]string{"HandoverPreparationFailure"}, []string{"NGResetAcknowledge"}, smfResultReject},
	// No target RAN UE NGAP ID exists yet: the item carries the AMF UE NGAP ID only.
	{"target NG RESET partial", func(t *testing.T, h *abHarness) {
		pdu, err := BuildNGResetForTest(NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID)}}})
		h.dispatch(t, h.tgt, pdu, err)
	}, []string{"HandoverPreparationFailure"}, []string{"NGResetAcknowledge"}, smfResultReject},
}

func TestN2Abort_DuringPreparingLeg(t *testing.T) {
	ok := func(t *testing.T, psi uint8) SMFUpdateResult {
		return SMFUpdateResult{HTTPStatus: 200, HoState: hoStatePreparing,
			N2SmInfoType: n2InfoPDUResSetupReq, N2SmInfo: setupReqTransfer(t, psi)}
	}
	unknown := SMFUpdateResult{Err: errors.New("down")}
	rejected := SMFUpdateResult{HTTPStatus: 404}
	for _, outcome := range []struct {
		name      string
		psi1      *SMFUpdateResult // nil: accepted
		psi2      *SMFUpdateResult
		cancelled []uint8
	}{
		{"both accepted", nil, nil, []uint8{1, 2}},
		{"one unknown", nil, &unknown, []uint8{1, 2}},
		{"one rejected", nil, &rejected, []uint8{1}},
		{"none accepted", &unknown, &rejected, []uint8{1}},
	} {
		for _, tr := range preparingTriggers {
			t.Run(tr.name+"/"+outcome.name, func(t *testing.T) {
				h := newAbHarness(t)
				block := make(chan struct{})
				for psi, res := range map[uint8]*SMFUpdateResult{1: outcome.psi1, 2: outcome.psi2} {
					answer := ok(t, psi)
					if res != nil {
						answer = *res
					}
					h.smf.answer("required:"+ref(psi), func(context.Context, []byte) SMFUpdateResult {
						<-block
						return answer
					})
				}
				nhBefore, nccBefore, _ := h.ue.NHState()
				before := procCount(t, procN2Handover, tr.result)
				h.srv.StartHandoverRequiredForTest(context.Background(), h.src, h.required(1, 2))
				h.smf.expect(t, 2)
				tr.fire(t, h)
				close(block)
				h.wait()
				h.wantMsgs(t, h.srcLn, tr.srcMsg...)
				h.wantMsgs(t, h.tgtLn, tr.tgtMsg...)
				if tr.result == smfResultReject {
					h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
				}
				if nh, ncc, _ := h.ue.NHState(); ncc != nccBefore || nh != nhBefore {
					t.Fatalf("NCC consumed: %d -> %d", nccBefore, ncc)
				}
				h.wantCancelled(t, outcome.cancelled...)
				h.wantAborted(t, tr.result, before)
				if n := tombCount(h.srv); n != 0 {
					t.Fatalf("tombstones = %d for a request never written", n)
				}
			})
		}
	}
}

// The abort happens while the PREPARING leg is still queued on the UE's serial queue.
func TestN2Abort_WhilePreparingLegQueued(t *testing.T) {
	for _, tr := range preparingTriggers {
		t.Run(tr.name, func(t *testing.T) {
			h := newAbHarness(t)
			block := make(chan struct{})
			h.ue.EnqueueSerial(func() { <-block })
			_, nccBefore, _ := h.ue.NHState()
			before := procCount(t, procN2Handover, tr.result)
			h.srv.StartHandoverRequiredForTest(context.Background(), h.src, h.required(1, 2))
			tr.fire(t, h)
			close(block)
			h.wait()
			h.wantMsgs(t, h.srcLn, tr.srcMsg...)
			h.wantMsgs(t, h.tgtLn, tr.tgtMsg...)
			if calls := h.smf.callsOf("required"); len(calls) != 0 {
				t.Fatalf("PREPARING calls after the abort = %d", len(calls))
			}
			if _, ncc, _ := h.ue.NHState(); ncc != nccBefore {
				t.Fatalf("NCC consumed: %d -> %d", nccBefore, ncc)
			}
			h.wantCancelled(t)
			h.wantAborted(t, tr.result, before)
		})
	}
}

// onLog runs fn when a record with message msg is logged.
type onLog struct {
	slog.Handler
	msg string
	fn  func()
}

func (o onLog) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == o.msg {
		o.fn()
	}
	return o.Handler.Handle(ctx, r)
}

func (o onLog) WithAttrs(a []slog.Attr) slog.Handler {
	return onLog{o.Handler.WithAttrs(a), o.msg, o.fn}
}

// The claim lands after the NH chain advance and before phase REQUESTED: the HANDOVER
// REQUEST must not be written (the NCC is already consumed here).
func TestN2Abort_BeforeRequestedPhase(t *testing.T) {
	for _, tr := range preparingTriggers {
		t.Run(tr.name, func(t *testing.T) {
			h := newAbHarness(t)
			h.srv.logger = slog.New(onLog{h.srv.logger.Handler(), "HandoverRequired: NH chain advanced",
				func() { tr.fire(t, h) }})
			before := procCount(t, procN2Handover, tr.result)
			h.srv.HandleHandoverRequiredForTest(context.Background(), h.src, h.required(1, 2))
			h.wait()
			h.wantMsgs(t, h.srcLn, tr.srcMsg...)
			h.wantMsgs(t, h.tgtLn, tr.tgtMsg...)
			h.wantCancelled(t, 1, 2)
			h.wantAborted(t, tr.result, before)
			if n := tombCount(h.srv); n != 0 {
				t.Fatalf("tombstones = %d for a request never written", n)
			}
		})
	}
}

// After T14 (weak tombstone) and a successful handover to the same target, a duplicate
// ACKNOWLEDGE with the serving RAN UE NGAP ID must not release the serving UE.
func TestN2Late_WeakTombstoneKeepsServingAssociation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ran      int64
		released bool
	}{
		{"serving RAN UE NGAP ID", 8, false},
		{"other RAN UE NGAP ID", 99, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
			h.wait()
			h.requested(t)
			h.ack()
			h.notify(h.tgt, 8)
			h.wait()
			if n := tombCount(h.srv); n != 1 {
				t.Fatalf("tombstones = %d, want the weak one", n)
			}
			late := h.admit(1, 2)
			late.RANUENGAPId = tc.ran
			h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, late)
			h.wait()
			want := []string{"HandoverRequest", "HandoverRequest"}
			if tc.released {
				want = append(want, "UEContextReleaseCommand")
			}
			h.wantMsgs(t, h.tgtLn, want...)
			if tc.released {
				h.wantRelease(t, 2, tc.ran)
			}
			h.ue.Lock()
			defer h.ue.Unlock()
			if h.ue.RANUENGAPId != 8 || h.ue.CMState != amfctx.CMConnected {
				t.Fatalf("serving UE changed: ran=%d cm=%v", h.ue.RANUENGAPId, h.ue.CMState)
			}
		})
	}
}

// ackWithoutContainer is a HANDOVER REQUEST ACKNOWLEDGE lacking the mandatory Target to
// Source Transparent Container (terminated per TS 38.413 §10.3.5).
func ackWithoutContainer(amfID, ran int64) ([]byte, error) {
	ack := &ngapType.HandoverRequestAcknowledge{}
	ack.ProtocolIEs.List = []ngapType.HandoverRequestAcknowledgeIEs{
		{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFUENGAPID},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.HandoverRequestAcknowledgeIEsValue{Present: ngapType.HandoverRequestAcknowledgeIEsPresentAMFUENGAPID,
				AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfID}}},
		{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.HandoverRequestAcknowledgeIEsValue{Present: ngapType.HandoverRequestAcknowledgeIEsPresentRANUENGAPID,
				RANUENGAPID: &ngapType.RANUENGAPID{Value: ran}}},
	}
	return libngap.Encoder(ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome,
		SuccessfulOutcome: &ngapType.SuccessfulOutcome{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeHandoverResourceAllocation},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
			Value: ngapType.SuccessfulOutcomeValue{Present: ngapType.SuccessfulOutcomePresentHandoverRequestAcknowledge,
				HandoverRequestAcknowledge: ack},
		}})
}

func TestN2Late_TerminatedAnswerAfterAbort(t *testing.T) {
	t.Run("ACK: released once", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		h.gnbEvent(t, h.src, "loss", h.ranOld)
		h.wait()
		pdu, err := ackWithoutContainer(h.amfID, 8)
		h.dispatch(t, h.tgt, pdu, err)
		h.dispatch(t, h.tgt, pdu, nil)
		h.ack()
		h.wait()
		h.wantMsgs(t, h.srcLn)
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantRelease(t, 1, 8)
		if n := tombCount(h.srv); n != 1 {
			t.Fatalf("tombstones = %d, want 1 until RELEASE COMPLETE", n)
		}
		h.releaseComplete(h.tgt, 8)
		if n := tombCount(h.srv); n != 0 {
			t.Fatalf("tombstones = %d after RELEASE COMPLETE", n)
		}
	})
	t.Run("HANDOVER FAILURE: tombstone removed", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		h.gnbEvent(t, h.src, "loss", h.ranOld)
		h.wait()
		pdu, err := BuildHandoverFailureForTest(h.amfID, radioCause(22), nil)
		if err == nil {
			pdu, err = InjectProtocolIEForTest(pdu, 60000, ngapType.CriticalityPresentReject, []byte{0})
		}
		h.dispatch(t, h.tgt, pdu, err)
		h.wait()
		h.wantMsgs(t, h.srcLn)
		h.wantMsgs(t, h.tgtLn, "HandoverRequest")
		if n := tombCount(h.srv); n != 0 {
			t.Fatalf("tombstones = %d, want 0", n)
		}
	})
}

func TestN2Abort_NGResetPrunesTombstones(t *testing.T) {
	for _, tc := range []struct {
		name  string
		acked bool // tombstone knows the target RAN UE NGAP ID
		reset func(h *abHarness) NGResetParams
		want  int
	}{
		{"all", true, func(*abHarness) NGResetParams { return NGResetParams{ResetAll: true} }, 0},
		{"matching pair", true, func(h *abHarness) NGResetParams {
			return NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID), RAN: i64(8)}}}
		}, 0},
		{"matching RAN only", true, func(*abHarness) NGResetParams {
			return NGResetParams{Items: []ResetItem{{RAN: i64(8)}}}
		}, 0},
		{"other RAN UE NGAP ID", true, func(h *abHarness) NGResetParams {
			return NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID), RAN: i64(99)}}}
		}, 1},
		{"other AMF UE NGAP ID", true, func(h *abHarness) NGResetParams {
			return NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID + 100)}}}
		}, 1},
		{"unanswered, AMF ID only", false, func(h *abHarness) NGResetParams {
			return NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID)}}}
		}, 0},
		{"unanswered, RAN 0 does not match", false, func(*abHarness) NGResetParams {
			return NGResetParams{Items: []ResetItem{{RAN: i64(0)}}}
		}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			if tc.acked {
				release := h.ackBlocked(t)
				h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
				release()
			} else {
				h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
			}
			h.wait()
			if n := tombCount(h.srv); n != 1 {
				t.Fatalf("tombstones = %d before the reset, want 1", n)
			}
			pdu, err := BuildNGResetForTest(tc.reset(h))
			h.dispatch(t, h.tgt, pdu, err)
			h.wait()
			if n := tombCount(h.srv); n != tc.want {
				t.Fatalf("tombstones = %d, want %d", n, tc.want)
			}
		})
	}
}
