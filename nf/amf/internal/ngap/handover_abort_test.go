package ngap

// handover_abort_test.go — AMF-013: every trigger T1-T16 and late message L1-L10 of
// docs/procedures/N2Handover.md §10, with exact NGAP message lists and cancelled PSI sets.
// Ref: TS 38.413 §8.4.1.3, §8.4.2.3, §10.6; TS 29.502 §5.2.2.3.4.4.

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

// ---- harness ------------------------------------------------------------------------

type abHarness struct {
	*n2Harness
	disconnected []*amfctx.UEContext
}

func newAbHarness(t *testing.T) *abHarness {
	t.Helper()
	h := &abHarness{n2Harness: newN2Harness(t)}
	cancel := h.smf.hook("cancel")
	h.srv.onHandoverCancel = func(ctx context.Context, r string) SMFUpdateResult { return cancel(ctx, r, nil) }
	h.srv.onGNBDisconnect = func(_ context.Context, ue *amfctx.UEContext) { h.disconnected = append(h.disconnected, ue) }
	h.srv.SetSMFHOUpdateTimeoutForTest(smfTestWait * 2)
	for _, p := range []uint8{1, 2} {
		h.smf.answer("required:"+ref(p), fixed(SMFUpdateResult{HTTPStatus: 200, HoState: hoStatePreparing,
			N2SmInfoType: n2InfoPDUResSetupReq, N2SmInfo: setupReqTransfer(t, p)}))
		h.smf.answer("hoack:"+ref(p), fixed(SMFUpdateResult{HTTPStatus: 200, HoState: hoStatePrepared,
			N2SmInfoType: n2InfoHandoverCmd, N2SmInfo: hoCmdTransfer(t, p)}))
	}
	return h
}

func (h *abHarness) wait() { h.srv.WaitN2HandoverForTest(h.amfID) }

// requested runs HANDOVER REQUIRED for PSIs 1 and 2 (HANDOVER REQUEST stays recorded).
func (h *abHarness) requested(t *testing.T) {
	t.Helper()
	h.srv.HandleHandoverRequiredForTest(context.Background(), h.src, h.required(1, 2))
}

func (h *abHarness) ack() {
	h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, h.admit(1, 2))
}

// ackBlocked starts the ACK leg with the PREPARED answer of PSI 2 held until the returned
// function is called.
func (h *abHarness) ackBlocked(t *testing.T) func() {
	t.Helper()
	block := make(chan struct{})
	h.smf.answer("hoack:"+ref(2), func(context.Context, []byte) SMFUpdateResult {
		<-block
		return SMFUpdateResult{HTTPStatus: 200, HoState: hoStatePrepared}
	})
	h.srv.StartHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, h.admit(1, 2))
	for n := 0; n < 4; n++ { // 2 PREPARING + 2 PREPARED calls
		h.smf.expect(t, 1)
	}
	return func() { close(block) }
}

func (h *abHarness) notify(gnb *GNBContext, ran int64) {
	h.srv.HandleHandoverNotifyForTest(context.Background(), gnb, &HandoverNotifyMsg{AMFUENGAPId: h.amfID, RANUENGAPId: ran})
}

func (h *abHarness) dispatch(t *testing.T, gnb *GNBContext, pdu []byte, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	h.srv.DispatchNGAPForTest(context.Background(), gnb, pdu)
}

func ngapName(t *testing.T, raw []byte) string {
	t.Helper()
	p, err := libngap.Decoder(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	switch {
	case p.InitiatingMessage != nil:
		v := p.InitiatingMessage.Value
		switch {
		case v.HandoverRequest != nil:
			return "HandoverRequest"
		case v.UEContextReleaseCommand != nil:
			return "UEContextReleaseCommand"
		case v.ErrorIndication != nil:
			return "ErrorIndication"
		}
	case p.SuccessfulOutcome != nil:
		v := p.SuccessfulOutcome.Value
		switch {
		case v.HandoverCommand != nil:
			return "HandoverCommand"
		case v.NGResetAcknowledge != nil:
			return "NGResetAcknowledge"
		}
	case p.UnsuccessfulOutcome != nil && p.UnsuccessfulOutcome.Value.HandoverPreparationFailure != nil:
		return "HandoverPreparationFailure"
	}
	return "other"
}

func (h *abHarness) wantMsgs(t *testing.T, ln *fakeLink, want ...string) {
	t.Helper()
	var got []string
	for _, p := range ln.pdus() {
		got = append(got, ngapName(t, p.raw))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("NGAP messages = %v, want %v", got, want)
	}
}

func (h *abHarness) wantCancelled(t *testing.T, psis ...uint8) {
	t.Helper()
	var got, want []string
	for _, c := range h.smf.callsOf("cancel") {
		got = append(got, c.ref)
	}
	for _, p := range psis {
		want = append(want, ref(p))
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Fatalf("cancelled = %v, want %v", got, want)
	}
}

// wantCause checks the Cause of the n-th message of ln.
func (h *abHarness) wantCause(t *testing.T, ln *fakeLink, n, present int, value int64) {
	t.Helper()
	p, err := libngap.Decoder(ln.pdus()[n].raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var c *ngapType.Cause
	switch {
	case p.UnsuccessfulOutcome != nil:
		for _, ie := range p.UnsuccessfulOutcome.Value.HandoverPreparationFailure.ProtocolIEs.List {
			if ie.Value.Cause != nil {
				c = ie.Value.Cause
			}
		}
	default:
		for _, ie := range p.InitiatingMessage.Value.UEContextReleaseCommand.ProtocolIEs.List {
			if ie.Value.Cause != nil {
				c = ie.Value.Cause
			}
		}
	}
	gp, gv, _ := causeFromNGAP(*c)
	if gp != present || gv != value {
		t.Fatalf("cause = %d/%d, want %d/%d", gp, gv, present, value)
	}
}

func releasePair(t *testing.T, raw []byte) (int64, int64) {
	t.Helper()
	p, err := libngap.Decoder(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	for _, ie := range p.InitiatingMessage.Value.UEContextReleaseCommand.ProtocolIEs.List {
		if ie.Value.UENGAPIDs != nil && ie.Value.UENGAPIDs.UENGAPIDPair != nil {
			pair := ie.Value.UENGAPIDs.UENGAPIDPair
			return pair.AMFUENGAPID.Value, pair.RANUENGAPID.Value
		}
	}
	t.Fatalf("no UE NGAP ID pair")
	return 0, 0
}

func (h *abHarness) wantRelease(t *testing.T, n int, ran int64) {
	t.Helper()
	a, r := releasePair(t, h.tgtLn.pdus()[n].raw)
	if a != h.amfID || r != ran {
		t.Fatalf("release pair = %d/%d, want %d/%d", a, r, h.amfID, ran)
	}
	h.wantCause(t, h.tgtLn, n, ngapCausePresentRadioNetwork, n2CauseHOCancelled)
}

func (h *abHarness) wantOnSource(t *testing.T) {
	t.Helper()
	h.ue.Lock()
	defer h.ue.Unlock()
	if h.ue.RANUENGAPId != h.ranOld || h.ue.CMState != amfctx.CMConnected || len(h.ue.PDUSessions) != 3 {
		t.Fatalf("UE changed: ran=%d cm=%v sessions=%d", h.ue.RANUENGAPId, h.ue.CMState, len(h.ue.PDUSessions))
	}
}

func (h *abHarness) wantAborted(t *testing.T, result string, before float64) {
	t.Helper()
	if h.srv.HasPendingN2HandoverForTest(h.amfID) {
		t.Fatalf("handover still pending")
	}
	if got := procCount(t, procN2Handover, result); got != before+1 {
		t.Fatalf("N2Handover %s = %v, want %v", result, got, before+1)
	}
	h.tgt.mu.Lock()
	defer h.tgt.mu.Unlock()
	if len(h.tgt.UEs) != 0 {
		t.Fatalf("UE left on the target gNB")
	}
}

const radio = ngapCausePresentRadioNetwork

func radioCause(v int64) *ngapType.Cause {
	c := buildCause(ngapType.CausePresentRadioNetwork, v)
	return &c
}

// ---- triggers --------------------------------------------------------------------------

func TestN2Abort_T1_HandoverFailure(t *testing.T) {
	container := []byte{0xca, 0xfe, 0, 1}
	for _, tc := range []struct {
		name      string
		cause     *ngapType.Cause
		container []byte
		value     int64
	}{
		{"relayed", radioCause(22), nil, 22},
		{"container", radioCause(22), container, 22},
		{"no cause", nil, nil, n2CauseTargetFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			before := procCount(t, procN2Handover, smfResultReject)
			ok := procCount(t, procN2SMFCancel, smfResultOK)
			pdu, err := BuildHandoverFailureForTest(h.amfID, tc.cause, tc.container)
			h.dispatch(t, h.tgt, pdu, err)
			h.wait()
			h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
			h.wantMsgs(t, h.tgtLn, "HandoverRequest")
			h.wantCause(t, h.srcLn, 0, radio, tc.value)
			p, _ := libngap.Decoder(h.srcLn.pdus()[0].raw)
			ies := p.UnsuccessfulOutcome.Value.HandoverPreparationFailure.ProtocolIEs.List
			last := ies[len(ies)-1]
			if tc.container == nil && last.Id.Value != ngapType.ProtocolIEIDCause {
				t.Fatalf("unexpected last IE %d", last.Id.Value)
			}
			if tc.container != nil && (last.Id.Value != 262 ||
				string(last.Value.TargettoSourceFailureTransparentContainer.Value) != string(tc.container)) {
				t.Fatalf("container not relayed as the last IE")
			}
			h.wantCancelled(t, 1, 2)
			h.wantAborted(t, smfResultReject, before)
			h.wantOnSource(t)
			if got := procCount(t, procN2SMFCancel, smfResultOK); got != ok+2 {
				t.Fatalf("cancel metric = %v, want %v", got, ok+2)
			}
			// L4-like: a repeated FAILURE is ignored.
			h.dispatch(t, h.tgt, pdu, nil)
			h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		})
	}
}

func TestN2Abort_T2_AllFailedAtAck(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	before := procCount(t, procN2Handover, smfResultReject)
	h.smf.answer("resallocfail:"+ref(1), fixed(SMFUpdateResult{HTTPStatus: 403, N2SmInfoType: n2InfoHandoverPrepFail}))
	h.smf.answer("hoack:"+ref(2), fixed(SMFUpdateResult{HTTPStatus: 500}))
	ack := h.admit(2)
	ack.FailedSessions = []PDUSessionHOFailedItem{{PDUSessionID: 1}}
	h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, ack)
	h.wait()
	h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
	h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
	h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
	h.wantRelease(t, 1, 8)
	h.wantCancelled(t, 1) // target-failed yes, SMF-rejected no
	h.wantAborted(t, smfResultReject, before)
}

func TestN2Abort_T3_T4_Command(t *testing.T) {
	for _, tc := range []string{"T3 build", "T4 write"} {
		t.Run(tc, func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			before := procCount(t, procN2Handover, smfResultReject)
			if tc == "T3 build" {
				h.srv.FailHandoverCommandBuildForTest(true)
			} else {
				h.src.SetTransportForTest("10.0.0.1:1", func(pdu []byte, info *sctp.SndRcvInfo) (int, error) {
					if ngapName(t, pdu) == "HandoverCommand" {
						return 0, errors.New("write failed")
					}
					return h.srcLn.write(pdu, info)
				})
			}
			h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, h.admit(1)) // PSI 2 omitted
			h.wait()
			h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
			h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
			h.wantCause(t, h.srcLn, 0, ngapType.CausePresentMisc, n2CauseMiscUnspecified)
			h.wantRelease(t, 1, 8)
			h.wantCancelled(t, 1, 2)
			h.wantAborted(t, smfResultReject, before)
			h.wantOnSource(t)
		})
	}
}

func TestN2Abort_T5_RequestFailure(t *testing.T) {
	for _, tc := range []string{"build", "write", "no-nh-chain"} {
		t.Run(tc, func(t *testing.T) {
			h := newAbHarness(t)
			before := procCount(t, procN2Handover, smfResultReject)
			switch tc {
			case "build":
				h.srv.FailHandoverRequestBuildForTest(true)
			case "write":
				h.tgt.SetTransportForTest("10.0.0.2:1", func([]byte, *sctp.SndRcvInfo) (int, error) {
					return 0, errors.New("write failed")
				})
			case "no-nh-chain":
				// The chain breaks while the PREPARING leg runs.
				h.smf.answer("required:"+ref(1), func(context.Context, []byte) SMFUpdateResult {
					h.ue.Lock()
					h.ue.SecurityCtx.KAMF = nil
					h.ue.Unlock()
					return SMFUpdateResult{HTTPStatus: 200}
				})
			}
			h.requested(t)
			h.wait()
			h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
			h.wantMsgs(t, h.tgtLn)
			h.wantCancelled(t, 1, 2)
			h.wantAborted(t, smfResultReject, before)
			if len(h.srv.n2Tombstones) != 0 {
				t.Fatalf("tombstone kept for a request never written")
			}
		})
	}
}

func TestN2Abort_T6_AllRejectedAtPreparing_CancelsTimedOutOnly(t *testing.T) {
	h := newAbHarness(t)
	h.srv.SetSMFHOUpdateTimeoutForTest(smfTestWait / 10)
	h.smf.answer("required:"+ref(1), func(ctx context.Context, _ []byte) SMFUpdateResult {
		<-ctx.Done()
		return SMFUpdateResult{Err: ctx.Err()}
	})
	h.smf.answer("required:"+ref(2), fixed(SMFUpdateResult{HTTPStatus: 404}))
	before := procCount(t, procN2Handover, smfResultReject)
	h.requested(t)
	h.wait()
	h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
	h.wantMsgs(t, h.tgtLn)
	h.wantCancelled(t, 1)
	h.wantAborted(t, smfResultReject, before)
}

func TestN2Abort_T7_T8_UEContextGone(t *testing.T) {
	t.Run("T7 at ACK", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		before := procCount(t, procN2Handover, smfResultReject)
		h.srv.mgr.Remove(context.Background(), h.ue)
		h.ack()
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantCause(t, h.srcLn, 0, radio, int64(ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID))
		h.wantRelease(t, 1, 8)
		h.wantCancelled(t, 1, 2)
		h.wantAborted(t, smfResultReject, before)
	})
	t.Run("T8 at NOTIFY", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		h.ack()
		before := procCount(t, procN2Handover, smfResultFailure)
		h.srv.mgr.Remove(context.Background(), h.ue)
		h.notify(h.tgt, 8)
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverCommand")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantCancelled(t, 1, 2)
		h.wantAborted(t, smfResultFailure, before)
	})
}

// gnbEvent applies the loss or NG RESET of a gNB.
func (h *abHarness) gnbEvent(t *testing.T, gnb *GNBContext, event string, ran int64) {
	t.Helper()
	switch event {
	case "loss":
		h.srv.LoseGNBAssociationForTest(context.Background(), gnb)
	case "reset-all":
		pdu, err := BuildNGResetForTest(NGResetParams{ResetAll: true})
		h.dispatch(t, gnb, pdu, err)
	case "reset-part":
		pdu, err := BuildNGResetForTest(NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID), RAN: i64(ran)}}})
		h.dispatch(t, gnb, pdu, err)
	}
}

func TestN2Abort_T9_T10_TargetGone(t *testing.T) {
	for _, event := range []string{"loss", "reset-all", "reset-part"} {
		for _, commanded := range []bool{false, true} {
			t.Run(event+map[bool]string{false: " before COMMAND", true: " after COMMAND"}[commanded], func(t *testing.T) {
				h := newAbHarness(t)
				h.requested(t)
				if commanded {
					h.ack()
				}
				result, src := smfResultReject, "HandoverPreparationFailure"
				if commanded {
					result, src = smfResultFailure, "HandoverCommand"
				}
				before := procCount(t, procN2Handover, result)
				// The item of a partial reset carries the target RAN UE NGAP ID only once known.
				if event == "reset-part" && !commanded {
					pdu, err := BuildNGResetForTest(NGResetParams{Items: []ResetItem{{AMF: i64(h.amfID)}}})
					h.dispatch(t, h.tgt, pdu, err)
				} else {
					h.gnbEvent(t, h.tgt, event, 8)
				}
				h.wait()
				h.wantMsgs(t, h.srcLn, src)
				want := []string{"HandoverRequest"}
				if event != "loss" {
					want = append(want, "NGResetAcknowledge")
				}
				h.wantMsgs(t, h.tgtLn, want...)
				if !commanded {
					h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
				}
				h.wantCancelled(t, 1, 2)
				h.wantAborted(t, result, before)
				h.wantOnSource(t)
				if len(h.disconnected) != 0 {
					t.Fatalf("onGNBDisconnect called for a UE served by the source")
				}
			})
		}
	}
}

func TestN2Abort_UECompletedHandoverIsCleanedUpOnTargetLoss(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	h.ack()
	h.notify(h.tgt, 8)
	h.srv.LoseGNBAssociationForTest(context.Background(), h.tgt)
	if len(h.disconnected) != 1 || h.disconnected[0] != h.ue {
		t.Fatalf("disconnect handler calls = %d, want the handed-over UE", len(h.disconnected))
	}
	h.wantCancelled(t)
}

func TestN2Abort_T11_SourceGone(t *testing.T) {
	for _, event := range []string{"loss", "reset-all", "reset-part"} {
		t.Run(event+" after ACK", func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			release := h.ackBlocked(t)
			before := procCount(t, procN2Handover, smfResultFailure)
			h.gnbEvent(t, h.src, event, h.ranOld)
			release()
			h.wait()
			want := []string{}
			if event != "loss" {
				want = []string{"NGResetAcknowledge"}
			}
			h.wantMsgs(t, h.srcLn, want...)
			h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
			h.wantRelease(t, 1, 8)
			h.wantCancelled(t, 1, 2)
			h.wantAborted(t, smfResultFailure, before)
		})
	}
	t.Run("before ACK: L1 then L10", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		h.gnbEvent(t, h.src, "loss", h.ranOld)
		h.wait()
		h.wantMsgs(t, h.tgtLn, "HandoverRequest")
		h.ack()
		h.ack() // a second late ACK adds nothing
		h.wait()
		h.wantMsgs(t, h.srcLn)
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantRelease(t, 1, 8)
		h.wantCancelled(t, 1, 2)
	})
}

func (h *abHarness) releaseRequest(gnb *GNBContext, ran int64) {
	h.srv.handleUEContextReleaseRequest(context.Background(), gnb, &Message{Value: &UEContextReleaseRequestMsg{
		AMFUENGAPId: h.amfID, RANUENGAPId: ran, CausePresent: ngapCausePresentRadioNetwork, CauseValue: 1}})
}

func (h *abHarness) releaseComplete(gnb *GNBContext, ran int64) {
	h.srv.handleUEContextReleaseComplete(context.Background(), gnb, &Message{Value: &UEContextReleaseCompleteMsg{
		AMFUENGAPId: h.amfID, RANUENGAPId: ran}})
}

func TestN2Abort_T12_SourceUERelease(t *testing.T) {
	t.Run("release request before ACK, cancel before AN release, L10", func(t *testing.T) {
		h := newAbHarness(t)
		var mu sync.Mutex
		var cancelledAtRelease int
		h.srv.onANRelease = func(context.Context, *amfctx.UEContext) {
			mu.Lock()
			defer mu.Unlock()
			cancelledAtRelease = len(h.smf.callsOf("cancel"))
		}
		h.requested(t)
		before := procCount(t, procN2Handover, smfResultFailure)
		h.releaseRequest(h.src, h.ranOld)
		h.releaseComplete(h.src, h.ranOld)
		h.wait()
		mu.Lock()
		if cancelledAtRelease != 2 {
			t.Fatalf("AN release ran after %d cancels, want 2", cancelledAtRelease)
		}
		mu.Unlock()
		h.wantMsgs(t, h.srcLn, "UEContextReleaseCommand")
		h.wantCancelled(t, 1, 2)
		h.wantAborted(t, smfResultFailure, before)
		// Both gNBs use RAN UE NGAP ID 1; the target's RELEASE COMPLETE must not touch the UE.
		ack := h.admit(1, 2)
		ack.RANUENGAPId = h.ranOld
		h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, ack)
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantRelease(t, 1, h.ranOld)
		h.ue.SetCMState(amfctx.CMConnected)
		h.ue.Lock()
		h.ue.GNBAddr = "" // the ambiguous case of isStaleSourceRelease
		h.ue.Unlock()
		h.releaseComplete(h.tgt, h.ranOld)
		h.ue.Lock()
		defer h.ue.Unlock()
		if h.ue.CMState != amfctx.CMConnected {
			t.Fatalf("UE moved to CM-IDLE by the target's RELEASE COMPLETE")
		}
		if _, ok := h.srv.mgr.GetByNGAPId(h.amfID); !ok {
			t.Fatalf("UE context removed")
		}
	})
	for _, how := range []string{"release request", "O&M release", "release complete"} {
		t.Run(how+" after ACK", func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			release := h.ackBlocked(t)
			switch how {
			case "release request":
				h.releaseRequest(h.src, h.ranOld)
			case "O&M release":
				if err := h.srv.SendUEContextReleaseCommandForUEStrict(h.ue, ngapCausePresentRadioNetwork, 1); err != nil {
					t.Fatalf("release: %v", err)
				}
			case "release complete":
				h.releaseComplete(h.src, h.ranOld)
			}
			release()
			h.wait()
			// The release of the source is the only message it gets; RELEASE COMPLETE
			// is received, so nothing is sent for it.
			var src []string
			if how != "release complete" {
				src = []string{"UEContextReleaseCommand"}
			}
			h.wantMsgs(t, h.srcLn, src...)
			h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
			h.wantRelease(t, 1, 8)
			h.wantCancelled(t, 1, 2)
		})
	}
}

// secondTarget adds a second target gNB.
func (h *abHarness) secondTarget() (*GNBContext, *fakeLink) {
	ln := &fakeLink{}
	g := &GNBContext{Name: "gnb-target-2", GlobalGNBID: []byte{0, 0, 3},
		UEs: map[int64]*amfctx.UEContext{}, IdleUEs: map[int64]*amfctx.UEContext{}}
	g.SetTransportForTest("10.0.0.3:1", ln.write)
	h.srv.AddGNBForTest("10.0.0.3:1", g)
	return g, ln
}

func TestN2Abort_T13_SecondHandoverRequired(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before ACK", true: "after ACK"}[after], func(t *testing.T) {
			h := newAbHarness(t)
			g2, ln2 := h.secondTarget()
			h.requested(t)
			var release func()
			if after {
				release = h.ackBlocked(t)
			}
			before := procCount(t, procN2Handover, smfResultFailure)
			req := h.required(1)
			req.TargetGlobalRANNodeID = g2.GlobalGNBID
			h.srv.StartHandoverRequiredForTest(context.Background(), h.src, req)
			if after {
				release()
			}
			h.wait()
			h.wantMsgs(t, h.srcLn)
			h.wantCancelled(t, 1, 2)
			if got := procCount(t, procN2Handover, smfResultFailure); got != before+1 {
				t.Fatalf("FAILURE = %v, want %v", got, before+1)
			}
			// The cancels precede the PREPARING call of the new handover.
			var order []string
			for _, c := range h.smf.callsOf("cancel") {
				order = append(order, c.kind)
			}
			h.smf.mu.Lock()
			lastCancel, newPreparing := 0, 0
			for i, c := range h.smf.calls {
				switch c.kind {
				case "cancel":
					lastCancel = i
				case "required":
					newPreparing = i
				}
			}
			h.smf.mu.Unlock()
			if lastCancel > newPreparing || len(order) != 2 {
				t.Fatalf("cancel after the new PREPARING (%d > %d)", lastCancel, newPreparing)
			}
			if !after {
				h.ack() // late ACK of the first target
				h.wait()
				h.wantMsgs(t, h.srcLn)
			}
			h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
			h.wantRelease(t, 1, 8)
			var got []string
			for _, p := range ln2.pdus() {
				got = append(got, ngapName(t, p.raw))
			}
			if !slices.Equal(got, []string{"HandoverRequest"}) {
				t.Fatalf("second target got %v", got)
			}
		})
	}
}

func TestN2Abort_T14_ErrorIndication(t *testing.T) {
	errInd := func(h *abHarness, amf int64) ([]byte, error) {
		ran := int64(8)
		return BuildErrorIndication(ErrorIndicationParams{AMFUENGAPID: &amf, RANUENGAPID: &ran,
			CausePresent: ngapType.CausePresentRadioNetwork, CauseValue: 0})
	}
	t.Run("before ACK", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		before := procCount(t, procN2Handover, smfResultReject)
		pdu, err := errInd(h, h.amfID)
		h.dispatch(t, h.tgt, pdu, err)
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantCancelled(t, 1, 2)
		h.wantAborted(t, smfResultReject, before)
		h.ack() // late answer of the aborted request: released once
		h.wait()
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantRelease(t, 1, 8)
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		// The next handover to the same target is not mistaken for a late answer.
		h.requested(t)
		h.ack()
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure", "HandoverCommand")
	})
	t.Run("before ACK, new handover to the same target takes the ACK", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		pdu, err := errInd(h, h.amfID)
		h.dispatch(t, h.tgt, pdu, err)
		h.wait()
		h.requested(t)
		h.ack()
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure", "HandoverCommand")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "HandoverRequest")
		h.ack() // duplicate of the same RAN UE NGAP ID: the live handover stays
		h.wait()
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "HandoverRequest")
	})
	t.Run("after ACK", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		release := h.ackBlocked(t)
		pdu, err := errInd(h, h.amfID)
		h.dispatch(t, h.tgt, pdu, err)
		release()
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantRelease(t, 1, 8)
		h.wantCancelled(t, 1, 2)
	})
	t.Run("other AP ID, other sender or after COMMAND: log only", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		pdu, err := errInd(h, h.amfID+100)
		h.dispatch(t, h.tgt, pdu, err)
		pdu, err = errInd(h, h.amfID)
		h.dispatch(t, h.src, pdu, err)
		h.ack()
		h.dispatch(t, h.tgt, pdu, nil)
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverCommand")
		h.wantCancelled(t)
		if !h.srv.HasPendingN2HandoverForTest(h.amfID) {
			t.Fatalf("handover claimed")
		}
	})
}

func TestN2Abort_T15_TargetAnswerTerminated(t *testing.T) {
	unknownReject := func(pdu []byte, err error) ([]byte, error) {
		if err != nil {
			return nil, err
		}
		return InjectProtocolIEForTest(pdu, 60000, ngapType.CriticalityPresentReject, []byte{0})
	}
	t.Run("HANDOVER FAILURE with unknown reject IE", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		before := procCount(t, procN2Handover, smfResultReject)
		pdu, err := unknownReject(BuildHandoverFailureForTest(h.amfID, radioCause(22), nil))
		h.dispatch(t, h.tgt, pdu, err)
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest")
		h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
		h.wantCancelled(t, 1, 2)
		h.wantAborted(t, smfResultReject, before)
	})
	t.Run("ACK without Target to Source Transparent Container", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		before := procCount(t, procN2Handover, smfResultReject)
		ran := int64(8)
		ack := &ngapType.HandoverRequestAcknowledge{}
		ack.ProtocolIEs.List = []ngapType.HandoverRequestAcknowledgeIEs{
			{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFUENGAPID},
				Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
				Value: ngapType.HandoverRequestAcknowledgeIEsValue{Present: ngapType.HandoverRequestAcknowledgeIEsPresentAMFUENGAPID,
					AMFUENGAPID: &ngapType.AMFUENGAPID{Value: h.amfID}}},
			{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID},
				Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
				Value: ngapType.HandoverRequestAcknowledgeIEsValue{Present: ngapType.HandoverRequestAcknowledgeIEsPresentRANUENGAPID,
					RANUENGAPID: &ngapType.RANUENGAPID{Value: ran}}},
		}
		pdu, err := libngap.Encoder(ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome,
			SuccessfulOutcome: &ngapType.SuccessfulOutcome{
				ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeHandoverResourceAllocation},
				Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
				Value: ngapType.SuccessfulOutcomeValue{Present: ngapType.SuccessfulOutcomePresentHandoverRequestAcknowledge,
					HandoverRequestAcknowledge: ack},
			}})
		h.dispatch(t, h.tgt, pdu, err)
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		h.wantRelease(t, 1, ran)
		h.wantCancelled(t, 1, 2)
		h.wantAborted(t, smfResultReject, before)
	})
	t.Run("ACK without RAN UE NGAP ID: no release", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		ack := h.admit(1, 2)
		ack.NoRANUENGAPId, ack.RANUENGAPId = true, 0
		h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, ack)
		h.wait()
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantMsgs(t, h.tgtLn, "HandoverRequest")
		h.wantCancelled(t, 1, 2)
	})
}

func TestN2Abort_T16_TargetReleaseRequest(t *testing.T) {
	for _, commanded := range []bool{false, true} {
		t.Run(map[bool]string{false: "ACKED", true: "COMMANDED"}[commanded], func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			var release func()
			result := smfResultReject
			if commanded {
				h.ack()
				result = smfResultFailure
			} else {
				release = h.ackBlocked(t)
			}
			before := procCount(t, procN2Handover, result)
			h.releaseRequest(h.tgt, 8)
			if release != nil {
				release()
			}
			h.wait()
			if commanded {
				h.wantMsgs(t, h.srcLn, "HandoverCommand")
			} else {
				h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
			}
			h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
			h.wantCancelled(t, 1, 2)
			h.wantAborted(t, result, before)
			h.releaseComplete(h.tgt, 8)
			h.wantOnSource(t)
		})
	}
}

// ---- late and duplicate messages ----------------------------------------------------

func (h *abHarness) wantLate(t *testing.T, action string) {
	t.Helper()
	for _, r := range h.sink.snapshot() {
		if r.attrs["late_message"] != nil && r.attrs["action"] == action && r.attrs["direction"] == "IN" {
			return
		}
	}
	t.Fatalf("no late_message log with action %q", action)
}

func TestN2Late_L2_SecondAckDoesNotOverwrite(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	release := h.ackBlocked(t)
	second := h.admit(1, 2)
	second.RANUENGAPId, second.TargetToSourceTransparentContainer = 10, []byte{0x55}
	h.srv.StartHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, second)
	if ran, ok := h.srv.PendingN2TargetRANIDForTest(h.amfID); !ok || ran != 8 {
		t.Fatalf("target RAN UE NGAP ID = %d", ran)
	}
	release()
	h.wait()
	h.wantMsgs(t, h.srcLn, "HandoverCommand")
	h.wantMsgs(t, h.tgtLn, "HandoverRequest")
	h.wantCancelled(t)
	p, _ := libngap.Decoder(h.srcLn.pdus()[0].raw)
	for _, ie := range p.SuccessfulOutcome.Value.HandoverCommand.ProtocolIEs.List {
		if c := ie.Value.TargetToSourceTransparentContainer; c != nil && string(c.Value) != string([]byte{7}) {
			t.Fatalf("container of the second ACK used")
		}
	}
	h.wantLate(t, lateActionIgnored)
}

func TestN2Late_L3_AckNotAwaited(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	h.srv.HandleHandoverRequestAcknowledgeForTest(context.Background(), h.src, h.admit(1))
	h.wantMsgs(t, h.srcLn, "ErrorIndication")
	v, ok, err := DecodeOutboundErrorIndicationForTest(h.srcLn.pdus()[0].raw)
	if err != nil || !ok || v.AMFUENGAPID != h.amfID || v.RANUENGAPID != 8 ||
		v.CauseValue != int64(ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID) {
		t.Fatalf("ERROR INDICATION = %+v ok=%v err=%v", v, ok, err)
	}
	if !h.srv.HasPendingN2HandoverForTest(h.amfID) {
		t.Fatalf("pending handover touched")
	}
}

func TestN2Late_L4_L5_HandoverFailure(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	release := h.ackBlocked(t)
	pdu, err := BuildHandoverFailureForTest(h.amfID, radioCause(22), nil)
	h.dispatch(t, h.tgt, pdu, err) // L5: after the ACK
	release()
	h.wait()
	h.wantMsgs(t, h.srcLn, "HandoverCommand")
	h.wantCancelled(t)

	h = newAbHarness(t)
	h.requested(t)
	h.gnbEvent(t, h.src, "loss", h.ranOld)
	pdu, err = BuildHandoverFailureForTest(h.amfID, radioCause(22), nil)
	h.dispatch(t, h.tgt, pdu, err) // L4: tombstone
	h.wait()
	h.wantMsgs(t, h.srcLn)
	h.wantMsgs(t, h.tgtLn, "HandoverRequest")
	if len(h.srv.n2Tombstones) != 0 {
		t.Fatalf("tombstone kept")
	}
	h.wantLate(t, lateActionIgnored)
}

func TestN2Late_L6_NotifyCrossingTheRelease(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	h.ack()
	h.releaseRequest(h.src, h.ranOld)
	h.notify(h.tgt, 8)
	h.wait()
	h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
	h.wantOnSource(t)
	h.wantLate(t, lateActionIgnored)
}

func TestN2Late_L7_DuplicateNotify(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	h.ack()
	before := procCount(t, procN2Handover, smfResultOK)
	h.notify(h.tgt, 8)
	h.notify(h.tgt, 8)
	h.wait()
	h.wantMsgs(t, h.srcLn, "HandoverCommand", "UEContextReleaseCommand")
	h.wantMsgs(t, h.tgtLn, "HandoverRequest")
	h.wantCancelled(t)
	if h.ue.RANUENGAPId != 8 || procCount(t, procN2Handover, smfResultOK) != before+1 {
		t.Fatalf("duplicate NOTIFY changed the serving association or the count")
	}
	h.wantLate(t, lateActionIgnored)
}

func TestN2Late_L8_UnknownNotify(t *testing.T) {
	h := newAbHarness(t)
	h.notify(h.tgt, 8)
	h.wantMsgs(t, h.tgtLn, "ErrorIndication")
	h.wantLate(t, lateActionErrorInd)
}

func TestN2Late_L9_NotifyDoesNotClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		ack  bool
		gnb  string
		ran  int64
	}{
		{"before COMMANDED", false, "tgt", 8},
		{"wrong sender", true, "src", 8},
		{"wrong RAN UE NGAP ID", true, "tgt", 77},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			if tc.ack {
				h.ack()
			}
			gnb := h.tgt
			if tc.gnb == "src" {
				gnb = h.src
			}
			h.notify(gnb, tc.ran)
			if !h.srv.HasPendingN2HandoverForTest(h.amfID) {
				t.Fatalf("NOTIFY claimed the handover")
			}
			h.wantCancelled(t)
			h.wantLate(t, lateActionIgnored)
		})
	}
}

// ---- races --------------------------------------------------------------------------

func TestN2Abort_Race_ExactlyOneClaimer(t *testing.T) {
	for i := 0; i < 30; i++ {
		h := newAbHarness(t)
		h.requested(t)
		h.ack()
		ok := procCount(t, procN2Handover, smfResultOK)
		failed := procCount(t, procN2Handover, smfResultFailure)
		var wg sync.WaitGroup
		for _, f := range []func(){
			func() { // not h.notify: its WaitGroup.Wait would race the abort's Add
				h.srv.handleHandoverNotify(context.Background(), h.tgt,
					&Message{Value: &HandoverNotifyMsg{AMFUENGAPId: h.amfID, RANUENGAPId: 8}})
			},
			func() { h.srv.abortN2OnGNBLoss(h.tgt) },
			func() { h.releaseRequest(h.src, h.ranOld) },
		} {
			wg.Add(1)
			go func() { defer wg.Done(); f() }()
		}
		wg.Wait()
		h.wait()
		claims := procCount(t, procN2Handover, smfResultOK) - ok + procCount(t, procN2Handover, smfResultFailure) - failed
		if claims != 1 {
			t.Fatalf("claimers = %v, want 1", claims)
		}
	}
}

func TestN2Abort_Race_AbortAgainstAckLeg(t *testing.T) {
	for i := 0; i < 30; i++ {
		h := newAbHarness(t)
		h.requested(t)
		h.srv.StartHandoverRequestAcknowledgeForTest(context.Background(), h.tgt, h.admit(1, 2))
		h.srv.abortN2OnGNBLoss(h.tgt)
		h.wait()
		h.tgt.mu.Lock()
		n := len(h.tgt.UEs)
		h.tgt.mu.Unlock()
		if n != 0 {
			t.Fatalf("UE left on the target after the abort")
		}
		h.wantCancelled(t, 1, 2)
		if n := len(h.srcLn.pdus()); n != 1 {
			t.Fatalf("source messages = %d, want 1", n)
		}
	}
}

// ---- codec and cancel logging ----------------------------------------------------------

func TestHandoverPreparationFailureGoldenWithoutContainer(t *testing.T) {
	// Bytes of the encoder before the container IE was added.
	for _, tc := range []struct {
		present int
		value   int64
		golden  string
	}{
		{ngapType.CausePresentRadioNetwork, 7, "400c0015000003000a40020001005540020001000f400201c0"},
		{ngapType.CausePresentMisc, int64(ngapType.CauseMiscPresentUnspecified), "400c0014000003000a40020001005540020001000f40018a"},
	} {
		got := buildHandoverPreparationFailure(1, 1, tc.present, tc.value, nil, nil)
		if hex.EncodeToString(got) != tc.golden {
			t.Fatalf("bytes = %x, want %s", got, tc.golden)
		}
	}
}

func TestExtractHandoverFailure(t *testing.T) {
	pdu, err := BuildHandoverFailureForTest(3, radioCause(22), []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeNGAPPDU(pdu)
	if err != nil {
		t.Fatal(err)
	}
	f, ok := m.Value.(*HandoverFailureMsg)
	if !ok || f.AMFUENGAPId != 3 || !f.HasCause || f.CauseValue != 22 || string(f.FailureContainer) != "\x01\x02" || m.Type != 2 {
		t.Fatalf("decoded = %+v", f)
	}
}

func TestN2Abort_CancelOutcomes(t *testing.T) {
	h := newAbHarness(t)
	h.smf.answer("cancel:"+ref(1), fixed(SMFUpdateResult{HTTPStatus: 404}))
	h.smf.answer("cancel:"+ref(2), fixed(SMFUpdateResult{Err: errors.New("down")}))
	h.requested(t)
	okBefore, failBefore := procCount(t, procN2SMFCancel, smfResultOK), procCount(t, procN2SMFCancel, smfResultFailure)
	h.gnbEvent(t, h.src, "loss", h.ranOld)
	h.wait()
	if procCount(t, procN2SMFCancel, smfResultOK) != okBefore+1 || procCount(t, procN2SMFCancel, smfResultFailure) != failBefore+1 {
		t.Fatalf("404 must count OK and a transport error FAILURE")
	}
	warned := false
	for _, r := range h.sink.snapshot() {
		warned = warned || (r.level == slog.LevelWarn && strings.Contains(r.msg, "cancel failed"))
	}
	if !warned {
		t.Fatalf("cancel failure not logged")
	}
}
