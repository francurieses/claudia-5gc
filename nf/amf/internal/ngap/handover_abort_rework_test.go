package ngap

// handover_abort_rework_test.go — AMF-013 rework: UE removal (T18) and re-attach (T17),
// ordering of the SMF cancel against a retry, the answer owed after a failed HANDOVER
// COMMAND write, real write results in logs and metrics, and tombstone handling.
// Ref: docs/procedures/N2Handover.md §10; TS 38.413 §8.4.1.3, §10.6.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

var errWrite = errors.New("write failed")

// sourceWrite replaces the source transport; before runs ahead of recording each PDU and
// its error drops the PDU.
func (h *abHarness) sourceWrite(t *testing.T, before func(name string) error) {
	t.Helper()
	h.src.SetTransportForTest("10.0.0.1:1", func(pdu []byte, info *sctp.SndRcvInfo) (int, error) {
		if err := before(ngapName(t, pdu)); err != nil {
			return 0, err
		}
		return h.srcLn.write(pdu, info)
	})
}

// abortLog returns the attributes of the single "N2 handover aborted" line.
func (h *abHarness) abortLog(t *testing.T) map[string]any {
	t.Helper()
	var out []map[string]any
	for _, r := range h.sink.snapshot() {
		if r.attrs["abort_reason"] != nil {
			out = append(out, r.attrs)
		}
	}
	if len(out) != 1 {
		t.Fatalf("abort lines = %d, want 1", len(out))
	}
	return out[0]
}

func TestN2Abort_T18_ContextDisplacedByFreshRegistration(t *testing.T) {
	h := newAbHarness(t)
	h.srv.mgr.SetRemoveHook(h.srv.abortN2OnUERemoved)
	h.srv.mgr.SetSUPI(h.ue, h.ue.SUPI)
	h.requested(t)
	release := h.ackBlocked(t)
	before := procCount(t, procN2Handover, smfResultReject)

	fresh := h.srv.mgr.AllocateUEContext(50)
	displaced := h.srv.mgr.SetSUPI(fresh, h.ue.SUPI)
	if displaced != h.ue {
		t.Fatalf("displaced = %p, want the handover UE", displaced)
	}
	h.srv.mgr.Remove(context.Background(), displaced)
	release()
	h.wait()

	h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
	h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
	h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
	h.wantRelease(t, 1, 8)
	h.wantCancelled(t, 1, 2)
	h.wantAborted(t, smfResultReject, before)
	if got := h.abortLog(t)["abort_reason"]; got != abortUERemoved {
		t.Fatalf("abort_reason = %v", got)
	}
}

func TestN2Abort_T17_Reattached(t *testing.T) {
	// The UE context already carries the IDs of the new connection, as
	// handleInitialUEMessage leaves it.
	reattach := func(h *abHarness, gnb *GNBContext, ran int64) {
		h.ue.Lock()
		h.ue.RANUENGAPId, h.ue.GNBAddr = ran, gnb.remoteAddrString()
		h.ue.Unlock()
		gnb.mu.Lock()
		gnb.UEs[ran] = h.ue
		gnb.mu.Unlock()
		h.ue.EnqueueSerial(func() {
			h.srv.N2UEReattached(context.Background(), h.ue)
			h.smf.record(smfCall{kind: "activate"}) // what the NAS procedure does next
		})
		h.srv.WaitN2HandoverForTest(h.amfID)
	}
	order := func(h *abHarness) []string {
		h.smf.mu.Lock()
		defer h.smf.mu.Unlock()
		var out []string
		for _, c := range h.smf.calls {
			if c.kind == "cancel" || c.kind == "activate" {
				out = append(out, c.kind)
			}
		}
		return out
	}
	want := []string{"cancel", "cancel", "activate"}

	t.Run("third gNB, before COMMAND", func(t *testing.T) {
		h := newAbHarness(t)
		g3, _ := h.secondTarget()
		h.requested(t)
		reattach(h, g3, 77)
		if got := order(h); !slices.Equal(got, want) {
			t.Fatalf("SMF order = %v", got)
		}
		h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
		h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
		if got := h.abortLog(t)["abort_reason"]; got != abortUEReattached {
			t.Fatalf("abort_reason = %v", got)
		}
		h.ack() // late ACK: released, the new connection stays
		h.wait()
		h.wantRelease(t, 1, 8)
	})
	t.Run("uplink NAS still on the source connection: no abort", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		h.ue.EnqueueSerial(func() { h.srv.N2UEReattached(context.Background(), h.ue) })
		h.srv.WaitN2HandoverForTest(h.amfID)
		h.wantCancelled(t)
		if !h.srv.HasPendingN2HandoverForTest(h.amfID) {
			t.Fatalf("handover claimed")
		}
	})
	for _, tc := range []struct {
		name string
		ran  int64
		tgt  []string
	}{
		{"on the target under a new ID: only the old ID released", 77, []string{"HandoverRequest", "UEContextReleaseCommand"}},
		{"on the target under the handover's ID: nothing released", 8, []string{"HandoverRequest"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			h.ack()
			h.wait()
			reattach(h, h.tgt, tc.ran)
			h.wantMsgs(t, h.srcLn, "HandoverCommand") // after COMMAND: no answer
			h.wantMsgs(t, h.tgtLn, tc.tgt...)
			if len(tc.tgt) == 2 {
				h.wantRelease(t, 1, 8)
			}
			h.tgt.mu.Lock()
			defer h.tgt.mu.Unlock()
			if h.tgt.UEs[tc.ran] != h.ue || len(h.tgt.UEs) != 1 {
				t.Fatalf("target UE map = %v", h.tgt.UEs)
			}
		})
	}
}

// The cancel is queued before the source is answered: a retry sent the moment the answer
// is written cannot overtake it.
func TestN2Abort_CancelPrecedesImmediateRetry(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	retried := false
	h.sourceWrite(t, func(name string) error {
		if name == "HandoverPreparationFailure" && !retried {
			retried = true
			h.srv.StartHandoverRequiredForTest(context.Background(), h.src, h.required(1, 2))
		}
		return nil
	})
	h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
	h.wait()

	h.smf.mu.Lock()
	defer h.smf.mu.Unlock()
	var kinds []string
	for _, c := range h.smf.calls {
		kinds = append(kinds, c.kind)
	}
	want := []string{"required", "required", "cancel", "cancel", "required", "required"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("SMF calls = %v, want %v", kinds, want)
	}
}

// A target loss that claims while the HANDOVER COMMAND is being written leaves the answer
// to the writer, which gives it exactly once when the write fails.
func TestN2Abort_CommandWriteFailsDuringTargetLoss(t *testing.T) {
	for _, fails := range []bool{true, false} {
		t.Run(map[bool]string{true: "write fails", false: "write succeeds"}[fails], func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			h.sourceWrite(t, func(name string) error {
				if name != "HandoverCommand" {
					return nil
				}
				h.srv.LoseGNBAssociationForTest(context.Background(), h.tgt)
				if fails {
					return errWrite
				}
				return nil
			})
			h.ack()
			h.wait()
			if fails {
				h.wantMsgs(t, h.srcLn, "HandoverPreparationFailure")
				h.wantCause(t, h.srcLn, 0, radio, n2CauseTargetFailure)
			} else {
				h.wantMsgs(t, h.srcLn, "HandoverCommand")
			}
			h.wantCancelled(t, 1, 2)
		})
	}
}

func TestN2Abort_WriteFailuresAreReported(t *testing.T) {
	t.Run("source answer", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		h.sourceWrite(t, func(string) error { return errWrite })
		failure, reject := procCount(t, procN2Handover, smfResultFailure), procCount(t, procN2Handover, smfResultReject)
		h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
		h.wait()
		if procCount(t, procN2Handover, smfResultFailure) != failure+1 || procCount(t, procN2Handover, smfResultReject) != reject {
			t.Fatalf("metrics: want one FAILURE and no REJECT")
		}
		l := h.abortLog(t)
		if l["source_answered"] != false || l["result"] != smfResultFailure {
			t.Fatalf("log = %v", l)
		}
	})
	t.Run("target release", func(t *testing.T) {
		h := newAbHarness(t)
		h.requested(t)
		release := h.ackBlocked(t)
		h.tgt.SetTransportForTest("10.0.0.2:1", func([]byte, *sctp.SndRcvInfo) (int, error) { return 0, errWrite })
		h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
		release()
		h.wait()
		l := h.abortLog(t)
		if l["target_released"] != false || l["target_release"] != "failed" || l["source_answered"] != true {
			t.Fatalf("log = %v", l)
		}
	})
}

// The release hooks run before the UE lookup, and a T16 claim for an unknown UE still
// sends the release the target asked for.
func TestN2Abort_ReleaseRequestForRemovedUE(t *testing.T) {
	for _, fromTarget := range []bool{false, true} {
		t.Run(map[bool]string{false: "source", true: "target"}[fromTarget], func(t *testing.T) {
			h := newAbHarness(t)
			h.requested(t)
			release := h.ackBlocked(t)
			h.srv.mgr.Remove(context.Background(), h.ue) // no hook: the context is just gone
			gnb, ran := h.src, int64(1)
			if fromTarget {
				gnb, ran = h.tgt, 8
			}
			h.releaseRequest(gnb, ran)
			release()
			h.wait()
			if h.srv.HasPendingN2HandoverForTest(h.amfID) {
				t.Fatalf("handover still pending")
			}
			h.wantMsgs(t, h.tgtLn, "HandoverRequest", "UEContextReleaseCommand")
		})
	}
}

// Only the current state can be claimed: a stale one leaves the newer handover alone.
func TestN2Abort_StaleStateDoesNotClaim(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	h.srv.pendingN2HOMu.Lock()
	old := h.srv.pendingN2HO[h.amfID]
	h.srv.pendingN2HOMu.Unlock()
	h.requested(t) // supersedes
	h.wait()
	if h.srv.abortN2Handover(old, n2TargetGoneSpec(abortTargetLoss)) {
		t.Fatalf("stale state claimed")
	}
	if !h.srv.HasPendingN2HandoverForTest(h.amfID) {
		t.Fatalf("newer handover gone")
	}
	h.wantMsgs(t, h.srcLn)
	if h.srv.setN2Target(old, h.tgt) {
		t.Fatalf("target set on a state that is no longer owned")
	}
}

func tombCount(s *Server) int {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	return len(s.n2Tombstones)
}

// The RELEASE COMPLETE of the aborted target consumes its tombstone.
func TestN2Abort_ReleaseCompleteConsumesTombstone(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	release := h.ackBlocked(t)
	h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
	release()
	h.wait()
	if n := tombCount(h.srv); n != 1 {
		t.Fatalf("tombstones = %d, want 1", n)
	}
	h.releaseComplete(h.tgt, 8)
	if n := tombCount(h.srv); n != 0 {
		t.Fatalf("tombstones = %d after RELEASE COMPLETE", n)
	}
	h.wantOnSource(t)
}

func TestN2Abort_GNBLossForgetsTombstones(t *testing.T) {
	h := newAbHarness(t)
	h.requested(t)
	release := h.ackBlocked(t)
	h.srv.abortN2OnErrorIndication(h.tgt, h.amfID)
	release()
	h.wait()
	h.srv.LoseGNBAssociationForTest(context.Background(), h.tgt)
	if n := tombCount(h.srv); n != 0 {
		t.Fatalf("tombstones = %d after the target was lost", n)
	}
}

// Under -race: the target gNB is recorded while another goroutine aborts the handover.
func TestN2Abort_Race_TargetRecordedDuringAbort(t *testing.T) {
	h := newAbHarness(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			h.srv.abortN2OnSourceReset(h.src, true, []*amfctx.UEContext{})
		}
	}()
	for range 20 {
		h.srv.StartHandoverRequiredForTest(context.Background(), h.src, h.required(1, 2))
	}
	<-done
	h.wait()
}
