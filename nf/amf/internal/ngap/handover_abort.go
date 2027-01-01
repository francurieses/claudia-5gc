package ngap

// handover_abort.go — abort, supersede and late-message handling of an N2 handover after
// HANDOVER REQUIRED was accepted (AMF-013). Design: docs/procedures/N2Handover.md §10.
//
// One state per handover; whoever removes it from Server.pendingN2HO (pointer compare
// under pendingN2HOMu) owns the outcome: an abort, HANDOVER NOTIFY or a second HANDOVER
// REQUIRED. The owner answers the source at most once, releases the target at most once
// and then cancels every prepared PDU session at the SMF on the UE's serial queue.
// pendingN2HOMu never covers I/O or another lock.
//
// Ref: TS 38.413 §8.3.3, §8.4.1.3, §8.4.2.3, §10.3.4, §10.6; TS 23.502 §4.9.1.4;
// TS 29.502 §5.2.2.3.4.4.

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// n2Phase is the progress of a pending N2 handover (guarded by Server.pendingN2HOMu).
type n2Phase int

const (
	n2PhasePreparing n2Phase = iota // PREPARING SMF leg; no HANDOVER REQUEST written
	n2PhaseRequested                // HANDOVER REQUEST (being) written to the target
	n2PhaseAcked                    // HANDOVER REQUEST ACKNOWLEDGE received
	n2PhaseCommanded                // HANDOVER COMMAND (being) written to the source
)

func (p n2Phase) String() string {
	switch p {
	case n2PhasePreparing:
		return "PREPARING"
	case n2PhaseRequested:
		return "REQUESTED"
	case n2PhaseAcked:
		return "ACKED"
	default:
		return "COMMANDED"
	}
}

// abort_reason values (docs/procedures/N2Handover.md §10.8).
const (
	abortTargetFailure     = "target-handover-failure"
	abortCommandEncode     = "command-encode-failure"
	abortCommandSend       = "command-send-failure"
	abortUEGone            = "ue-gone"
	abortTargetReset       = "target-ng-reset"
	abortTargetLoss        = "target-sctp-loss"
	abortSourceReset       = "source-ng-reset"
	abortSourceLoss        = "source-sctp-loss"
	abortSourceUERelease   = "source-ue-release"
	abortSuperseded        = "superseded"
	abortTargetErrorInd    = "target-error-indication"
	abortTargetSyntax      = "target-abstract-syntax-error"
	abortTargetReleaseReq  = "target-release-request"
	abortUEReattached      = "ue-reattached"
	abortUERemoved         = "ue-context-removed"
	procN2SMFCancel        = "N2HandoverSMFCancel"
	causeHOFailure         = "HO_FAILURE" // TS 29.502 §6.1.6.3 (Cause)
	refN2Abort             = "TS 38.413 §8.4.1.3"
	refN2Failure           = "TS 38.413 §8.4.2.3"
	refN2TargetRelease     = "TS 38.413 §8.3.3.2"
	refN2Cancel            = "TS 29.502 §5.2.2.3.4.4"
	refN2Late              = "TS 38.413 §10.6"
	lateActionReleased     = "released"
	lateActionIgnored      = "ignored"
	lateActionErrorInd     = "error-indication"
	n2CauseTargetFailure   = int64(ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem)
	n2CauseHOCancelled     = int64(ngapType.CauseRadioNetworkPresentHandoverCancelled)
	n2CauseMiscUnspecified = int64(ngapType.CauseMiscPresentUnspecified)
)

// n2AbortState is the part of n2HandoverState used by the abort handling.
type n2AbortState struct {
	amfID int64
	ue    *amfctx.UEContext
	// phase and hasTargetRAN are guarded by Server.pendingN2HOMu.
	phase        n2Phase
	hasTargetRAN bool
	// owed is the answer a claim made during the HANDOVER COMMAND write left to the
	// writer, sent only if that write fails (pendingN2HOMu).
	owed *n2AbortSpec
	// tomb is the tombstone created when this handover was aborted (pendingN2HOMu).
	tomb *n2Tombstone
	// aborted is set by the claim of an abort (never by HANDOVER NOTIFY).
	aborted atomic.Bool
	// entryMu orders the insertion of the UE into the target gNB's UEs map with its
	// removal by an abort.
	entryMu sync.Mutex
	// smfMu guards prepared: PSI -> SM context reference of the PDU sessions to cancel.
	smfMu    sync.Mutex
	prepared map[uint8]string
}

// n2TombKey identifies the released or abandoned UE association on a target gNB.
type n2TombKey struct {
	gnb   *GNBContext
	amfID int64
}

// n2Tombstone keeps the AMF UE NGAP ID of an aborted handover known towards its target
// (TS 38.413 §10.6). All fields are guarded by Server.pendingN2HOMu.
type n2Tombstone struct {
	ran            int64
	awaitingAnswer bool // neither ACKNOWLEDGE nor FAILURE received yet
	releaseSent    bool // UE CONTEXT RELEASE COMMAND sent for ran
	// weak: the answer is unlikely (the target sent ERROR INDICATION before it), so the
	// answer of a newer pending request takes precedence over this one.
	weak          bool
	correlationID string
}

// n2AbortSpec describes one trigger of docs/procedures/N2Handover.md §10.4.
type n2AbortSpec struct {
	reason        string
	answer        bool // the source association is usable and awaits an answer
	commandFailed bool // the HANDOVER COMMAND write failed: the source was not answered
	targetUp      bool // the target association is usable
	releaseSent   bool // the caller sends the UE CONTEXT RELEASE COMMAND itself
	noTombstone   bool // the target will never answer (HANDOVER FAILURE, never written)
	weakTombstone bool // the target's answer is unlikely to come
	causePresent  int
	causeValue    int64
	noCD          bool
	container     []byte // Target to Source Failure Transparent Container (IE 262)
	// cancelInline: the caller already runs on the UE's serial queue and the cancel
	// must precede what it does next.
	cancelInline bool
	// ranReused: the handover's target RAN UE NGAP ID now names the UE's new
	// connection: neither release it nor drop its entry in the target's UE map.
	ranReused bool
}

// n2Claim is what a successful claim decided, executed outside the mutex.
type n2Claim struct {
	state   *n2HandoverState
	spec    n2AbortSpec
	phase   n2Phase
	answer  bool
	release bool
	ran     int64
	target  *GNBContext
}

// claimN2Locked removes state, pending under amfID (the caller checked ownership), from
// the pending map and records the tombstone. Caller holds pendingN2HOMu.
func (s *Server) claimN2Locked(amfID int64, state *n2HandoverState, spec n2AbortSpec) n2Claim {
	if s.pendingN2HO[amfID] == state {
		delete(s.pendingN2HO, amfID)
	}
	state.aborted.Store(true)
	c := n2Claim{state: state, spec: spec, phase: state.phase, ran: state.targetRANUENGAPId, target: state.targetGNB}
	if spec.answer && !spec.commandFailed && state.phase == n2PhaseCommanded {
		state.owed = &spec
	}
	c.answer = spec.answer && (state.phase < n2PhaseCommanded || spec.commandFailed)
	c.release = spec.targetUp && !spec.releaseSent && state.hasTargetRAN
	if spec.targetUp && !spec.noTombstone && state.phase >= n2PhaseRequested && state.targetGNB != nil {
		state.tomb = &n2Tombstone{
			ran:            state.targetRANUENGAPId,
			awaitingAnswer: state.phase < n2PhaseAcked,
			releaseSent:    c.release || spec.releaseSent,
			weak:           spec.weakTombstone,
			correlationID:  state.correlationID,
		}
		if s.n2Tombstones == nil {
			s.n2Tombstones = map[n2TombKey][]*n2Tombstone{}
		}
		key := n2TombKey{state.targetGNB, state.amfID}
		s.n2Tombstones[key] = append(s.n2Tombstones[key], state.tomb)
	}
	return c
}

// abortN2Handover claims state and, when this caller wins, performs the outcome of spec.
// A loser does nothing. It never blocks on the UE's serial queue.
func (s *Server) abortN2Handover(state *n2HandoverState, spec n2AbortSpec) bool {
	s.pendingN2HOMu.Lock()
	if state == nil || s.pendingN2HO[state.amfID] != state {
		s.pendingN2HOMu.Unlock()
		return false
	}
	c := s.claimN2Locked(state.amfID, state, spec)
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
	return true
}

// finishN2Abort answers the source, releases the target and cancels at the SMF, in that
// order (rules R-b, R-c, R-d). The queued cancel is enqueued BEFORE the source is
// answered, so that the PREPARING of an immediate retry cannot overtake it, and waits
// until the answer and the target release are done.
func (s *Server) finishN2Abort(c n2Claim) {
	st := c.state
	ctx := logging.WithCorrelationID(context.Background(), st.correlationID)
	log := s.n2Base(ctx, st.amfID)
	if st.ue != nil {
		log = log.With("supi", n2SUPI(st.ue))
	}
	if !c.spec.cancelInline {
		written := make(chan struct{})
		defer close(written)
		s.queueN2Cancel(ctx, log, st, written)
	}
	result := smfResultFailure
	sourceAnswered, targetReleased, targetRelease := false, false, "none"
	if !c.spec.ranReused {
		s.dropN2TargetEntry(st, c.target, c.ran)
	}

	if c.answer {
		cd := st.notifyCD
		if c.spec.noCD {
			cd = nil
		}
		if err := s.sendHandoverPreparationFailure(log.With("ran_ue_ngap_id", st.sourceRANUENGAPId), st.sourceGNB,
			st.amfID, st.sourceRANUENGAPId, c.spec.reason, c.spec.causePresent, c.spec.causeValue, cd, c.spec.container); err == nil {
			sourceAnswered, result = true, smfResultReject
		}
	}
	switch {
	case c.release:
		targetRelease = "failed"
		if err := s.releaseN2Target(log, c.target, st.amfID, c.ran); err == nil {
			targetReleased, targetRelease = true, "sent"
		}
	case c.spec.releaseSent: // the caller sends the command after this returns
		targetRelease = "requested-by-caller"
	}
	log.Warn("N2 handover aborted",
		"interface", "N2", "direction", "OUT", "abort_reason", c.spec.reason, "ho_phase", c.phase.String(),
		"source_answered", sourceAnswered, "target_released", targetReleased, "target_release", targetRelease,
		"result", result, "spec_ref", refN2Abort)
	metrics.HandoverTotal.WithLabelValues("AMF", "n2", result).Inc()
	metrics.ProcedureTotal.WithLabelValues("AMF", procN2Handover, result).Inc()
	if c.spec.cancelInline {
		s.runN2Cancel(ctx, log, st)
	}
}

// answerOwedN2Source is called by the HANDOVER COMMAND writer whose write failed after
// another trigger claimed the handover: that claim sent nothing to the source because it
// took the command as delivered. Answers at most once.
func (s *Server) answerOwedN2Source(log *slog.Logger, st *n2HandoverState) {
	s.pendingN2HOMu.Lock()
	owed := st.owed
	st.owed = nil
	s.pendingN2HOMu.Unlock()
	if owed == nil {
		return
	}
	// Failures are logged by the helper; the claim already counted the handover FAILURE.
	_ = s.sendHandoverPreparationFailure(log.With("ran_ue_ngap_id", st.sourceRANUENGAPId), st.sourceGNB,
		st.amfID, st.sourceRANUENGAPId, owed.reason, owed.causePresent, owed.causeValue, st.notifyCD, owed.container)
}

// n2SUPI reads the SUPI under the UE lock.
func n2SUPI(ue *amfctx.UEContext) string {
	ue.Lock()
	defer ue.Unlock()
	return ue.SUPI
}

// releaseN2Target sends UE CONTEXT RELEASE COMMAND (ID pair, radioNetwork
// handover-cancelled) to the target gNB. Ref: TS 38.413 §8.3.3.2.
func (s *Server) releaseN2Target(log *slog.Logger, target *GNBContext, amfID, ran int64) error {
	log.Info("releasing UE context at the target gNB",
		"interface", "N2", "direction", "OUT", "message_type", "UEContextReleaseCommand",
		"ran_ue_ngap_id", ran, "cause", "handover-cancelled", "spec_ref", refN2TargetRelease)
	if err := s.SendUEContextReleaseCommand(target, amfID, ran, ngapCausePresentRadioNetwork, n2CauseHOCancelled); err != nil {
		log.Error("UE Context Release Command to target gNB failed",
			"interface", "N2", "direction", "OUT", "result", smfResultFailure, "error", err, "spec_ref", refN2TargetRelease)
		return fmt.Errorf("ngap: release target UE context: %w", err)
	}
	return nil
}

// dropN2TargetEntry removes the entry completeHandoverPreparation put into the target
// gNB's UEs map, so that the loss or reset of that gNB cannot release a UE that is still
// served by the source.
func (s *Server) dropN2TargetEntry(st *n2HandoverState, target *GNBContext, ran int64) {
	if st.ue == nil || target == nil {
		return
	}
	st.entryMu.Lock()
	defer st.entryMu.Unlock()
	target.mu.Lock()
	defer target.mu.Unlock()
	if target.UEs[ran] == st.ue {
		delete(target.UEs, ran)
	}
}

// addN2TargetEntry registers the UE under the target's RAN UE NGAP ID unless the
// handover was aborted meanwhile.
func addN2TargetEntry(st *n2HandoverState, target *GNBContext, ran int64, ue *amfctx.UEContext) {
	st.entryMu.Lock()
	defer st.entryMu.Unlock()
	if st.aborted.Load() {
		return
	}
	target.mu.Lock()
	target.UEs[ran] = ue
	target.mu.Unlock()
}

// ownsN2Handover reports whether state is still the pending handover of its UE.
func (s *Server) ownsN2Handover(state *n2HandoverState) bool {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	return s.pendingN2HO[state.amfID] == state
}

// advanceN2Phase moves state to phase (running apply in the same critical section) when
// the caller still owns it.
func (s *Server) advanceN2Phase(state *n2HandoverState, phase n2Phase, apply func()) bool {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	if s.pendingN2HO[state.amfID] != state {
		return false
	}
	state.phase = phase
	if apply != nil {
		apply()
	}
	return true
}

// setN2Target records the resolved target gNB while the caller still owns state.
func (s *Server) setN2Target(state *n2HandoverState, target *GNBContext) bool {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	if s.pendingN2HO[state.amfID] != state {
		return false
	}
	state.targetGNB = target
	return true
}

// startN2Handover registers state, superseding (= claiming) an older handover of the same
// UE: the source gets no answer for the first attempt (TS 38.413 has no transaction
// reference in HANDOVER PREPARATION FAILURE). Its cancel is queued before the new
// PREPARING leg.
func (s *Server) startN2Handover(state *n2HandoverState) {
	s.pendingN2HOMu.Lock()
	var old *n2Claim
	if prev := s.pendingN2HO[state.amfID]; prev != nil {
		c := s.claimN2Locked(state.amfID, prev, n2AbortSpec{reason: abortSuperseded, targetUp: true})
		old = &c
	}
	s.pendingN2HO[state.amfID] = state
	s.pendingN2HOMu.Unlock()
	if old != nil {
		s.finishN2Abort(*old)
	}
}

// removeN2Tombstone drops the tombstone created for state (its HANDOVER REQUEST was never
// written).
func (s *Server) removeN2Tombstone(state *n2HandoverState) {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	if state.tomb != nil {
		s.removeTombLocked(n2TombKey{state.targetGNB, state.amfID}, state.tomb)
	}
}

// removeTombLocked removes t. Caller holds pendingN2HOMu.
func (s *Server) removeTombLocked(key n2TombKey, t *n2Tombstone) {
	l := slices.DeleteFunc(s.n2Tombstones[key], func(x *n2Tombstone) bool { return x == t })
	if len(l) == 0 {
		delete(s.n2Tombstones, key)
		return
	}
	s.n2Tombstones[key] = l
}

// awaitingTombLocked returns the oldest tombstone of key that still awaits the target's
// answer. A weak tombstone is skipped when the answer can belong to the pending handover
// of the same target: that one is still in phase REQUESTED, or already uses the RAN UE
// NGAP ID ran of the answer (nil: none carried). Caller holds pendingN2HOMu.
func (s *Server) awaitingTombLocked(key n2TombKey, ran *int64) *n2Tombstone {
	st := s.pendingN2HO[key.amfID]
	pendingOwns := st != nil && st.targetGNB == key.gnb &&
		(st.phase == n2PhaseRequested || (ran != nil && st.hasTargetRAN && st.targetRANUENGAPId == *ran))
	for _, t := range s.n2Tombstones[key] {
		if !t.awaitingAnswer || (t.weak && pendingOwns) {
			continue
		}
		return t
	}
	return nil
}

// ---- cancel set and hoState=CANCELLED ------------------------------------------------

// trackPrepare records the outcome of a PREPARING or PREPARED leg in the cancel set: in
// after a 2xx that is not a rejection and when the SMF state is unknown (timeout,
// transport error); out after a rejection (TS 29.502 §5.2.2.3.4.2).
func (st *n2HandoverState) trackPrepare(psi uint8, ref string, res SMFUpdateResult) {
	accepted := res.OK() && res.N2SmInfoType != n2InfoHandoverPrepFail && res.HoState != hoStateCancelled
	st.track(psi, ref, accepted || res.Err != nil || res.HTTPStatus == 0)
}

// trackResAllocFail records the outcome of a HANDOVER_RES_ALLOC_FAIL leg: the expected
// 403 keeps the PDU session in the set so the SMF clears its target-failed flag.
func (st *n2HandoverState) trackResAllocFail(psi uint8, ref string, res SMFUpdateResult) {
	st.track(psi, ref, res.OK() || res.Err != nil || res.HTTPStatus == 0 ||
		res.HTTPStatus == http.StatusForbidden || res.N2SmInfoType == n2InfoHandoverPrepFail)
}

func (st *n2HandoverState) track(psi uint8, ref string, in bool) {
	st.smfMu.Lock()
	defer st.smfMu.Unlock()
	if !in {
		delete(st.prepared, psi)
		return
	}
	if st.prepared == nil {
		st.prepared = map[uint8]string{}
	}
	st.prepared[psi] = ref
}

// queueN2Cancel runs the SMF cancel on the UE's serial queue, behind any SMF leg of the
// handover still in flight (the cancel set is read when it runs). The queue lives on the
// UE context, so this also works once the context left the manager. The queued item
// starts after written is closed. Tracked by hoCompleteWG; the caller never waits.
func (s *Server) queueN2Cancel(ctx context.Context, log *slog.Logger, st *n2HandoverState, written <-chan struct{}) {
	if st.ue == nil {
		return
	}
	s.hoCompleteWG.Add(1)
	st.ue.EnqueueSerial(func() {
		defer s.hoCompleteWG.Done()
		<-written
		s.runN2Cancel(ctx, log, st)
	})
}

// runN2Cancel sends hoState=CANCELLED for every PSI of the cancel set, concurrently, each
// bounded by smfUpdateTimeout. Ref: TS 29.502 §5.2.2.3.4.4.
func (s *Server) runN2Cancel(ctx context.Context, log *slog.Logger, st *n2HandoverState) {
	st.smfMu.Lock()
	set := st.prepared
	st.prepared = nil
	st.smfMu.Unlock()
	if len(set) == 0 {
		return
	}
	hook := s.onHandoverCancel
	if hook == nil {
		log.Warn("no SMF hook configured — handover not cancelled at the SMF",
			"interface", "Nsmf", "direction", "OUT", "sessions", len(set), "spec_ref", refN2Cancel)
		return
	}
	timeout := s.smfUpdateTimeout()
	var wg sync.WaitGroup
	for psi, ref := range set {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Info("UpdateSMContext N2 handover cancel",
				"interface", "Nsmf", "direction", "OUT", "message_type", "UpdateSMContext",
				"pdu_session_id", psi, "ho_state", hoStateCancelled, "cause", causeHOFailure, "spec_ref", refN2Cancel)
			res, dur, timedOut := callSMFBounded(ctx, timeout, func(cctx context.Context) SMFUpdateResult {
				return hook(cctx, ref)
			})
			l := log.With("interface", "Nsmf", "direction", "IN", "message_type", "UpdateSMContextResponse",
				"pdu_session_id", psi, "ho_state", hoStateCancelled, "http_status", res.HTTPStatus,
				"duration_ms", dur.Milliseconds(), "spec_ref", refN2Cancel)
			switch {
			// 404: the SM context is already gone, nothing is left to cancel.
			case res.OK() || (res.Err == nil && res.HTTPStatus == http.StatusNotFound):
				l.Info("SMF cancelled the handover", "result", smfResultOK)
				recordSMFLeg(procN2SMFCancel, smfResultOK)
			case res.Err != nil:
				l.Warn("SMF handover cancel failed", "cause", failCauseLabel(res, timedOut),
					"error", res.Err, "result", smfResultFailure)
				recordSMFLeg(procN2SMFCancel, smfResultFailure)
			default:
				l.Warn("SMF rejected handover cancel", "cause", failCauseLabel(res, timedOut), "result", smfResultReject)
				recordSMFLeg(procN2SMFCancel, smfResultReject)
			}
		}()
	}
	wg.Wait()
}

// ---- triggers ------------------------------------------------------------------------

// logLate logs a late or duplicate message of an N2 handover (§10.5).
func (s *Server) logLate(ctx context.Context, level slog.Level, gnb *GNBContext, amfID, ran int64, msgType, late, action string) {
	ctx = withCorrelation(ctx)
	msg := "late or duplicate N2 handover message"
	if action == lateActionErrorInd {
		msg = msgType + ": no pending N2 handover for this association"
	}
	s.n2Base(ctx, amfID).Log(ctx, level, msg,
		"interface", "N2", "direction", "IN", "message_type", msgType, "ran_ue_ngap_id", ran,
		"gnb_addr", gnb.remoteAddrString(), "late_message", late, "action", action, "spec_ref", refN2Late)
}

// handleHandoverFailure processes HANDOVER FAILURE from the target gNB: the preparation
// fails with the relayed Cause and container and no UE CONTEXT RELEASE COMMAND is sent.
// Ref: TS 38.413 §8.4.2.3, §8.4.1.3; TS 23.502 §4.11.1.2.3 step 3.
func (s *Server) handleHandoverFailure(ctx context.Context, gnb *GNBContext, msg *Message) {
	f, ok := msg.Value.(*HandoverFailureMsg)
	if !ok {
		s.logger.Error("HandoverFailure body decode failed",
			"nf", "AMF", "procedure", procN2Handover, "interface", "N2", "direction", "IN",
			"message_type", "HandoverFailure", "result", "FAILURE", "spec_ref", refN2Failure)
		return
	}
	cause := "absent"
	if f.HasCause {
		cause = causeName(f.CausePresent, f.CauseValue)
	}
	s.n2Base(withCorrelation(ctx), f.AMFUENGAPId).Warn("HandoverFailure received from target gNB",
		"interface", "N2", "direction", "IN", "message_type", "HandoverFailure", "cause", cause,
		"failure_container_len", len(f.FailureContainer), "criticality_diagnostics", f.HasCD,
		"spec_ref", refN2Failure)

	key := n2TombKey{gnb, f.AMFUENGAPId}
	s.pendingN2HOMu.Lock()
	tomb := s.awaitingTombLocked(key, nil)
	if tomb == nil && len(s.n2Tombstones[key]) > 0 && s.pendingN2HO[f.AMFUENGAPId] == nil {
		tomb = s.n2Tombstones[key][0]
	}
	if tomb != nil {
		s.removeTombLocked(key, tomb)
		s.pendingN2HOMu.Unlock()
		ctx = logging.WithCorrelationID(ctx, tomb.correlationID)
		s.logLate(ctx, slog.LevelInfo, gnb, f.AMFUENGAPId, 0, "HandoverFailure", "handover-failure-after-abort", lateActionIgnored)
		return
	}
	st := s.pendingN2HO[f.AMFUENGAPId]
	if st == nil || st.targetGNB != gnb || st.phase != n2PhaseRequested {
		s.pendingN2HOMu.Unlock()
		s.logLate(ctx, slog.LevelWarn, gnb, f.AMFUENGAPId, 0, "HandoverFailure", "handover-failure-not-awaited", lateActionIgnored)
		return
	}
	spec := n2AbortSpec{reason: abortTargetFailure, answer: true, noTombstone: true,
		causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure, container: f.FailureContainer}
	if f.HasCause {
		spec.causePresent, spec.causeValue = f.CausePresent, f.CauseValue
	}
	c := s.claimN2Locked(f.AMFUENGAPId, st, spec)
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
}

// n2TargetAnswerTerminated applies the local error handling of TS 38.413 §10.3.4.2 /
// §10.3.5 to a HANDOVER REQUEST ACKNOWLEDGE or HANDOVER FAILURE that is not processed.
func (s *Server) n2TargetAnswerTerminated(gnb *GNBContext, msg *Message) {
	var amfID, ran int64
	hasRAN := false
	switch v := msg.Value.(type) {
	case *HandoverRequestAckMsg:
		amfID, ran, hasRAN = v.AMFUENGAPId, v.RANUENGAPId, !v.NoRANUENGAPId
	case *HandoverFailureMsg:
		amfID = v.AMFUENGAPId
	default:
		return
	}
	key := n2TombKey{gnb, amfID}
	var answerRAN *int64
	if hasRAN {
		answerRAN = &ran
	}
	s.pendingN2HOMu.Lock()
	if tomb := s.awaitingTombLocked(key, answerRAN); tomb != nil {
		tomb.awaitingAnswer = false
		release := hasRAN && !tomb.releaseSent
		if release {
			tomb.ran, tomb.releaseSent = ran, true
		} else if !hasRAN {
			s.removeTombLocked(key, tomb)
		}
		s.pendingN2HOMu.Unlock()
		if release {
			ctx := logging.WithCorrelationID(context.Background(), tomb.correlationID)
			_ = s.releaseN2Target(s.n2Base(ctx, amfID), gnb, amfID, ran) // logged by the helper
		}
		return
	}
	st := s.pendingN2HO[amfID]
	if st == nil || st.targetGNB != gnb || st.phase != n2PhaseRequested {
		s.pendingN2HOMu.Unlock()
		return
	}
	if hasRAN {
		st.phase, st.targetRANUENGAPId, st.hasTargetRAN = n2PhaseAcked, ran, true
	}
	c := s.claimN2Locked(amfID, st, n2AbortSpec{reason: abortTargetSyntax, answer: true, targetUp: true,
		noTombstone:  msg.Type == 2 || !hasRAN, // the target has answered
		causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure})
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
}

// acceptHandoverRequestAck applies the late / duplicate rules L1-L3 to an ACKNOWLEDGE and,
// for the awaited one, records the target's data and returns the pending state (nil: the
// message is fully handled).
func (s *Server) acceptHandoverRequestAck(ctx context.Context, gnb *GNBContext, ack *HandoverRequestAckMsg) *n2HandoverState {
	key := n2TombKey{gnb, ack.AMFUENGAPId}
	var answerRAN *int64
	if !ack.NoRANUENGAPId {
		answerRAN = &ack.RANUENGAPId
	}
	// A weak tombstone must never release the association that serves the UE (a repeated
	// ACK after HANDOVER NOTIFY).
	serving := answerRAN != nil && s.isServingAssociation(gnb, ack.AMFUENGAPId, ack.RANUENGAPId)
	s.pendingN2HOMu.Lock()
	if tomb := s.awaitingTombLocked(key, answerRAN); tomb != nil { // L1: oldest request first
		tomb.awaitingAnswer = false
		done := tomb.releaseSent || (tomb.weak && serving)
		release := !ack.NoRANUENGAPId && !done
		if release {
			tomb.ran, tomb.releaseSent = ack.RANUENGAPId, true
		}
		s.pendingN2HOMu.Unlock()
		ctx = logging.WithCorrelationID(ctx, tomb.correlationID)
		action := lateActionIgnored
		if release {
			action = lateActionReleased
		}
		s.logLate(ctx, slog.LevelInfo, gnb, ack.AMFUENGAPId, ack.RANUENGAPId, "HandoverRequestAcknowledge", "ack-after-abort", action)
		if release {
			_ = s.releaseN2Target(s.n2Base(ctx, ack.AMFUENGAPId), gnb, ack.AMFUENGAPId, ack.RANUENGAPId) // logged by the helper
		}
		return nil
	}
	st := s.pendingN2HO[ack.AMFUENGAPId]
	if st == nil || st.targetGNB != gnb || st.phase < n2PhaseRequested {
		known := len(s.n2Tombstones[key]) > 0
		s.pendingN2HOMu.Unlock()
		if known { // already answered and released
			s.logLate(ctx, slog.LevelWarn, gnb, ack.AMFUENGAPId, ack.RANUENGAPId, "HandoverRequestAcknowledge", "duplicate-ack", lateActionIgnored)
			return nil
		}
		s.logLate(ctx, slog.LevelWarn, gnb, ack.AMFUENGAPId, ack.RANUENGAPId, "HandoverRequestAcknowledge", "ack-not-awaited", lateActionErrorInd)
		s.sendUnknownLocalUENGAPID(ctx, gnb, ack.AMFUENGAPId, ack.RANUENGAPId) // L3
		return nil
	}
	if st.phase >= n2PhaseAcked { // L2
		s.pendingN2HOMu.Unlock()
		s.logLate(ctx, slog.LevelWarn, gnb, ack.AMFUENGAPId, ack.RANUENGAPId, "HandoverRequestAcknowledge", "duplicate-ack", lateActionIgnored)
		return nil
	}
	st.phase = n2PhaseAcked
	st.tgtToSrcContainer = ack.TargetToSourceTransparentContainer
	st.targetRANUENGAPId, st.hasTargetRAN = ack.RANUENGAPId, !ack.NoRANUENGAPId
	s.pendingN2HOMu.Unlock()
	if ack.NoRANUENGAPId {
		// RAN UE NGAP ID has criticality ignore, but without it the handover cannot go on.
		s.abortN2Handover(st, n2AbortSpec{reason: abortTargetSyntax, answer: true, targetUp: true, noTombstone: true,
			causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure})
		return nil
	}
	return st
}

// claimHandoverNotify returns the pending handover a HANDOVER NOTIFY completes (claimed),
// or nil after applying rules L6-L9.
func (s *Server) claimHandoverNotify(ctx context.Context, gnb *GNBContext, amfID, ran int64) *n2HandoverState {
	key := n2TombKey{gnb, amfID}
	s.pendingN2HOMu.Lock()
	st := s.pendingN2HO[amfID]
	if st != nil && st.targetGNB == gnb && st.phase == n2PhaseCommanded && st.targetRANUENGAPId == ran {
		delete(s.pendingN2HO, amfID)
		s.pendingN2HOMu.Unlock()
		return st
	}
	tombs := s.n2Tombstones[key]
	released := slices.ContainsFunc(tombs, func(t *n2Tombstone) bool { return t.releaseSent && t.ran == ran })
	pending := st != nil
	s.pendingN2HOMu.Unlock()

	const msgType = "HandoverNotify"
	switch {
	case released || (!pending && len(tombs) > 0): // L6
		s.logLate(ctx, slog.LevelWarn, gnb, amfID, ran, msgType, "notify-after-release", lateActionIgnored)
	case pending: // L9
		s.logLate(ctx, slog.LevelWarn, gnb, amfID, ran, msgType, "notify-not-awaited", lateActionIgnored)
	case s.isServingAssociation(gnb, amfID, ran): // L7
		s.logLate(ctx, slog.LevelWarn, gnb, amfID, ran, msgType, "duplicate-notify", lateActionIgnored)
	default: // L8
		s.logLate(ctx, slog.LevelWarn, gnb, amfID, ran, msgType, "notify-unknown", lateActionErrorInd)
		s.sendUnknownLocalUENGAPID(ctx, gnb, amfID, ran)
	}
	return nil
}

// isServingAssociation reports whether (gnb, ran) is the association serving the UE.
func (s *Server) isServingAssociation(gnb *GNBContext, amfID, ran int64) bool {
	ue, ok := s.mgr.GetByNGAPId(amfID)
	if !ok {
		return false
	}
	ue.Lock()
	defer ue.Unlock()
	return ue.RANUENGAPId == ran && ue.GNBAddr == gnb.remoteAddrString()
}

// consumeN2ReleaseComplete handles rule L10: a UE CONTEXT RELEASE COMPLETE that answers
// the release of an aborted handover's target must not touch the UE context.
func (s *Server) consumeN2ReleaseComplete(gnb *GNBContext, amfID, ran int64) bool {
	key := n2TombKey{gnb, amfID}
	s.pendingN2HOMu.Lock()
	i := slices.IndexFunc(s.n2Tombstones[key], func(t *n2Tombstone) bool { return t.releaseSent && t.ran == ran })
	if i < 0 {
		s.pendingN2HOMu.Unlock()
		return false
	}
	tomb := s.n2Tombstones[key][i]
	s.removeTombLocked(key, tomb)
	s.pendingN2HOMu.Unlock()
	ctx := logging.WithCorrelationID(context.Background(), tomb.correlationID)
	s.logLate(ctx, slog.LevelInfo, gnb, amfID, ran, "UEContextReleaseComplete", "release-complete-of-aborted-target", lateActionIgnored)
	return true
}

// abortN2NotifyUEGone is trigger T8: HANDOVER NOTIFY (which holds the claim) found no UE
// context. The source is past HANDOVER COMMAND; the target is released.
func (s *Server) abortN2NotifyUEGone(state *n2HandoverState) {
	s.pendingN2HOMu.Lock()
	c := s.claimN2Locked(state.amfID, state, n2AbortSpec{reason: abortUEGone, targetUp: true})
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
}

// abortN2OnSourceRelease is trigger T12: the source association of a pending handover is
// being released. No answer is owed: the release ends the association.
func (s *Server) abortN2OnSourceRelease(gnb *GNBContext, amfID, ran int64) {
	s.pendingN2HOMu.Lock()
	st := s.pendingN2HO[amfID]
	if st == nil || st.sourceGNB != gnb || st.sourceRANUENGAPId != ran {
		s.pendingN2HOMu.Unlock()
		return
	}
	c := s.claimN2Locked(amfID, st, n2AbortSpec{reason: abortSourceUERelease, targetUp: true})
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
}

// abortN2OnTargetReleaseRequest is trigger T16: the pending target asks for the release of
// the UE context; the command the caller sends is the one release of the target. It
// reports whether it claimed, i.e. whether the caller owes that command.
func (s *Server) abortN2OnTargetReleaseRequest(gnb *GNBContext, amfID, ran int64) bool {
	s.pendingN2HOMu.Lock()
	st := s.pendingN2HO[amfID]
	if st == nil || st.targetGNB != gnb || st.phase < n2PhaseAcked || st.targetRANUENGAPId != ran {
		s.pendingN2HOMu.Unlock()
		return false
	}
	c := s.claimN2Locked(amfID, st, n2AbortSpec{reason: abortTargetReleaseReq, answer: true, targetUp: true, releaseSent: true,
		causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure})
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
	return true
}

// abortN2OnErrorIndication is trigger T14: ERROR INDICATION from the pending target before
// HANDOVER COMMAND.
func (s *Server) abortN2OnErrorIndication(gnb *GNBContext, amfID int64) {
	s.pendingN2HOMu.Lock()
	st := s.pendingN2HO[amfID]
	if st == nil || st.targetGNB != gnb || (st.phase != n2PhaseRequested && st.phase != n2PhaseAcked) {
		s.pendingN2HOMu.Unlock()
		return
	}
	// Before the ACK an answer to this request is unlikely but possible: it is still
	// released, without taking the answer of a newer request (TS 38.413 §10.3.4.2).
	c := s.claimN2Locked(amfID, st, n2AbortSpec{reason: abortTargetErrorInd, answer: true, targetUp: true,
		weakTombstone: st.phase == n2PhaseRequested,
		causePresent:  ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure})
	s.pendingN2HOMu.Unlock()
	s.finishN2Abort(c)
}

// n2PendingOf returns the pending handover of exactly this UE context, or nil.
func (s *Server) n2PendingOf(ue *amfctx.UEContext, amfID int64) *n2HandoverState {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	if st := s.pendingN2HO[amfID]; st != nil && st.ue == ue {
		return st
	}
	return nil
}

// n2SourceUsable reports whether the source association of st can still be answered:
// its gNB is connected and the UE-associated logical connection was not released.
func (s *Server) n2SourceUsable(st *n2HandoverState) bool {
	s.mu.RLock()
	connected := false
	for _, g := range s.gnbs {
		connected = connected || g == st.sourceGNB
	}
	s.mu.RUnlock()
	return connected && !st.sourceGNB.isReleasedAssociation(st.sourceRANUENGAPId, st.ue)
}

// abortN2OnUERemoved is trigger T18: the UE context leaves the manager, whatever removed
// it (Manager.SetRemoveHook).
func (s *Server) abortN2OnUERemoved(ue *amfctx.UEContext) {
	ue.Lock()
	amfID := ue.AMFUENGAPId
	ue.Unlock()
	st := s.n2PendingOf(ue, amfID)
	if st == nil {
		return
	}
	s.abortN2Handover(st, n2AbortSpec{reason: abortUERemoved, answer: s.n2SourceUsable(st), targetUp: true,
		causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure})
}

// N2UEReattached is trigger T17: the UE of a pending handover came back on a new N2
// connection and a NAS message on it passed the integrity check. It must be called on the
// UE's serial queue; the SMF cancel runs inline so it precedes any later SMF call of the
// new connection. The IDs of the handover state are used, not those of the UE context.
// Ref: TS 38.413 §8.4.1.3; TS 24.501 §4.4.4.3; TS 29.502 §5.2.2.3.4.4
func (s *Server) N2UEReattached(_ context.Context, ue *amfctx.UEContext) {
	ue.Lock()
	amfID, ran, addr := ue.AMFUENGAPId, ue.RANUENGAPId, ue.GNBAddr
	ue.Unlock()
	st := s.n2PendingOf(ue, amfID)
	if st == nil {
		return
	}
	spec := n2AbortSpec{reason: abortUEReattached, answer: s.n2SourceUsable(st), targetUp: true, cancelInline: true,
		causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure}
	// Still on the source association of the handover: the UE has not moved.
	if st.sourceRANUENGAPId == ran && st.sourceGNB.remoteAddrString() == addr {
		return
	}
	s.pendingN2HOMu.Lock()
	// Back on the target gNB under the very RAN UE NGAP ID of the handover: that ID now
	// names the new connection, so it must not be released.
	if st.targetGNB != nil && st.hasTargetRAN && st.targetRANUENGAPId == ran && st.targetGNB.remoteAddrString() == addr {
		spec.targetUp, spec.ranReused = false, true
	}
	s.pendingN2HOMu.Unlock()
	s.abortN2Handover(st, spec)
}

// n2TargetGoneSpec / n2SourceGoneSpec are triggers T9/T10 and T11.
func n2TargetGoneSpec(reason string) n2AbortSpec {
	return n2AbortSpec{reason: reason, answer: true,
		causePresent: ngapCausePresentRadioNetwork, causeValue: n2CauseTargetFailure}
}

func n2SourceGoneSpec(reason string) n2AbortSpec {
	return n2AbortSpec{reason: reason, targetUp: true}
}

// abortN2Matching claims every pending handover match selects (under the mutex) and then
// performs the outcomes. also, when not nil, runs under the mutex after the claims.
func (s *Server) abortN2Matching(match func(amfID int64, st *n2HandoverState) (n2AbortSpec, bool), also func()) {
	var claims []n2Claim
	s.pendingN2HOMu.Lock()
	for id, st := range s.pendingN2HO {
		if spec, ok := match(id, st); ok {
			claims = append(claims, s.claimN2Locked(id, st, spec))
		}
	}
	if also != nil {
		also()
	}
	s.pendingN2HOMu.Unlock()
	for _, c := range claims {
		s.finishN2Abort(c)
	}
}

// abortN2OnGNBLoss handles the SCTP loss of gnb as target (T9/T10) and as source (T11).
// It must run before the gNB's UE maps are collected.
// Its tombstones are forgotten in the same critical section as the claims, so none
// created before or by the matching survives.
func (s *Server) abortN2OnGNBLoss(gnb *GNBContext) {
	s.abortN2Matching(func(_ int64, st *n2HandoverState) (n2AbortSpec, bool) {
		switch gnb {
		case st.targetGNB:
			return n2TargetGoneSpec(abortTargetLoss), true
		case st.sourceGNB:
			return n2SourceGoneSpec(abortSourceLoss), true
		}
		return n2AbortSpec{}, false
	}, func() {
		for k := range s.n2Tombstones {
			if k.gnb == gnb {
				delete(s.n2Tombstones, k)
			}
		}
	})
}

// resetItemMatches reports whether an NG RESET item identifies (amfID, ran): the IDs it
// carries must all match.
func resetItemMatches(it ResetItem, amfID, ran int64) bool {
	return (it.AMF != nil || it.RAN != nil) &&
		(it.AMF == nil || *it.AMF == amfID) && (it.RAN == nil || *it.RAN == ran)
}

// knownRAN returns ran, or -1 (matching no NG RESET item) while the target has not
// allocated one.
func knownRAN(ran int64, known bool) int64 {
	if !known && ran == 0 {
		return -1
	}
	return ran
}

// abortN2OnTargetReset handles an NG RESET of the target gNB (T9/T10) and forgets its
// tombstones. It must run before the gNB's UE map is collected.
func (s *Server) abortN2OnTargetReset(gnb *GNBContext, req *NGResetMsg) {
	matches := func(amfID, ran int64) bool {
		return req.ResetAll || slices.ContainsFunc(req.Items, func(it ResetItem) bool {
			return resetItemMatches(it, amfID, ran)
		})
	}
	s.pendingN2HOMu.Lock()
	for k, l := range s.n2Tombstones {
		if k.gnb != gnb {
			continue
		}
		l = slices.DeleteFunc(l, func(t *n2Tombstone) bool {
			return matches(k.amfID, knownRAN(t.ran, !t.awaitingAnswer))
		})
		if len(l) == 0 {
			delete(s.n2Tombstones, k)
		} else {
			s.n2Tombstones[k] = l
		}
	}
	s.pendingN2HOMu.Unlock()
	s.abortN2Matching(func(id int64, st *n2HandoverState) (n2AbortSpec, bool) {
		return n2TargetGoneSpec(abortTargetReset),
			st.targetGNB == gnb && matches(id, knownRAN(st.targetRANUENGAPId, st.hasTargetRAN))
	}, nil)
}

// abortN2OnSourceReset handles the NG RESET of the source associations of the released
// UEs (T11).
func (s *Server) abortN2OnSourceReset(gnb *GNBContext, resetAll bool, released []*amfctx.UEContext) {
	ids := map[int64]bool{}
	for _, ue := range released {
		ue.Lock()
		ids[ue.AMFUENGAPId] = true
		ue.Unlock()
	}
	s.abortN2Matching(func(id int64, st *n2HandoverState) (n2AbortSpec, bool) {
		return n2SourceGoneSpec(abortSourceReset), ids[id] || (resetAll && st.sourceGNB == gnb)
	}, nil)
}
