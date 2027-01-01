package nasmsg

// config_update.go - follow-up of a subscribed NSSAI change: CONFIGURATION UPDATE
// COMMAND under T3555, release of the PDU sessions on removed slices, AN release
// or de-registration.
//
// State machine per UE (UEContext.ConfigUpdate, rel19 only):
//
//	change stored (command pending)
//	  CM-CONNECTED, or after a SERVICE ACCEPT -> COMMAND sent, T3555 running
//	    COMPLETE, slices left    -> sessions on removed slices released, NSSAA, done
//	    COMPLETE, no slice left  -> AN release, SM release, registration awaited
//	    expiry 1..4              -> COMMAND retransmitted
//	    expiry 5 / N2 released   -> abort: sessions released, command stays pending
//	                                (no slice left: also AN release)
//	    registration of the UE   -> abort, the ACCEPT carries the NSSAIs
//	  mobility / periodic update -> ACCEPT carries the NSSAIs, done on COMPLETE
//	  no subscribed S-NSSAI      -> DEREGISTRATION REQUEST #62
//
// Everything runs on the UE's serial queue; the timer goroutine only enqueues.
//
// Ref: TS 23.502 §4.2.4.2; TS 23.501 §5.15.5.2.2; TS 24.501 §5.4.4, §5.5.1.3.4;
// docs/procedures/SdmModificationNotification.md §5.3, §5.6

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

const (
	// ConfigUpdateMaxRetransmissions is the number of retransmissions of the
	// CONFIGURATION UPDATE COMMAND; the fifth T3555 expiry aborts.
	// Ref: TS 24.501 §5.4.4.6 a)
	ConfigUpdateMaxRetransmissions = 4
	// configUpdateANReleaseGuard bounds the wait for the UE CONTEXT RELEASE
	// COMPLETE before the SM contexts are released. Own value, not a 3GPP timer.
	configUpdateANReleaseGuard = 10 * time.Second

	procUCU = "UEConfigurationUpdate"
	specUCU = "TS 23.502 §4.2.4.2; TS 24.501 §5.4.4"
)

// AllowedNSSAISender sends a NAS PDU in DOWNLINK NAS TRANSPORT with the Allowed
// NSSAI IE (implemented by the NGAP server). Ref: TS 38.413 §9.2.5.2
type AllowedNSSAISender interface {
	SendDownlinkNASTransportWithAllowedNSSAI(ue *amfctx.UEContext, nasPDU []byte,
		allowed []amfctx.SNSSAISubscribed) error
}

// ucuTx is what T3555 retransmits.
type ucuTx struct {
	cmd     *nas.ConfigurationUpdateCommand
	allowed []amfctx.SNSSAISubscribed
	// sent: the command left the AMF at least once, so a COMPLETE can answer
	// it. Touched on the UE serial queue only.
	sent bool
}

// releaseMode selects how the PDU sessions on removed slices are released.
type releaseMode int

const (
	releaseViaNetwork releaseMode = iota // N1 and N2 (CM-IDLE: local)
	releaseViaNAS                        // N1 only: no NG-RAN resources exist
	releaseAtSMF                         // no signalling towards the UE
)

// sliceReleaseCause overrides the Nsmf Cause of the release of one SM context.
type sliceReleaseCause struct{ smContextRef, cause string }

func containsSlice(list []amfctx.SNSSAISubscribed, s amfctx.SNSSAISubscribed) bool {
	return slices.ContainsFunc(list, func(x amfctx.SNSSAISubscribed) bool { return x.SST == s.SST && x.SD == s.SD })
}

// storeNSSAIChangeLocked stores the new subscribed and default NSSAI, the reduced
// Allowed NSSAI and what is left to do. The caller holds the UE lock, so the
// decision and the data are one step. A change on top of a pending one adds its
// removed slices to it.
func storeNSSAIChangeLocked(ue *amfctx.UEContext, c procedures.NSSAIChange, connected bool) {
	cu := &amfctx.ConfigUpdate{CommandPending: true, WasIdle: !connected}
	var removed []amfctx.SNSSAISubscribed
	if prev := ue.ConfigUpdate; prev != nil {
		cu.WasIdle = cu.WasIdle || (prev.WasIdle && len(c.Removed) == 0)
		removed = prev.Removed
	}
	for _, s := range append(slices.Clone(removed), c.Removed...) {
		if !containsSlice(c.NewAllowed, s) && !containsSlice(cu.Removed, s) {
			cu.Removed = append(cu.Removed, s)
		}
	}
	ue.SubscribedNSSAI = slices.Clone(c.Subscribed)
	ue.DefaultNSSAI = slices.Clone(c.Default)
	ue.AllowedNSSAI = slices.Clone(c.NewAllowed)
	ue.NotAvailableNSSAI = nil // rejections of the old subscription
	for _, s := range cu.Removed {
		for _, n := range c.Subscribed {
			if n.SST == s.SST && n.SD == s.SD && n.SubjectToNSSAA {
				cu.NSSAA = append(cu.NSSAA, n)
			}
		}
	}
	ue.PendingNSSAA = slices.DeleteFunc(slices.Clone(ue.PendingNSSAA), func(s amfctx.SNSSAISubscribed) bool {
		return !containsSlice(c.Subscribed, s)
	})
	// Same for the slices left pending by an earlier NSSAA and their retry
	// timestamps. Ref: TS 24.501 §4.6.2.2
	pendingAt := maps.Clone(ue.NSSAAPendingAt)
	ue.NSSAAPendingStatus = slices.DeleteFunc(slices.Clone(ue.NSSAAPendingStatus), func(s amfctx.SNSSAISubscribed) bool {
		if containsSlice(c.Subscribed, s) {
			return false
		}
		delete(pendingAt, procedures.NSSAASliceKey(s))
		return true
	})
	ue.NSSAAPendingAt = pendingAt
	ue.ConfigUpdate = cu
}

// queueConfigUpdate queues the delivery of a pending command behind the message
// being processed (the SERVICE ACCEPT goes first). Ref: design §5.6
func (h *Handler) queueConfigUpdate(ctx context.Context, ue *amfctx.UEContext) {
	if cu, ok := ue.GetConfigUpdate(); !ok || !cu.CommandPending {
		return
	}
	detached := context.WithoutCancel(ctx)
	ue.EnqueueSerial(func() { h.deliverConfigUpdate(detached, ue) })
}

// deliverConfigUpdate sends the pending command to a registered CM-CONNECTED UE
// and starts T3555, or de-registers a UE without any subscribed S-NSSAI.
func (h *Handler) deliverConfigUpdate(ctx context.Context, ue *amfctx.UEContext) {
	cu, ok := ue.GetConfigUpdate()
	if !ok || !cu.CommandPending || ue.UCUTimerRunning() || ue.RegStage() != amfctx.RegStageNone {
		return
	}
	ue.Lock()
	ready := ue.State == amfctx.GMMRegistered && ue.CMState == amfctx.CMConnected && !ue.PendingRemoval
	subscribed := len(ue.SubscribedNSSAI)
	ue.Unlock()
	if !ready {
		return
	}
	if subscribed == 0 {
		h.deregisterForNoSlices(ctx, ue, cu)
		return
	}
	cmd, allowed := h.reg.SubscriptionConfigUpdate(ue)
	tx := &ucuTx{cmd: cmd, allowed: allowed}
	detached := context.WithoutCancel(ctx)
	ue.SetN2ReleasedHook(func() { h.abortConfigUpdate(detached, ue, "lower_layer_failure", true) })
	err := h.sendConfigUpdate(ue, tx)
	// T3555 runs even when the send failed: the expiries retry, then abort.
	h.armT3555(ue, tx, 0)
	if err != nil {
		h.logger.Warn("CONFIGURATION UPDATE COMMAND not sent - retried on T3555 expiry",
			"nf", "AMF", "procedure", procUCU, "correlation_id", logging.CorrelationID(ctx), "supi", ue.SUPI, "interface", "N1", "direction", "OUT",
			"result", "FAILURE", "error", err, "spec_ref", "TS 24.501 §5.4.4.6 a)")
		return
	}
	h.logger.Info("CONFIGURATION UPDATE COMMAND sent for the new subscribed NSSAI",
		"nf", "AMF", "procedure", procUCU, "correlation_id", logging.CorrelationID(ctx), "supi", ue.SUPI, "amf_ue_ngap_id", ue.AMFUENGAPId,
		"interface", "N1", "direction", "OUT", "message_type", "ConfigurationUpdateCommand",
		"registration_requested", len(allowed) == 0, "allowed_count", len(allowed), "result", "OK",
		"spec_ref", specUCU)
}

// sendConfigUpdate protects tx (a new downlink NAS COUNT every time) and sends it,
// with the Allowed NSSAI on N2 when the command carries one.
// Ref: TS 24.501 §4.4.3.1; TS 23.502 §4.2.4.2 step 2c
func (h *Handler) sendConfigUpdate(ue *amfctx.UEContext, tx *ucuTx) error {
	pdu, err := h.sendNASSecured(ue, nas.PDMobilityManagement, nas.MsgTypeConfigurationUpdateCommand, tx.cmd)
	if err != nil {
		return err
	}
	h.logNASOut(ue, nas.MsgTypeConfigurationUpdateCommand)
	send := func() error { return h.sender.SendDownlinkNASTransport(ue, pdu) }
	if len(tx.allowed) > 0 {
		if s, ok := h.sender.(AllowedNSSAISender); ok {
			send = func() error { return s.SendDownlinkNASTransportWithAllowedNSSAI(ue, pdu, tx.allowed) }
		} else {
			h.logger.Warn("sender cannot carry the Allowed NSSAI on N2 - sent without it",
				"nf", "AMF", "procedure", procUCU, "supi", ue.SUPI, "interface", "N2", "direction", "OUT",
				"result", "FAILURE", "spec_ref", "TS 38.413 §9.2.5.2; TS 23.502 §4.2.4.2 step 2c")
		}
	}
	if err := send(); err != nil {
		return err
	}
	tx.sent = true
	return nil
}

func (h *Handler) armT3555(ue *amfctx.UEContext, tx *ucuTx, expiries int) {
	d := h.reg.NASTimers().T3555()
	ue.ArmUCUTimer(tx, expiries, func(gen uint64) amfctx.TimerStopper {
		return h.scheduleTimer(d, func() {
			ue.EnqueueSerial(func() { h.onT3555Expiry(ue, gen) })
		})
	})
}

// onT3555Expiry retransmits the command four times and aborts on the fifth
// expiry. Ref: TS 24.501 §5.4.4.6 a)
func (h *Handler) onT3555Expiry(ue *amfctx.UEContext, gen uint64) {
	cur, expiries, ok := ue.UCUTimerCurrent(gen)
	if !ok {
		return // stopped or replaced while the expiry waited in the queue
	}
	tx, _ := cur.(*ucuTx)
	ue.Lock()
	connected := ue.CMState == amfctx.CMConnected
	noneAllowed := len(ue.AllowedNSSAI) == 0
	ue.Unlock()
	expiries++
	reason := "t3555_expired"
	switch {
	case !connected || tx == nil:
		reason = "lower_layer_failure"
	case expiries <= ConfigUpdateMaxRetransmissions:
		if err := h.sendConfigUpdate(ue, tx); err != nil {
			h.logger.Warn("T3555 expired - retransmission failed, retried on the next expiry",
				"nf", "AMF", "procedure", procUCU, "supi", ue.SUPI, "interface", "N1", "direction", "OUT",
				"retransmission", expiries, "result", "FAILURE", "error", err,
				"spec_ref", "TS 24.501 §5.4.4.6 a)")
			h.armT3555(ue, tx, expiries)
			return
		}
		h.logger.Info("T3555 expired - CONFIGURATION UPDATE COMMAND retransmitted",
			"nf", "AMF", "procedure", procUCU, "supi", ue.SUPI, "interface", "N1", "direction", "OUT",
			"retransmission", expiries, "result", "OK", "spec_ref", "TS 24.501 §5.4.4.6 a)")
		h.armT3555(ue, tx, expiries)
		return
	case noneAllowed:
		// A UE without any allowed slice must not stay connected.
		h.abandonWithoutSlice(context.Background(), ue, reason)
		return
	}
	h.abortConfigUpdate(context.Background(), ue, reason, true)
}

// abandonWithoutSlice ends an unacknowledged command that left no allowed slice:
// the AN connection is released and the registration of the UE is awaited. The
// command stays pending: it follows the SERVICE ACCEPT if the UE comes back with
// a SERVICE REQUEST instead.
// Ref: TS 24.501 §5.4.4.4, §5.4.4.6 a); TS 23.502 §4.2.4.2 step 4
func (h *Handler) abandonWithoutSlice(ctx context.Context, ue *amfctx.UEContext, cause string) {
	ue.StopUCUTimer()
	ue.SetN2ReleasedHook(nil)
	metrics.ProcedureTotal.WithLabelValues("AMF", procUCU, "FAILURE").Inc()
	h.logger.Warn("UE configuration update aborted - no allowed slice, AN release",
		"nf", "AMF", "procedure", procUCU, "correlation_id", logging.CorrelationID(ctx), "supi", ue.SUPI, "interface", "N1", "direction", "OUT",
		"result", "FAILURE", "cause", cause, "spec_ref", "TS 24.501 §5.4.4.6")
	h.awaitRegistration(ctx, ue, true)
}

// awaitRegistration marks the update as waiting for the UE to register again and
// releases the AN connection, then the SM contexts. commandPending: the UE has
// not acknowledged the command.
func (h *Handler) awaitRegistration(ctx context.Context, ue *amfctx.UEContext, commandPending bool) {
	cu, ok := ue.GetConfigUpdate()
	if !ok {
		return
	}
	cu.CommandPending, cu.AwaitRegistration = commandPending, true
	ue.SetConfigUpdate(&cu)
	h.reg.PersistUE(ctx, ue)
	h.releaseANThenSessions(ctx, ue)
}

// abortConfigUpdate stops a running command; it stays pending. With release the
// sessions on removed slices are released anyway, the subscription no longer
// covering them; without it the UE's own procedure takes over.
// Ref: TS 24.501 §5.4.4.6; design §5.3
func (h *Handler) abortConfigUpdate(ctx context.Context, ue *amfctx.UEContext, cause string, release bool) {
	if !ue.UCUTimerRunning() {
		return
	}
	ue.StopUCUTimer()
	ue.SetN2ReleasedHook(nil)
	result := "OK"
	if release {
		result = "FAILURE"
	}
	metrics.ProcedureTotal.WithLabelValues("AMF", procUCU, result).Inc()
	h.logger.Warn("UE configuration update aborted - kept pending",
		"nf", "AMF", "procedure", procUCU, "correlation_id", logging.CorrelationID(ctx), "supi", ue.SUPI, "interface", "N1", "direction", "OUT",
		"result", result, "cause", cause, "spec_ref", "TS 24.501 §5.4.4.6")
	if release {
		h.releaseRemovedSessions(ctx, ue, ue.SessionsOnRemovedSlices(), releaseViaNetwork)
	}
	h.reg.PersistUE(ctx, ue)
}

// countSupersededConfigUpdate records a running command that a
// de-registration ends; it must be called before T3555 is stopped.
func (h *Handler) countSupersededConfigUpdate(ctx context.Context, ue *amfctx.UEContext) {
	if !ue.UCUTimerRunning() {
		return
	}
	metrics.ProcedureTotal.WithLabelValues("AMF", procUCU, "OK").Inc()
	h.logger.Info("UE configuration update superseded by de-registration",
		"nf", "AMF", "procedure", procUCU, "correlation_id", logging.CorrelationID(ctx),
		"supi", ue.SUPI, "interface", "N1", "direction", "OUT", "result", "OK",
		"cause", "deregistration", "spec_ref", "TS 24.501 §5.4.4.6 c)")
}

// completeConfigUpdate runs on the COMPLETE of the supervised command.
// Ref: TS 24.501 §5.4.4.4; TS 23.502 §4.2.4.2 steps 3b, 4
func (h *Handler) completeConfigUpdate(ctx context.Context, ue *amfctx.UEContext) {
	ue.StopUCUTimer()
	ue.SetN2ReleasedHook(nil)
	cu, ok := ue.GetConfigUpdate()
	if !ok {
		return
	}
	ue.Lock()
	noneAllowed := len(ue.AllowedNSSAI) == 0
	ue.Unlock()
	metrics.ProcedureTotal.WithLabelValues("AMF", procUCU, "OK").Inc()
	h.logger.Info("UE configuration update acknowledged",
		"nf", "AMF", "procedure", procUCU, "correlation_id", logging.CorrelationID(ctx), "supi", ue.SUPI, "interface", "N1", "direction", "IN",
		"message_type", "ConfigurationUpdateComplete", "registration_requested", noneAllowed,
		"result", "OK", "spec_ref", specUCU)
	if noneAllowed {
		h.awaitRegistration(ctx, ue, false)
		return
	}
	mode := releaseViaNetwork
	if cu.WasIdle {
		mode = releaseViaNAS
	}
	h.releaseRemovedSessions(ctx, ue, ue.SessionsOnRemovedSlices(), mode)
	h.reg.ApplyConfigUpdateNSSAA(ue, nil)
	ue.SetConfigUpdate(nil)
	h.reg.PersistUE(ctx, ue)
	h.StartNSSAA(ctx, ue)
}

// releaseANThenSessions releases the AN connection of a UE left without allowed
// slice and, once the gNB confirmed (or the guard expired), the SM contexts.
// Ref: TS 24.501 §5.4.4.4; TS 23.502 §4.2.4.2 step 4
func (h *Handler) releaseANThenSessions(ctx context.Context, ue *amfctx.UEContext) {
	detached := context.WithoutCancel(ctx)
	var once sync.Once
	release := func() {
		once.Do(func() {
			h.releaseRemovedSessions(detached, ue, ue.SessionsOnRemovedSlices(), releaseAtSMF)
		})
	}
	ue.SetN2ReleasedHook(release)
	h.scheduleTimer(configUpdateANReleaseGuard, func() { ue.EnqueueSerial(release) })
	if err := h.sender.SendUEContextReleaseCommandForUE(ue, ngapCausePresentNas, ngapCauseNasNormalRelease); err != nil {
		h.logger.Warn("UE context release failed", "nf", "AMF", "procedure", procUCU, "supi", ue.SUPI,
			"interface", "N2", "direction", "OUT", "result", "FAILURE", "error", err,
			"spec_ref", "TS 38.413 §8.3.3")
		release()
	}
}

// releaseRemovedSessions releases psis with 5GSM cause #36 towards the UE and
// REL_DUE_TO_SLICE_NOT_AVAILABLE towards the SMF.
// Ref: TS 23.502 §4.3.4.2; TS 29.502 §5.2.2.4
func (h *Handler) releaseRemovedSessions(ctx context.Context, ue *amfctx.UEContext, psis []uint8, mode releaseMode) {
	for _, psi := range psis {
		ue.Lock()
		sess, ok := ue.PDUSessions[psi]
		ref := ""
		if ok {
			ref = sess.SMFInstanceID
		}
		ue.Unlock()
		if _, inFlight := h.pendingRelease.Load(pendingReleaseKey(ue.AMFUENGAPId, psi)); !ok || inFlight {
			// An in-flight release of a removed slice already holds its cause.
			continue
		}
		h.releaseSBICause.Store(pendingReleaseKey(ue.AMFUENGAPId, psi),
			sliceReleaseCause{ref, SMReleaseCauseSliceNotAvailable})
		switch mode {
		case releaseViaNAS:
			ue.AddPendingSMRelease(psi, nas.Cause5GSMRegularDeactivation)
		case releaseAtSMF:
			h.releaseLocally(ctx, ue, psi, nas.Cause5GSMRegularDeactivation, "SLICE_REMOVED")
		default:
			if err := h.InitiateNetworkPDUSessionRelease(ctx, ue, psi, nas.Cause5GSMRegularDeactivation); err != nil {
				h.logger.Warn("release of a PDU session on a removed slice failed - released at the SMF",
					"nf", "AMF", "procedure", "NetworkPDUSessionRelease", "supi", ue.SUPI,
					"pdu_session_id", psi, "interface", "N1", "direction", "OUT",
					"result", "FAILURE", "error", err, "spec_ref", specUCU)
				h.releaseLocally(ctx, ue, psi, nas.Cause5GSMRegularDeactivation, "SLICE_REMOVED")
			}
		}
	}
	if mode == releaseViaNAS {
		h.deliverPendingSMReleases(ctx, ue)
	}
}

// configUpdateAwaitsAck reports a supervised command that was really sent.
func configUpdateAwaitsAck(ue *amfctx.UEContext) bool {
	cmd, ok := ue.UCUTimerCommand()
	tx, _ := cmd.(*ucuTx)
	return ok && tx != nil && tx.sent
}

// rejectedForNoSubscription lists the requested and the removed S-NSSAIs as "not
// available in the current PLMN or SNPN". Ref: TS 24.501 §9.11.3.46
func rejectedForNoSubscription(requested, removed []amfctx.SNSSAISubscribed) []nas.RejectedSNSSAI {
	var seen []amfctx.SNSSAISubscribed
	var out []nas.RejectedSNSSAI
	for _, s := range append(slices.Clone(requested), removed...) {
		if len(out) == nas.MaxRejectedSNSSAIs || containsSlice(seen, s) {
			continue
		}
		seen = append(seen, s)
		out = append(out, nas.RejectedSNSSAI{Cause: nas.RejectedCauseNotAvailableInPLMN,
			SNSSAI: nas.SNSSAI{SST: s.SST, SD: nas.SDFromString(s.SD)}})
	}
	return out
}

// deregisterForNoSlices de-registers a UE whose subscription has no S-NSSAI:
// cause #62, "re-registration not required", every previously allowed slice as
// rejected NSSAI "not available in the current PLMN or SNPN". The update stays
// stored so that a registration that aborts this one is rejected too.
// Ref: TS 24.501 §5.5.2.3.1 NOTE 1A, §5.5.2.3.5 e)
func (h *Handler) deregisterForNoSlices(ctx context.Context, ue *amfctx.UEContext, cu amfctx.ConfigUpdate) {
	rejected := rejectedForNoSubscription(nil, cu.Removed)
	req := &nas.DeregistrationRequestNW{
		Cause5GMM:          procedures.NSSAADeregCause5GMM,
		AccessType:         procedures.AccessType3GPP,
		SpareHalfOctetZero: true,
	}
	if h.reg.UseExtendedRejectedNSSAI(ue) && len(rejected) > 0 {
		req.ExtendedRejectedNSSAI = nas.ExtendedRejectedNSSAIFromList(rejected)
	} else {
		req.RejectedNSSAI = rejected
	}
	h.deregisterBySubscription(ctx, ue, req, "TS 24.501 §5.5.2.3.1",
		SMContextReleaseData{Cause: SMReleaseCauseSliceNotAvailable})
}
