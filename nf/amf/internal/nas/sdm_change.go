package nasmsg

// sdm_change.go - applies a Nudm_SDM ModificationNotification for am-data: the
// refresh task on the UE serial queue (deferral, bounded retry, diff, apply).
//
// State machine per UE:
//
//	notification -> refresh pending (coalesced) -> task on the serial queue
//	  -> busy procedure: timer re-check (the timer only enqueues), bounded
//	  -> pending cleared -> Nudm_SDM_Get; failure: bounded retry, data kept
//	  -> diff, store, persist -> RAT restriction, else NSSAI (config_update.go),
//	     and UE-AMBR
//
// Ref: TS 23.502 §4.5.1, §4.2.4.2; TS 29.503 §5.2.2.5.2;
// docs/procedures/SdmModificationNotification.md §7.3

import (
	"context"
	"log/slog"
	"reflect"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// Own bounds of the refresh (not 3GPP timers). Ref: design §7.1, §7.3
const (
	// SDMRefreshDeferralInterval is the re-check interval while another
	// procedure of the UE is running.
	SDMRefreshDeferralInterval = 2 * time.Second
	// SDMRefreshMaxDeferrals bounds the re-checks (60 s in total).
	SDMRefreshMaxDeferrals = 30
	// SDMRefreshAttempts is the number of Nudm_SDM_Get attempts.
	SDMRefreshAttempts = 3
	// SDMRefreshAttemptTimeout bounds one Nudm_SDM_Get.
	SDMRefreshAttemptTimeout = 3 * time.Second
	// SDMRefreshBackoff is the base backoff; attempt n waits n times this.
	SDMRefreshBackoff = 500 * time.Millisecond
	// sdmApplyTimeout bounds the SBI work of applying a change.
	sdmApplyTimeout = 30 * time.Second
)

const (
	procSDMNotification = "SdmModificationNotification"
	specSDMNotify       = "TS 23.502 §4.5.1; TS 29.503 §5.2.2.5.2"
	specRATRestriction  = "TS 23.501 §5.3.4.1.1; TS 24.501 §5.5.2.3.1, Annex A.2"
)

// SubscriptionN2 is the N2 side the refresh needs from the NAS sender.
type SubscriptionN2 interface {
	// SendUEContextModificationRequest sends the stored UE-AMBR to the gNB.
	SendUEContextModificationRequest(ue *amfctx.UEContext) error
	// N2HandoverPending reports a running N2 handover of the UE.
	N2HandoverPending(ue *amfctx.UEContext) bool
	// N2ReleasePending reports a UE CONTEXT RELEASE COMMAND awaiting COMPLETE.
	N2ReleasePending(ue *amfctx.UEContext) bool
}

// sdmRefresh is the state one refresh carries across its re-checks and retries.
type sdmRefresh struct {
	ue                *amfctx.UEContext
	chg               amfctx.SDMChange
	deferrals, failed int
}

// HandleSDMChange queues an am-data refresh for ue and returns at once. It
// reports true when a refresh was already pending (the notification coalesces).
// ctx is detached: the HTTP request ends with the 204. Ref: TS 29.503 §5.2.2.5.2 step 2a
func (h *Handler) HandleSDMChange(ctx context.Context, ue *amfctx.UEContext, chg amfctx.SDMChange) bool {
	if !ue.MarkSDMRefreshPending() {
		return true
	}
	h.enqueueSDMRefresh(context.WithoutCancel(ctx), &sdmRefresh{ue: ue, chg: chg})
	return false
}

func (h *Handler) enqueueSDMRefresh(ctx context.Context, r *sdmRefresh) {
	r.ue.EnqueueSerial(func() { h.runSDMRefresh(ctx, r) })
}

// scheduleSDMRefresh re-queues r after d; the timer goroutine only enqueues.
func (h *Handler) scheduleSDMRefresh(ctx context.Context, r *sdmRefresh, d time.Duration) {
	h.scheduleTimer(d, func() { h.enqueueSDMRefresh(ctx, r) })
}

func (h *Handler) sdmLogger(ctx context.Context, r *sdmRefresh) *slog.Logger {
	return h.logger.With("nf", "AMF", "procedure", procSDMNotification,
		"correlation_id", logging.CorrelationID(ctx), "supi", r.ue.SUPI,
		"interface", "Nudm", "direction", "IN", "subscription_id", r.chg.SubscriptionID,
		"ops", r.chg.Ops, "ignored_paths", r.chg.IgnoredPaths, "spec_ref", specSDMNotify)
}

// sdmDeferralReason names the running procedure that postpones a refresh, ""
// when none. Ref: design §7.3 item 3
func (h *Handler) sdmDeferralReason(ue *amfctx.UEContext) string {
	ue.Lock()
	state, removing, connected := ue.State, ue.PendingRemoval, ue.CMState == amfctx.CMConnected
	nssaa := ue.NSSAAInProgress != nil || len(ue.PendingNSSAA) > 0
	ue.Unlock()
	n2, hasN2 := h.sender.(SubscriptionN2)
	switch {
	case removing:
		return "pending_removal"
	case state == amfctx.GMMDeregisteredInitiated:
		return "deregistration"
	case hasN2 && n2.N2HandoverPending(ue):
		return "n2_handover"
	case ue.RegStage() != amfctx.RegStageNone:
		return "registration"
	// The next three only run on an N2 connection; an idle UE must not wait.
	case connected && ue.PendingICS() != amfctx.ICSNone:
		return "initial_context_setup"
	case connected && nssaa:
		return "nssaa"
	case connected && hasN2 && n2.N2ReleasePending(ue):
		return "n2_release"
	// A second change waits for the running command (deferred, not superseded).
	case connected && ue.UCUTimerRunning():
		return "configuration_update"
	}
	return ""
}

// markAMDataStale keeps the lost change for the next activity of the UE.
func (h *Handler) markAMDataStale(ctx context.Context, ue *amfctx.UEContext) {
	ue.SetAMDataStale(true)
	h.reg.PersistUE(ctx, ue)
}

// retryStaleAMData queues one refresh for a change that could not be applied. It
// runs on a SERVICE REQUEST or a registration update only, so a UDM that stays
// down causes no loop.
func (h *Handler) retryStaleAMData(ctx context.Context, ue *amfctx.UEContext) {
	if !ue.AMDataStale() || !h.reg.AMDataSpecLiteral() {
		return
	}
	h.HandleSDMChange(ctx, ue, amfctx.SDMChange{SubscriptionID: ue.SDMSubscription()})
}

// sdmRefreshGone reports a UE that was de-registered or removed meanwhile.
func (h *Handler) sdmRefreshGone(ue *amfctx.UEContext) bool {
	ue.Lock()
	state := ue.State
	ue.Unlock()
	return state == amfctx.GMMDeregistered || !h.reg.IsCurrentUE(ue)
}

// dropSDMRefresh records the end of a refresh whose UE is gone.
func (h *Handler) dropSDMRefresh(ctx context.Context, r *sdmRefresh) {
	metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "OK").Inc()
	h.sdmLogger(ctx, r).Info("am-data refresh dropped - UE no longer registered", "result", "OK")
}

// deferSDMRefresh reschedules r, or gives up at the bound.
func (h *Handler) deferSDMRefresh(ctx context.Context, r *sdmRefresh, reason string) {
	log := h.sdmLogger(ctx, r).With("deferred_reason", reason)
	if r.deferrals >= SDMRefreshMaxDeferrals {
		r.ue.ClearSDMRefreshPending()
		h.markAMDataStale(ctx, r.ue)
		metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "FAILURE").Inc()
		log.Error("am-data refresh abandoned - the UE stayed busy", "result", "FAILURE")
		return
	}
	r.deferrals++
	log.Debug("am-data refresh deferred")
	h.scheduleSDMRefresh(ctx, r, SDMRefreshDeferralInterval)
}

// runSDMRefresh is the refresh task; it runs on the UE's serial queue and never
// sleeps on it.
func (h *Handler) runSDMRefresh(ctx context.Context, r *sdmRefresh) {
	ue := r.ue
	if h.sdmRefreshGone(ue) {
		ue.ClearSDMRefreshPending()
		h.dropSDMRefresh(ctx, r)
		return
	}
	if reason := h.sdmDeferralReason(ue); reason != "" {
		h.deferSDMRefresh(ctx, r, reason)
		return
	}
	ue.ClearSDMRefreshPending() // a later notification causes one more refresh

	getCtx, cancel := context.WithTimeout(ctx, SDMRefreshAttemptTimeout)
	sub, err := h.reg.FetchAMDataForUpdate(getCtx, ue)
	cancel()
	if err != nil {
		r.failed++
		log := h.sdmLogger(ctx, r).With("attempt", r.failed, "error", err, "result", "FAILURE")
		if r.failed >= SDMRefreshAttempts {
			h.markAMDataStale(ctx, ue)
			metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "FAILURE").Inc()
			log.Error("am-data fetch abandoned - stored subscription kept")
			return
		}
		log.Warn("am-data fetch failed - retrying")
		if ue.MarkSDMRefreshPending() { // else a newer queued refresh takes over
			h.scheduleSDMRefresh(ctx, r, time.Duration(r.failed)*SDMRefreshBackoff)
		}
		return
	}
	// A handover or release may have started while the Get was running.
	if h.sdmRefreshGone(ue) {
		h.dropSDMRefresh(ctx, r)
		return
	}
	if reason := h.sdmDeferralReason(ue); reason != "" {
		if ue.MarkSDMRefreshPending() {
			h.deferSDMRefresh(ctx, r, reason)
		}
		return
	}
	actx, acancel := context.WithTimeout(ctx, sdmApplyTimeout)
	defer acancel()
	h.applyAMData(actx, r, sub)
}

// applyAMData stores the fetched data and runs the follow-up of the
// stored-vs-fetched difference: RAT restriction, else NSSAI, and UE-AMBR unless
// the N2 context goes away. Ref: design §7.3 item 6
func (h *Handler) applyAMData(ctx context.Context, r *sdmRefresh, sub *procedures.UDMAMSubscription) {
	ue := r.ue
	log := h.sdmLogger(ctx, r)
	data := procedures.AMDataFromSubscription(sub)
	var changed []string

	ue.Lock()
	old := ue.AMData
	if old == nil {
		old = &amfctx.AMData{}
	}
	emergency := ue.RegistrationType == byte(nas.RegistrationTypeEmergency)
	nrRestricted := !emergency && procedures.NRRestricted(data) && !procedures.NRRestricted(ue.AMData)
	nssai := procedures.ClassifyNSSAIChange(ue.AllowedNSSAI, ue.SubscribedNSSAI, ue.DefaultNSSAI,
		sub.AllowedNSSAI, sub.DefaultNSSAI)
	// An absent or unreadable bit rate decodes to 0: the stored value is kept.
	ul, dl := sub.AMBRUplink, sub.AMBRDownlink
	missingAMBR := ul == 0 || dl == 0
	if ul == 0 {
		ul = ue.SubscribedAMBR.UL
	}
	if dl == 0 {
		dl = ue.SubscribedAMBR.DL
	}
	ambrChanged := ul != ue.SubscribedAMBR.UL || dl != ue.SubscribedAMBR.DL
	if ambrChanged {
		changed = append(changed, "subscribedUeAmbr")
	}
	if nssai.Case != procedures.NSSAIUnchanged {
		changed = append(changed, "nssai")
	}
	if sub.GPSI != ue.GPSI {
		changed = append(changed, "gpsis")
	}
	for _, a := range []struct {
		name          string
		before, after any
	}{
		{"ratRestrictions", old.RATRestrictions, data.RATRestrictions},
		{"primaryRatRestrictions", old.PrimaryRATRestrictions, data.PrimaryRATRestrictions},
		{"allowedRATs", old.AllowedRATs, data.AllowedRATs},
		{"coreNetworkTypeRestrictions", old.CoreNetworkTypeRestrictions, data.CoreNetworkTypeRestrictions},
	} {
		if !reflect.DeepEqual(a.before, a.after) {
			changed = append(changed, a.name)
		}
	}
	connected := ue.CMState == amfctx.CMConnected
	if nssai.Case != procedures.NSSAIUnchanged {
		storeNSSAIChangeLocked(ue, nssai, connected)
	}
	ue.AMData = data
	ue.GPSI = sub.GPSI
	ue.SubscribedAMBR.UL, ue.SubscribedAMBR.DL = ul, dl
	ambrAtRAN := ue.UEAMBRSentToRAN
	ue.Unlock()

	if missingAMBR {
		log.Warn("am-data has no usable subscribedUeAmbr - stored value kept", "result", "OK",
			"spec_ref", "TS 29.503 §6.1.6.2.4")
	}
	if len(data.CoreNetworkTypeRestrictions) > 0 {
		log.Info("core network type restriction stored (not enforced towards NG-RAN)",
			"core_network_type_restrictions", data.CoreNetworkTypeRestrictions, "result", "OK")
	}
	wasStale := ue.AMDataStale()
	ue.SetAMDataStale(false)
	if len(changed) > 0 || wasStale {
		h.reg.PersistUE(ctx, ue)
	}
	metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "OK").Inc()
	log.Info("am-data refreshed", "result", "OK", "changed_attributes", changed,
		"nssai_case", string(nssai.Case))

	if nrRestricted {
		h.deregisterForRATRestriction(ctx, ue)
		return
	}
	if nssai.Case != procedures.NSSAIUnchanged {
		h.applySubscribedNSSAIChange(ctx, ue, nssai)
	}
	if !ambrChanged || nssai.Case == procedures.NSSAICaseC || nssai.Case == procedures.NSSAICaseD {
		return
	}
	n2, ok := h.sender.(SubscriptionN2)
	if !ok || !connected || !ambrAtRAN {
		return // the next setup request carries the new value
	}
	if err := n2.SendUEContextModificationRequest(ue); err != nil {
		log.Warn("UE CONTEXT MODIFICATION REQUEST not sent", "result", "FAILURE", "error", err,
			"interface", "N2", "direction", "OUT", "spec_ref", "TS 38.413 §8.3.4")
	}
}

// applySubscribedNSSAIChange runs the follow-up of a stored subscribed NSSAI
// change. A CM-IDLE UE is not paged: the update is delivered after its next
// Service Accept or in its next REGISTRATION ACCEPT.
// Ref: TS 23.502 §4.2.4.2 NOTE 1; design §5.6
func (h *Handler) applySubscribedNSSAIChange(ctx context.Context, ue *amfctx.UEContext, c procedures.NSSAIChange) {
	ue.Lock()
	connected := ue.CMState == amfctx.CMConnected
	ue.Unlock()
	h.logger.Info("subscribed NSSAI changed",
		"nf", "AMF", "procedure", procSDMNotification, "supi", ue.SUPI,
		"correlation_id", logging.CorrelationID(ctx), "interface", "N1", "direction", "OUT",
		"nssai_case", string(c.Case), "removed_count", len(c.Removed), "delivery_pending", !connected,
		"result", "OK", "spec_ref", "TS 23.502 §4.2.4.2")
	if connected {
		h.deliverConfigUpdate(ctx, ue)
	}
}

// deregisterForRATRestriction de-registers a UE whose subscription no longer
// allows NR: CM-CONNECTED with DEREGISTRATION REQUEST #15 "re-registration not
// required", CM-IDLE implicitly. The UDM still holds the registration, so
// Nudm_UECM_Deregistration is sent. Ref: TS 24.501 §5.5.2.3.1; design §5.4
func (h *Handler) deregisterForRATRestriction(ctx context.Context, ue *amfctx.UEContext) {
	h.deregisterBySubscription(ctx, ue, &nas.DeregistrationRequestNW{
		Cause5GMM:  byte(nas.CauseNoSuitableCellsInTA),
		AccessType: procedures.AccessType3GPP,
	}, specRATRestriction, SMContextReleaseData{Cause: SMReleaseCauseSubscriptionChange})
}

// deregisterBySubscription sends req to a CM-CONNECTED UE (CM-IDLE: implicit
// de-registration), releasing the SM contexts with data.
// Ref: TS 24.501 §5.5.2.3.1; TS 23.502 §4.2.2.3.3
func (h *Handler) deregisterBySubscription(ctx context.Context, ue *amfctx.UEContext,
	req *nas.DeregistrationRequestNW, specRef string, data SMContextReleaseData) {
	log := h.logger.With("nf", "AMF", "procedure", "NetworkDeregistration", "supi", ue.SUPI,
		"correlation_id", logging.CorrelationID(ctx), "amf_ue_ngap_id", ue.AMFUENGAPId,
		"spec_ref", specRef)
	ue.Lock()
	connected := ue.CMState == amfctx.CMConnected
	ue.Unlock()

	sent := false
	if connected {
		err := h.sendNetworkDeregistrationReq(ctx, ue, req, "NetworkDeregistration", specRef)
		if err != nil {
			log.Warn("DEREGISTRATION REQUEST send failed - implicit de-registration",
				"interface", "N1", "direction", "OUT", "result", "FAILURE", "error", err)
		}
		sent = err == nil
	}
	// SM release and PCF termination precede the ACCEPT (TS 24.501 §5.5.2.3.1).
	h.releaseDeregResources(ctx, ue, log, data)
	metrics.ProcedureTotal.WithLabelValues("AMF", "NetworkDeregistration", "OK").Inc()
	if sent {
		return
	}
	ue.Lock()
	ue.TransitionToLocked(amfctx.GMMDeregistered)
	if connected {
		ue.PendingRemoval = true // before the release command
	}
	ue.Unlock()
	if connected {
		if err := h.sender.SendUEContextReleaseCommandForUE(ue, ngapCausePresentNas, ngapCauseNasDeregister); err != nil {
			log.Warn("UE context release failed", "interface", "N2", "direction", "OUT", "error", err)
		}
	}
	h.reg.RemoveUEContext(ctx, ue)
	log.Info("UE de-registered implicitly - subscription change", "result", "OK",
		"interface", "Nudm", "direction", "IN")
}

// releaseDeregResources releases the SM contexts, the PCF associations and the
// UDM registration of a UE the AMF de-registers on its own. MarkDeregByUDM then
// stops the later teardown from sending a second UECM DELETE.
func (h *Handler) releaseDeregResources(ctx context.Context, ue *amfctx.UEContext, log *slog.Logger,
	data SMContextReleaseData) {
	h.releaseSMContexts(ctx, ue, log, "subscription de-registration", data)
	h.releasePCFAssociations(ctx, ue, log)
	if err := h.reg.DeregisterUECM(ctx, ue.SUPI); err != nil {
		log.Warn("UDM UECM deregistration failed (non-fatal)", "interface", "Nudm",
			"direction", "OUT", "result", "FAILURE", "error", err)
	}
	ue.MarkDeregByUDM()
}
