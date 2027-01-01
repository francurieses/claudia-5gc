package nasmsg

// General NAS level congestion control for REGISTRATION REQUEST: REGISTRATION
// REJECT #22 with T3346 while the AMF is overloaded.
// Ref: TS 24.501 §5.3.9, §5.5.1.2.5, §5.5.1.3.5; TS 23.501 §5.19.7.2;
// docs/procedures/OverloadControl.md.

import (
	"context"
	"fmt"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// WithOverloadControl installs the overload controller (nil = off).
func (h *Handler) WithOverloadControl(c *overload.Controller) { h.overload = c }

// rejectsForOverload applies the exemptions of TS 24.501 §5.3.9: only a
// REGISTRATION REQUEST that opened the N1 connection (INITIAL UE MESSAGE) is
// rejected, never an emergency one, one with an exempt RRC Establishment Cause
// or one of a registration already in progress.
func (h *Handler) rejectsForOverload(ue *amfctx.UEContext, regType nas.RegistrationType) bool {
	if !h.overload.Active() || regType == nas.RegistrationTypeEmergency {
		return false
	}
	ue.Lock()
	initial, state := ue.NASInitialUEMessage, ue.State
	ue.Unlock()
	return initial != nil && !overload.ExemptRRCCause(initial.RRCCause) &&
		state != amfctx.GMMCommonProcedureInitiated && ue.RegStage() == amfctx.RegStageNone
}

// rejectRegistrationForOverload sends REGISTRATION REJECT #22 with its own T3346
// value - protected only if the request was verified with the current context -
// and releases the N2 connection. A registered UE keeps its context unchanged
// apart from the mobile reachable hint; any other context is removed.
func (h *Handler) rejectRegistrationForOverload(ctx context.Context, ue *amfctx.UEContext,
	regType nas.RegistrationType, verified bool) error {
	specRef, procedure := unservedTAISpecRef(regType)
	protected := verified && ue.SecurityCtx.Active && ue.SecureExchangeEstablished()
	backoff := h.overload.NextT3346()
	body := &nas.RegistrationReject{Cause5GMM: byte(nas.CauseCongestion), T3346: &backoff}
	send := h.sendNASPlain
	if protected {
		send = h.sendNASSecured
	}
	pdu, err := send(ue, nas.PDMobilityManagement, nas.MsgTypeRegistrationReject, body)
	if err != nil {
		return fmt.Errorf("nas: build congestion RegistrationReject: %w", err)
	}
	ue.Lock()
	keep := ue.State != amfctx.GMMDeregistered
	ue.Unlock()
	corrID := logging.CorrelationID(ctx)
	if corrID == "" {
		corrID = fmt.Sprintf("init-reg-%d", ue.RANUENGAPId)
	}

	metrics.ProcedureTotal.WithLabelValues("AMF", procedure, "REJECT").Inc()
	metrics.AMFOverloadRejectsTotal.WithLabelValues(procedure).Inc()
	h.logger.WarnContext(ctx, "congestion: sending REGISTRATION REJECT",
		"nf", "AMF", "procedure", procedure, "correlation_id", corrID,
		"interface", "N1", "direction", "OUT", "message_type", "RegistrationReject",
		"amf_ue_ngap_id", ue.AMFUENGAPId, "supi", ue.SUPI, "result", "REJECT",
		"cause", int(nas.CauseCongestion), "t3346_secs", int(backoff/time.Second),
		"protected", protected, "context_kept", keep, "spec_ref", "TS 24.501 §5.3.9, "+specRef)
	sendErr := h.sender.SendDownlinkNASTransport(ue, pdu)
	// Only an authenticated UE that was sent the value lengthens its own mobile
	// reachable time (TS 24.501 §5.3.7). Set before the release arms the timer.
	if sendErr == nil && keep && protected {
		ue.Lock()
		ue.OverloadBackoff = backoff
		ue.Unlock()
	}
	// The N2 connection is released also when the reject could not be sent.
	if keep {
		h.releaseN2(ue, ngapCausePresentNas, ngapCauseNasNormalRelease, false)
	} else {
		h.releaseAfterReject(ctx, ue, ngapCauseNasNormalRelease)
	}
	if sendErr != nil {
		return fmt.Errorf("nas: send RegistrationReject: %w", sendErr)
	}
	return nil
}
