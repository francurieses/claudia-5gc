package sbi

// callbacks.go - consumer-side callback endpoints the AMF hands to the UDM:
// the Nudm_UECM DeregistrationNotification (deregCallbackUri of the
// Amf3GppAccessRegistration) and the Nudm_SDM ModificationNotification
// (callbackReference of the SdmSubscription). AUD-registration-17.
//
// Both validate the body, log with the canonical fields and answer 204. The
// DeregistrationNotification resolves the UE by the SUPI path suffix of the
// deregCallbackUri and hands it to the AMF deregistration handler (404 if unknown; explicit NW-initiated or implicit per deregReason and CM state, TS 23.502 §4.2.2.3.3).

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

const (
	// UDMDeregCallbackPath receives Nudm_UECM DeregistrationNotification.
	// Ref: TS 29.503 §5.3.2.3 (DeregistrationNotification; URI from §5.3.2.2 deregCallbackUri), §6.2.5.2 (DeregistrationData).
	UDMDeregCallbackPath = "/namf-callback/v1/udm-uecm/dereg-notify"
	// UDMSDMCallbackPath receives Nudm_SDM ModificationNotification.
	// Ref: TS 29.503 §5.2.2.5 (ModificationNotification; URI from §5.2.2.3 callbackReference), §6.1.6.2.21.
	UDMSDMCallbackPath = "/namf-callback/v1/udm-sdm/modification-notify"
	// SMContextStatusCallbackPath receives the Nsmf_PDUSession
	// smContextStatusNotification; the AMF sends it as smContextStatusUri with
	// /{supi}/{pduSessionId}/{notifyId} appended. Ref: TS 29.502 §6.1.5.2.
	SMContextStatusCallbackPath = "/namf-callback/v1/sm-context-status"
)

// maxCallbackBodyBytes bounds a callback request body (own bound, not a spec value).
const maxCallbackBodyBytes = 1 << 20

// handleUDMDeregNotify serves the DeregistrationNotification. deregReason is
// mandatory (DeregistrationData, TS 29.503 Table 6.2.6.2.5-1).
func (s *Server) handleUDMDeregNotify(w http.ResponseWriter, r *http.Request) {
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	log := logging.NewProcedureLogger(ctx, s.logger, "UDMDeregistrationNotification").With(
		"nf", "AMF", "interface", "Nudm", "direction", "IN",
		"spec_ref", "TS 29.503 §5.3.2.3, §6.2.6.2.5")
	var body struct {
		DeregReason string `json:"deregReason"`
		AccessType  string `json:"accessType"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes)).Decode(&body); err != nil || body.DeregReason == "" {
		log.Warn("UDM deregistration notification rejected: invalid body",
			"result", "REJECT", "cause", "MANDATORY_IE_MISSING", "error", errString(err))
		s.problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "deregReason is mandatory")
		return
	}
	supi := r.PathValue("supi")
	ue, ok := s.mgr.GetBySUPI(supi)
	if !ok {
		log.Warn("UDM deregistration notification: UE unknown",
			"result", "REJECT", "cause", "CONTEXT_NOT_FOUND", "supi", supi, "dereg_reason", body.DeregReason)
		s.problem(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no UE context for the SUPI")
		return
	}
	if s.onUDMDereg == nil {
		log.Error("UDM deregistration notification: no local deregistration handler wired",
			"result", "FAILURE", "cause", "NOT_WIRED", "supi", supi)
		s.problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "deregistration not available")
		return
	}
	if err := s.onUDMDereg(r.Context(), ue, body.DeregReason, body.AccessType); err != nil {
		log.Error("UDM deregistration notification: local deregistration failed",
			"result", "FAILURE", "cause", "DEREGISTRATION_FAILED", "supi", supi, "error", err.Error())
		s.problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "local deregistration failed")
		return
	}
	log.Info("UDM deregistration notification: deregistration handed to the AMF",
		"result", "OK", "supi", supi, "dereg_reason", body.DeregReason, "access_type", body.AccessType)
	w.WriteHeader(http.StatusNoContent)
}

// handleUDMSDMNotify serves the SDM ModificationNotification: notifyItems
// (rel19 shape) or resourceChanges (frozen rel17 shape) must be present.
func (s *Server) handleUDMSDMNotify(w http.ResponseWriter, r *http.Request) {
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	log := logging.NewProcedureLogger(ctx, s.logger, "UDMSDMNotification").With(
		"nf", "AMF", "interface", "Nudm", "direction", "IN",
		"spec_ref", "TS 29.503 §5.2.2.5, §6.1.6.2.21")
	// rel19 validates, correlates and applies the notification; rel17 / no
	// profile keep the legacy log-and-204 below byte for byte.
	if s.specLiteral() {
		s.handleUDMSDMNotifyRel19(ctx, w, r)
		return
	}
	var body struct {
		NotifyItems     []json.RawMessage `json:"notifyItems"`
		ResourceChanges []json.RawMessage `json:"resourceChanges"`
		SubscriptionID  string            `json:"subscriptionId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes)).Decode(&body); err != nil ||
		len(body.NotifyItems)+len(body.ResourceChanges) == 0 {
		log.Warn("UDM SDM notification rejected: invalid body",
			"result", "REJECT", "cause", "MANDATORY_IE_MISSING", "error", errString(err))
		s.problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "notifyItems is mandatory")
		return
	}
	log.Info("UDM SDM modification notification received",
		"result", "OK", "subscription_id", body.SubscriptionID,
		"items", len(body.NotifyItems)+len(body.ResourceChanges))
	w.WriteHeader(http.StatusNoContent)
}

// handleSMContextStatusNotify serves the SM context status notification: body
// size (413, TS 29.500 §5.2.7.2), media type (415) and validation (400), then lookup of UE, PSI and notifyId (404
// SUBSCRIPTION_NOT_FOUND), else 204. It does not use the per-UE serial queue.
// Ref: TS 29.502 §5.2.2.5.1, §6.1.6.2.8; TS 29.500 §6.2.3.
func (s *Server) handleSMContextStatusNotify(w http.ResponseWriter, r *http.Request) {
	const procedure = "SMContextStatusNotify"
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	supi := r.PathValue("supi")
	log := logging.NewProcedureLogger(ctx, s.logger, procedure).With(
		"nf", "AMF", "interface", "Nsmf", "direction", "IN",
		"spec_ref", "TS 29.502 §5.2.2.5.1", "supi", supi,
		"pdu_session_id", r.PathValue("pduSessionId"))
	result := "REJECT"
	defer func() { metrics.ProcedureTotal.WithLabelValues("AMF", procedure, result).Inc() }()
	reject := func(status int, cause, detail string) {
		log.Warn("SM context status notification rejected",
			"result", result, "cause", cause, "http_status", status, "detail", detail)
		s.problem(w, status, cause, detail)
	}

	var body struct {
		StatusInfo *struct {
			ResourceStatus string `json:"resourceStatus"`
			Cause          string `json:"cause"`
		} `json:"statusInfo"`
	}
	mt, _, mtErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	isJSON := mtErr == nil && mt == "application/json"
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		// MAX_JSON_SIZE_EXCEEDED describes a JSON payload only.
		cause := ""
		if isJSON {
			cause = "MAX_JSON_SIZE_EXCEEDED"
		}
		reject(http.StatusRequestEntityTooLarge, cause, "SmContextStatusNotification too large")
		return
	case err == nil && len(raw) > 0 && !isJSON:
		reject(http.StatusUnsupportedMediaType, "", "application/json expected")
		return
	case err == nil:
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		reject(http.StatusBadRequest, "INVALID_MSG_FORMAT", err.Error())
		return
	}
	if body.StatusInfo == nil || body.StatusInfo.ResourceStatus == "" {
		reject(http.StatusBadRequest, "MANDATORY_IE_MISSING", "statusInfo.resourceStatus is mandatory")
		return
	}
	log = log.With("resource_status", body.StatusInfo.ResourceStatus)
	const notFound = "SUBSCRIPTION_NOT_FOUND"
	psi, perr := strconv.ParseUint(r.PathValue("pduSessionId"), 10, 8)
	ue, ok := s.mgr.GetBySUPI(supi)
	if !ok || perr != nil {
		reject(http.StatusNotFound, notFound, "no such subscription")
		return
	}
	if s.onSMContextStatus == nil {
		result = "FAILURE"
		log.Error("SM context status notification: no handler wired",
			"result", result, "cause", "NOT_WIRED", "http_status", http.StatusInternalServerError)
		s.problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "notification handling not available")
		return
	}
	if !s.onSMContextStatus(ctx, ue, uint8(psi), r.PathValue("notifyId"), body.StatusInfo.ResourceStatus) {
		reject(http.StatusNotFound, notFound, "no such subscription")
		return
	}
	result = "OK"
	log.Info("SM context status notification processed",
		"result", result, "cause", body.StatusInfo.Cause, "http_status", http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}

// errString renders a possibly-nil error for logging (nil = missing-field reject).
func errString(err error) string {
	if err == nil {
		return "mandatory attribute missing"
	}
	return err.Error()
}
