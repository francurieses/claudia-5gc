package mgmt

// push_policies.go - POST /amf/v1/ue-contexts/{supi}/push-policies: the operator
// asks for the UE policy to be delivered again.
// Ref: TS 23.502 §4.2.4.3, §4.16.11; TS 29.525 §4.2.2.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// PushPoliciesHandler creates a new UE policy association. A container in the
// 201 is sent with send; without one the PCF pushes it itself. Answers 204, or
// 409 when the UE is CM-IDLE. pcf nil = 503 with unavailable.
func PushPoliciesHandler(
	ues func(supi string) (*amfctx.UEContext, bool),
	pcf procedures.PCFClient,
	send func(ctx context.Context, ue *amfctx.UEContext, container []byte) error,
	plmn, unavailable string,
	logger *slog.Logger,
) http.Handler {
	const idle = "UE is CM-IDLE — policy delivery deferred"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		supi := r.PathValue("supi")
		if supi == "" {
			http.Error(w, "supi required", http.StatusBadRequest)
			return
		}
		if pcf == nil {
			http.Error(w, unavailable, http.StatusServiceUnavailable)
			return
		}
		ue, found := ues(supi)
		if !found {
			http.Error(w, "UE not found", http.StatusNotFound)
			return
		}
		container, polAssoID, err := procedures.RefreshUEPolicy(r.Context(), ue, pcf, plmn)
		if err == nil && len(container) > 0 {
			err = send(r.Context(), ue, container)
			// A cancelled request leaves the send queued: no result yet.
			if err != nil && r.Context().Err() == nil {
				metrics.ProcedureTotal.WithLabelValues("AMF", "UEPolicyDelivery", "FAILURE").Inc()
			}
		}
		fail := func(status int, msg string) {
			logger.Warn("UE policy delivery (push-policies) failed",
				"nf", "AMF", "procedure", "UEPolicyDelivery", "supi", supi,
				"interface", "N15", "direction", "OUT", "http_status", status,
				"result", "FAILURE", "error", err, "spec_ref", "TS 23.502 §4.2.4.3")
			http.Error(w, msg, status)
		}
		switch {
		case errors.Is(err, procedures.ErrNotConnected):
			fail(http.StatusConflict, idle)
		case errors.Is(err, procedures.ErrUEGone):
			fail(http.StatusConflict, err.Error())
		case err != nil:
			fail(http.StatusInternalServerError, err.Error())
		default:
			logger.Info("UE policy delivery (push-policies) triggered",
				"supi", supi, "pol_asso_id", polAssoID,
				"procedure", "UEPolicyDelivery", "interface", "N15", "direction", "OUT",
				"result", "OK", "spec_ref", "TS 23.502 §4.2.4.3")
			w.WriteHeader(http.StatusNoContent)
		}
	})
}
