// ue_policy_callback.go serves the PCF callback URIs of the UE policy delivery:
// N1MessageNotify (answer of the UE) and the N1N2 transfer failure
// notification of the AMF. Ref: TS 29.518 §5.2.2.3.2, §5.2.2.3.5.4;
// TS 24.501 §D.2.1.3, §D.2.1.4.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/policy"
	"github.com/francurieses/claudia-5gc/shared/sbi"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
)

// Callback routes of the PCF; {supi} identifies the UE and {polAssoId} of the
// failure notification the delivery it refers to.
const (
	uePolicyCallbackRoot = "/npcf-callback/v1/ue-policy/"
	pathN1MessageNotify  = "/n1-message"
	pathTransferFailure  = "/transfer-failure"
)

// uePolicyCallbackURIs returns the absolute callback URIs of an association.
// The failure URI names it, so that a late notification for a replaced one has
// no effect (the dummy n1n2MsgDataUri identifies nothing).
func uePolicyCallbackURIs(apiRoot, supi, polAssoID string) (n1, failure string) {
	base := apiRoot + uePolicyCallbackRoot + url.PathEscape(supi)
	return base + pathN1MessageNotify, base + pathTransferFailure + "/" + url.PathEscape(polAssoID)
}

// isDummyURI reports the URI without authority and path ("http:") the AMF sends
// when the transfer had no Location (200). Ref: TS 29.518 §6.1.6.2.30.
func isDummyURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && u.Host == "" && u.Path == "" && u.Opaque == ""
}

// n1MessageNotification is the JSON part of N1MessageNotify.
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/N1MessageNotification
type n1MessageNotification struct {
	N1NotifySubscriptionID string             `json:"n1NotifySubscriptionId,omitempty"`
	N1MessageContainer     n1MessageContainer `json:"n1MessageContainer"`
}

// n1n2TransferFailureNotification reports an undelivered N1 message.
//
// oapi: TS29518_Namf_Communication.yaml#/components/schemas/N1N2MsgTxfrFailureNotification
type n1n2TransferFailureNotification struct {
	Cause          string `json:"cause"`
	N1N2MsgDataURI string `json:"n1n2MsgDataUri"`
	RetryAfter     uint32 `json:"retryAfter,omitempty"`
}

// parseN1Notify returns the message class and the N1 binary part.
func parseN1Notify(contentType string, body io.Reader) (class string, nas []byte, err error) {
	parts, err := sbi.DecodeRelated(contentType, body)
	if err != nil {
		return "", nil, fmt.Errorf("pcf: n1 message notify: %w", err)
	}
	if len(parts) == 0 {
		return "", nil, errors.New("pcf: n1 message notify: empty body")
	}
	var n n1MessageNotification
	if err := json.Unmarshal(parts[0].Body, &n); err != nil {
		return "", nil, fmt.Errorf("pcf: n1 message notify: JSON part: %w", err)
	}
	for _, p := range parts[1:] {
		if p.ContentID == n.N1MessageContainer.N1MessageContent.ContentID {
			return n.N1MessageContainer.N1MessageClass, p.Body, nil
		}
	}
	return "", nil, errors.New("pcf: n1 message notify: binary part missing")
}

// handleN1MessageNotify handles the uplink UE policy delivery service message.
// A well-formed notification is always answered 204.
func (s *Server) handleN1MessageNotify(w http.ResponseWriter, r *http.Request) {
	supi, corrID := r.PathValue("supi"), r.Header.Get("X-Correlation-Id")
	e := s.uePolicy
	r.Body = http.MaxBytesReader(w, r.Body, features.MaxRequestBodyBytes)
	class, nas, err := parseN1Notify(r.Header.Get("Content-Type"), r.Body)
	if err != nil {
		e.log(supi, corrID, 0, dirIn, specUEPolicyResult).Warn("N1MessageNotify rejected",
			"error", err, "result", "REJECT", "cause", "INVALID_MSG_FORMAT")
		problem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", err.Error())
		return
	}
	if class == n1ClassUPDP {
		e.uplink(supi, corrID, nas)
	} else {
		e.log(supi, corrID, 0, dirIn, specUEPolicyResult).Warn("N1MessageNotify of another class ignored",
			"n1_message_class", class, "result", "REJECT", "cause", "UNEXPECTED_N1_CLASS")
	}
	w.WriteHeader(http.StatusNoContent)
}

// uplink applies the answer of the UE to the delivery with the same PTI. An
// unknown or reserved PTI, an unknown type and a short or malformed message are
// ignored. Ref: TS 24.501 §D.8.
func (e *uePolicyEngine) uplink(supi, corrID string, nas []byte) {
	var pti, msgType byte
	if len(nas) >= 2 {
		pti, msgType = nas[0], nas[1]
	}
	ignore := func(cause string) {
		e.log(supi, corrID, pti, dirIn, specUEPolicyResult).Warn("UE policy message ignored",
			"message_type", int(msgType), "length", len(nas), "result", "REJECT", "cause", cause)
	}
	var rejected []policy.UEPolicyResult
	var state, cause string
	switch msgType {
	case policy.MsgManageUEPolicyComplete:
		state = UEPolicyDelivered
	case policy.MsgManageUEPolicyCommandReject:
		var err error
		if rejected, err = policy.DecodeUEPolicyCommandReject(nas); err != nil {
			ignore("MALFORMED_COMMAND_REJECT")
			return
		}
		state, cause = UEPolicyRejected, "UE_POLICY_COMMAND_REJECT"
	default:
		ignore("UNKNOWN_MESSAGE")
		return
	}

	e.mu.Lock()
	ue := e.ues[supi]
	if ue == nil || !ue.current.active() || ue.current.pti() != pti {
		e.mu.Unlock()
		ignore("PTI_NOT_IN_USE")
		return
	}
	logDone := e.finishLocked(ue, ue.current, state, cause, specUEPolicyResult)
	e.mu.Unlock()

	// Instructions not listed count as executed (TS 24.501 §D.2.1.4).
	for _, res := range rejected {
		e.log(supi, corrID, pti, dirIn, specUEPolicyResult).Warn("UE policy instruction rejected",
			"upsi", fmt.Sprintf("%s-%d", res.PLMN, res.UPSC),
			"instruction_order", int(res.InstructionOrder), "upd_cause", int(res.Cause),
			"result", "REJECT", "cause", cause)
	}
	logDone()
}

// handleTransferFailure handles the N1N2 Transfer Failure Notification: it
// stops the delivery named by the URI when n1n2MsgDataUri is the Location of one
// of its 202 answers or the dummy URI of a 200. Always 204 for a well-formed
// body. Ref: TS 29.518 §5.2.2.3.2; TS 29.525 §4.2.2.2.1.0.
func (s *Server) handleTransferFailure(w http.ResponseWriter, r *http.Request) {
	supi, corrID := r.PathValue("supi"), r.Header.Get("X-Correlation-Id")
	polAssoID := r.PathValue("polAssoId")
	e := s.uePolicy
	var n n1n2TransferFailureNotification
	if _, err := decodeBody(w, r, &n); err != nil || n.N1N2MsgDataURI == "" {
		e.log(supi, corrID, 0, dirIn, specUEPolicyFailure).Warn("transfer failure notification rejected",
			"error", err, "result", "REJECT", "cause", "MANDATORY_IE_MISSING")
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "cause and n1n2MsgDataUri are required")
		return
	}
	logDone := func() {}
	matched, held := false, false
	e.mu.Lock()
	if ue := e.ues[supi]; ue != nil && ue.current.active() && ue.current.polAssoID == polAssoID {
		switch d := ue.current; {
		case d.dataURIs[n.N1N2MsgDataURI] || isDummyURI(n.N1N2MsgDataURI):
			matched = true
			logDone = e.finishLocked(ue, d, UEPolicyUndelivered, n.Cause, specUEPolicyFailure)
		case d.phase == phaseSending: // may overtake the 202
			held = true
			d.earlyFailures[n.N1N2MsgDataURI] = n.Cause
		}
		if matched || held {
			ue.throttle(time.Duration(n.RetryAfter) * time.Second)
		}
	}
	e.mu.Unlock()
	l := e.log(supi, corrID, 0, dirIn, specUEPolicyFailure).With("pol_asso_id", polAssoID, "failure_cause", n.Cause)
	switch {
	case matched:
		l.Info("transfer failure notification received", "result", "OK")
	case held:
		l.Info("transfer failure notification held until the transfer is answered")
	default:
		l.Warn("transfer failure notification matches no delivery",
			"result", "FAILURE", "cause", "NO_MATCHING_DELIVERY")
	}
	logDone()
	w.WriteHeader(http.StatusNoContent)
}
