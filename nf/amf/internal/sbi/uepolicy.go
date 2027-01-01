package sbi

// uepolicy.go - Namf_Communication for UE Policy Delivery: N1N2MessageTransfer
// of class UPDP, N1N2MessageSubscribe / UnSubscribe, N1MessageNotify and the
// N1N2 transfer failure notification. The container is relayed, never read.
//
// Ref: TS 29.518 §5.2.2.3; TS 23.502 §4.2.4.3; TS 29.525 §4.2.2;
// docs/procedures/UEPolicyDelivery.md §4, §7.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	sharedsbi "github.com/francurieses/claudia-5gc/shared/sbi"
)

// UEPolicyCallbackPath is the path, under the AMF apiRoot, of the notificationUri
// of a UE policy association; the SUPI is appended. Npcf_UEPolicyControl
// UpdateNotify is not served yet. Ref: TS 29.525 Table 5.6.2.3-1.
const UEPolicyCallbackPath = "/namf-callback/v1/ue-policy"

const (
	// procUEPolicy counts one terminal result per delivery: OK when sent to the
	// UE (NAS handler), FAILURE when accepted and not delivered, REJECT when the
	// transfer is refused. The other operations have their own labels.
	procUEPolicy            = "UEPolicyDelivery"
	procUEPolicySubscribe   = "UEPolicySubscribe"
	procUEPolicyUnsubscribe = "UEPolicyUnsubscribe"
	procUEPolicyNotify      = "UEPolicyNotify"

	// dummyMsgDataURI is the n1n2MsgDataUri of a transfer answered without a
	// Location header. Ref: TS 29.518 §6.1.6.2.30.
	dummyMsgDataURI = "http:"

	// n1ClassUPDP is the N1MessageClass of UE policy delivery.
	// Ref: TS 29.518 §6.1.6.3.5.
	n1ClassUPDP = "UPDP"

	mediaType5GNAS = "application/vnd.3gpp.5gnas"
	n1PartID       = "n1msg"

	// maxUEPolicyContainer is the largest payload container of a DL NAS
	// TRANSPORT (2-octet length, TS 24.501 §9.11.3.39).
	maxUEPolicyContainer = 0xFFFF
	// maxUPDPBody bounds the part of a transfer body read to find its class.
	maxUPDPBody = 4 << 20

	// registrationRetryAfter is the errInfo.retryAfter of a transfer rejected
	// because a registration is ongoing (implementation value).
	registrationRetryAfter = 2 * time.Second
	// uePolicyNotifyTimeout bounds one callback request (implementation value).
	uePolicyNotifyTimeout = 5 * time.Second
)

// UEPolicyDeliverer sends UE policy containers over N1 (implemented by the NAS
// handler).
type UEPolicyDeliverer interface {
	// DeliverUEPolicy calls onDrop if the container is not delivered.
	DeliverUEPolicy(ctx context.Context, ue *amfctx.UEContext, container []byte, onDrop func(cause string))
	DeliverStoredUEPolicy(ue *amfctx.UEContext)
	UEPolicyPagingGuard() time.Duration
}

// SetUEPolicyDeliverer wires the N1 delivery of UE policy containers.
func (s *Server) SetUEPolicyDeliverer(d UEPolicyDeliverer) { s.uePolicy = d }

// SetCallbackClient sets the mTLS client used for the N1MessageNotify and N1N2
// transfer failure notifications. Must be called before Start().
func (s *Server) SetCallbackClient(c *http.Client) { s.callbackClient = c }

// handleUPDPTransfer serves an N1N2MessageTransfer of class UPDP and reports
// true. For every other request it restores the body and reports false, so the
// existing handling is unchanged.
func (s *Server) handleUPDPTransfer(w http.ResponseWriter, r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	related := sharedsbi.IsRelated(ct)
	if !related && ct != "" && !isJSONMediaType(ct) {
		return false
	}
	buf, readErr := io.ReadAll(io.LimitReader(r.Body, maxUPDPBody))
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), r.Body))
	if readErr != nil {
		return false
	}
	root, parts := buf, []sharedsbi.RelatedPart(nil)
	if related {
		mt, params, err := mime.ParseMediaType(ct)
		if err != nil {
			return false
		}
		parts, err = sharedsbi.DecodeRelated(mime.FormatMediaType(mt, params), bytes.NewReader(buf))
		if err != nil || len(parts) == 0 {
			return false // answered 400 by the generic decoding
		}
		root, parts = parts[0].Body, parts[1:]
	}
	var req N1N2MessageTransferReqData
	decodeErr := json.Unmarshal(root, &req)
	if req.N1MessageContainer == nil || req.N1MessageContainer.N1MessageClass != n1ClassUPDP {
		return false
	}

	ueContextID := r.PathValue("ueContextId")
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	log := logging.NewProcedureLogger(ctx, s.logger, procUEPolicy).With(
		"nf", nfName, "interface", "Namf", "direction", "IN",
		"spec_ref", "TS 29.518 §5.2.2.3.1; TS 23.502 §4.2.4.3 step 1",
		"ue_context_id", ueContextID,
	)
	reject := func(status int, cause, detail string) bool {
		log.Warn("UPDP transfer rejected", "result", "REJECT", "cause", cause,
			"http_status", status, "detail", detail)
		s.problem(w, status, cause, detail)
		metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicy, "REJECT").Inc()
		return true
	}

	if decodeErr != nil {
		if s.rejectSupportedFeaturesType(ctx, w, decodeErr, "PCF", procUEPolicy) {
			return true
		}
		return reject(http.StatusBadRequest, CauseInvalidMsgFormat, "invalid JSON part")
	}
	sfAnswer, sfSet, sfOK := s.negotiateRequest(ctx, w, "PCF", req.SupportedFeatures, procUEPolicy)
	if !sfOK {
		return true
	}
	var container []byte
	for _, p := range parts {
		if p.ContentID != "" && p.ContentID == req.N1MessageContainer.N1MessageContent.ContentID {
			container = p.Body
			break
		}
	}
	if len(container) == 0 {
		return reject(http.StatusBadRequest, CauseMandatoryIEMissing, "no binary N1 part for the contentId")
	}
	if len(container) > maxUEPolicyContainer {
		return reject(http.StatusBadRequest, CauseMandatoryIEIncorrect, "UE policy container too large")
	}

	// UE state, in the order of TS 29.518 §5.2.2.3.1.2.
	ue, found := s.lookupUE(ueContextID)
	if !found {
		return reject(http.StatusNotFound, "CONTEXT_NOT_FOUND", "no UE context for the given identifier")
	}
	// Read before the 5GMM state: a registration completing in between must not
	// look like an unregistered UE.
	ongoing := ue.RegistrationOngoing()
	ue.Lock()
	state, connected, supi := ue.State, ue.CMState == amfctx.CMConnected, ue.SUPI
	ue.Unlock()
	log = log.With("supi", supi)
	s.logNegotiated(ctx, "PCF", req.SupportedFeatures, sfSet, "supi", supi, "ue_context_id", ueContextID)

	transferError := func(status int, cause string, retryAfter time.Duration) bool {
		rsp := N1N2MessageTransferError{Error: ProblemDetails{
			Status: status, Cause: cause, Title: http.StatusText(status),
		}}
		if retryAfter > 0 {
			rsp.ErrInfo = &N1N2MsgTxfrErrDetail{RetryAfter: int(math.Ceil(retryAfter.Seconds()))}
		}
		writeJSON(w, status, rsp)
		log.Warn("UPDP transfer not accepted", "result", "REJECT", "cause", cause, "http_status", status)
		metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicy, "REJECT").Inc()
		return true
	}
	accept := func(status int, cause string) {
		writeJSON(w, status, N1N2MessageTransferRspData{Cause: cause, SupportedFeatures: sfAnswer})
		log.Info("UPDP transfer accepted", "result", "OK", "cause", cause,
			"policy_container_bytes", len(container))
	}

	if ongoing {
		return transferError(http.StatusConflict, CauseRegistrationOngoing, registrationRetryAfter)
	}
	if state == amfctx.GMMDeregistered || state == amfctx.GMMDeregisteredInitiated || s.uePolicy == nil {
		return transferError(http.StatusGatewayTimeout, CauseUENotReachable, 0)
	}
	failureURI := req.N1n2FailureTxfNotifURI
	corr := logging.CorrelationID(ctx)
	if connected {
		s.uePolicy.DeliverUEPolicy(ctx, ue, container, func(cause string) {
			s.notifyTransferFailure(ue, corr, failureURI, dummyMsgDataURI, cause)
		})
		accept(http.StatusOK, CauseN1N2TransferInitiated)
		return true
	}

	guard := s.uePolicy.UEPolicyPagingGuard()
	if ue.HasStoredUEPolicy() {
		return transferError(http.StatusConflict, CauseHigherPriorityOngoing, guard)
	}
	if s.pager == nil {
		return transferError(http.StatusGatewayTimeout, CauseUENotReachable, 0)
	}
	// Location is mandatory in the 202 and is what the failure notification
	// refers to, under both release profiles.
	// Ref: TS 29.518 Table 6.1.3.5.3.1-3, §6.1.6.2.30
	location := n1n2MessageLocation(r, ueContextID)
	stored := &amfctx.StoredUEPolicy{Container: container, OnDrop: func(cause string) {
		s.notifyTransferFailure(ue, corr, failureURI, location, cause)
	}}
	if !ue.StoreUEPolicy(stored, guard) {
		return transferError(http.StatusConflict, CauseHigherPriorityOngoing, guard)
	}
	if err := s.pager.SendPaging(ue); err != nil {
		ue.TakeStoredUEPolicy() // answered 504: no notification
		log.Warn("paging trigger failed", "error", err)
		return transferError(http.StatusGatewayTimeout, CauseUENotReachable, 0)
	}
	w.Header().Set("Location", location)
	accept(http.StatusAccepted, CauseAttemptingToReachUE)
	s.uePolicy.DeliverStoredUEPolicy(ue) // no-op unless the UE returned meanwhile
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", mediaTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// handleN1N2Subscribe serves Namf_Communication_N1N2MessageSubscribe.
// Ref: TS 29.518 §5.2.2.3.3.
func (s *Server) handleN1N2Subscribe(w http.ResponseWriter, r *http.Request) {
	ueContextID := r.PathValue("ueContextId")
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	log := logging.NewProcedureLogger(ctx, s.logger, procUEPolicy).With(
		"nf", nfName, "interface", "Namf", "direction", "IN",
		"spec_ref", "TS 29.518 §5.2.2.3.3", "ue_context_id", ueContextID,
	)
	reject := func(status int, cause, detail string) {
		log.Warn("N1N2MessageSubscribe rejected", "result", "REJECT", "cause", cause, "detail", detail)
		s.problem(w, status, cause, detail)
		metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicySubscribe, "REJECT").Inc()
	}
	ue, found := s.lookupUE(ueContextID)
	if !found {
		reject(http.StatusNotFound, "CONTEXT_NOT_FOUND", "no UE context for the given identifier")
		return
	}
	var req UeN1N2InfoSubscriptionCreateData
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		reject(http.StatusBadRequest, CauseInvalidMsgFormat, "invalid JSON body")
		return
	}
	u, err := url.Parse(req.N1NotifyCallbackURI)
	if req.N1MessageClass == "" || err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		reject(http.StatusBadRequest, CauseMandatoryIEMissing, "n1MessageClass and an absolute n1NotifyCallbackUri are required")
		return
	}
	sub := amfctx.N1Subscription{ID: uuid.NewString(), Class: req.N1MessageClass, CallbackURI: req.N1NotifyCallbackURI}
	if !ue.AddN1Subscription(sub) {
		reject(http.StatusNotFound, "CONTEXT_NOT_FOUND", "UE context removed")
		return
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	w.Header().Set("Location", fmt.Sprintf("%s://%s/namf-comm/v1/ue-contexts/%s/n1-n2-messages/subscriptions/%s",
		scheme, r.Host, url.PathEscape(ueContextID), sub.ID))
	writeJSON(w, http.StatusCreated, UeN1N2InfoSubscriptionCreatedData{N1n2NotifySubscriptionID: sub.ID})
	log.Info("N1 message subscription created", "n1_message_class", sub.Class,
		"subscription_id", sub.ID, "result", "OK")
	metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicySubscribe, "OK").Inc()
}

// handleN1N2Unsubscribe serves Namf_Communication_N1N2MessageUnSubscribe.
// Ref: TS 29.518 §5.2.2.3.4.
func (s *Server) handleN1N2Unsubscribe(w http.ResponseWriter, r *http.Request) {
	ueContextID, id := r.PathValue("ueContextId"), r.PathValue("subscriptionId")
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	log := logging.NewProcedureLogger(ctx, s.logger, procUEPolicy).With(
		"nf", nfName, "interface", "Namf", "direction", "IN",
		"spec_ref", "TS 29.518 §5.2.2.3.4", "ue_context_id", ueContextID, "subscription_id", id,
	)
	cause := "CONTEXT_NOT_FOUND"
	if ue, found := s.lookupUE(ueContextID); found {
		if ue.RemoveN1Subscription(id) {
			w.WriteHeader(http.StatusNoContent)
			log.Info("N1 message subscription removed", "result", "OK")
			metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicyUnsubscribe, "OK").Inc()
			return
		}
		cause = "SUBSCRIPTION_NOT_FOUND"
	}
	log.Info("N1N2MessageUnSubscribe: not found", "result", "REJECT", "cause", cause)
	s.problem(w, http.StatusNotFound, cause, "no such subscription")
	metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicyUnsubscribe, "REJECT").Inc()
}

// NotifyUEPolicy queues the N1MessageNotify of an uplink UE policy container to
// the UPDP subscriber of ue. It returns false when there is none. It never
// blocks: notifications of one UE are sent in order on their own queue.
// Ref: TS 29.518 §5.2.2.3.5.4; TS 23.502 §4.2.4.3 step 5.
func (s *Server) NotifyUEPolicy(ctx context.Context, ue *amfctx.UEContext, container []byte) bool {
	sub, ok := ue.N1SubscriptionFor(n1ClassUPDP)
	if !ok {
		return false
	}
	data := append([]byte(nil), container...)
	corr := logging.CorrelationID(ctx)
	supi := ue.SUPI
	s.enqueueNotify(ue, corr, "N1MessageNotify", func() {
		root, err := json.Marshal(N1MessageNotification{
			N1NotifySubscriptionID: sub.ID,
			N1MessageContainer: N1MessageContainer{
				N1MessageClass:   n1ClassUPDP,
				N1MessageContent: RefToBinaryData{ContentID: n1PartID},
			},
		})
		var ct string
		var body []byte
		if err == nil {
			ct, body, err = sharedsbi.EncodeRelated("", []sharedsbi.RelatedPart{
				{ContentType: mediaTypeJSON, Body: root},
				{ContentType: mediaType5GNAS, ContentID: n1PartID, Body: data},
			})
		}
		if err == nil {
			err = s.postCallback(corr, sub.CallbackURI, ct, body)
		}
		s.logCallback(corr, supi, "N1MessageNotify", "TS 29.518 §5.2.2.3.5.4", "", err)
	})
	return true
}

// enqueueNotify queues f on the notification queue of ue, dropping it with a
// WARN when the queue is full.
func (s *Server) enqueueNotify(ue *amfctx.UEContext, corr, operation string, f func()) {
	if ue.EnqueueNotify(f) {
		return
	}
	s.logger.Warn("notification queue of the UE full - notification dropped",
		"nf", nfName, "procedure", procUEPolicy, "correlation_id", corr,
		"amf_ue_ngap_id", ue.AMFUENGAPId, "interface", "Namf", "direction", "OUT",
		"operation", operation, "result", "FAILURE", "spec_ref", "TS 29.518 §5.2.2.3")
	metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicyNotify, "FAILURE").Inc()
}

// notifyTransferFailure sends one N1N2 Transfer Failure Notification for an
// accepted container that will not be delivered.
// Ref: TS 29.518 §5.2.2.3.2, §6.1.6.2.30.
func (s *Server) notifyTransferFailure(ue *amfctx.UEContext, corr, failureURI, location, cause string) {
	supi := ue.SUPI
	metrics.ProcedureTotal.WithLabelValues(nfName, procUEPolicy, "FAILURE").Inc()
	if failureURI == "" {
		s.logger.Warn("UE policy container dropped - no failure URI",
			"nf", nfName, "procedure", procUEPolicy, "supi", supi, "result", "FAILURE",
			"cause", cause, "interface", "Namf", "direction", "OUT", "spec_ref", "TS 29.518 §5.2.2.3.2")
		return
	}
	s.enqueueNotify(ue, corr, "N1N2TransferFailureNotification", func() {
		body, err := json.Marshal(N1N2MsgTxfrFailureNotification{Cause: cause, N1n2MsgDataURI: location})
		if err == nil {
			err = s.postCallback(corr, failureURI, mediaTypeJSON, body)
		}
		s.logCallback(corr, supi, "N1N2TransferFailureNotification", "TS 29.518 §5.2.2.3.2", cause, err)
	})
}

func (s *Server) postCallback(corr, uri, contentType string, body []byte) error {
	if s.callbackClient == nil {
		return errors.New("amf: sbi: notify: no callback client")
	}
	ctx, cancel := context.WithTimeout(s.notifyCtx, uePolicyNotifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("amf: sbi: notify: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	if corr != "" {
		req.Header.Set("X-Correlation-Id", corr)
	}
	resp, err := s.callbackClient.Do(req)
	if err != nil {
		return fmt.Errorf("amf: sbi: notify: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("amf: sbi: notify: status %d", resp.StatusCode)
	}
	return nil
}

func (s *Server) logCallback(corr, supi, operation, specRef, cause string, err error) {
	log := s.logger.With("nf", nfName, "procedure", procUEPolicy, "correlation_id", corr,
		"supi", supi, "interface", "Namf", "direction", "OUT", "operation", operation, "spec_ref", specRef)
	if cause != "" {
		log = log.With("cause", cause)
	}
	if err != nil {
		log.Warn("notification to the UE policy consumer failed", "result", "FAILURE", "error", err)
		return
	}
	log.Info("notification sent to the UE policy consumer", "result", "OK")
}
