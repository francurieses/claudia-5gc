package server

// Nsmf_PDUSession_SMContextStatusNotify, SMF as notifier: the SMF tells the AMF that it released an SM
// context without a ReleaseSMContext request. Ref: TS 29.502 §5.2.2.5.1, §6.1.5.2, §6.1.6.2.8;
// TS 23.502 §4.3.4.2, §4.3.2.2.1 step 18; docs/procedures/SMContextStatusNotify.md.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

const (
	smStatusNotifyProcedure = "SMContextStatusNotify"
	specSMStatusNotify      = "TS 29.502 §5.2.2.5.1"

	// smStatusNotifyMaxAttempts is the total number of POSTs for one notification. The TS defines no
	// retry policy (TS 29.500 §6.2.3); this is an implementation constant.
	smStatusNotifyMaxAttempts = 3
	// smStatusNotifyAttemptTimeout bounds one POST, redirects included. Implementation constant.
	smStatusNotifyAttemptTimeout = 3 * time.Second
	// smStatusNotifyBackoff is the wait before the second attempt; it doubles afterwards (2 s, 4 s), so
	// an AMF unavailable for about 6 s still gets the notification and the whole delivery ends within
	// about 15 s. Implementation constant.
	smStatusNotifyBackoff = 2 * time.Second
	// smStatusNotifyBodyLimit bounds the response body read and drained.
	smStatusNotifyBodyLimit = 64 << 10

	// resourceStatusReleased is ResourceStatus RELEASED (TS 29.502 §6.1.6.3.9).
	resourceStatusReleased = "RELEASED"
	// Cause values (TS 29.502 Table 6.1.6.3.8-1).
	causeRelDueToReactivation       = "REL_DUE_TO_REACTIVATION"
	causeRelDueToDuplicateSessionID = "REL_DUE_TO_DUPLICATE_SESSION_ID"
	// causeResourceContextNotFound is the 400 application error of a consumer that has no context
	// for a notification (TS 29.500 §6.2.3).
	causeResourceContextNotFound = "RESOURCE_CONTEXT_NOT_FOUND"

	// Log "trigger" values: why the SMF released the context on its own.
	notifyTriggerAMFReleaseFailed = "AMF_RELEASE_FAILED"
	notifyTriggerReleaseGuard     = "RELEASE_GUARD_EXPIRED"
	notifyTriggerDuplicateSession = "DUPLICATE_PDU_SESSION_ID"
	notifyTriggerSecondaryAuth    = "SECONDARY_AUTH_REJECTED"

	paramSMContextStatusURI = "/smContextStatusUri"

	notifyResultOK      = "OK"
	notifyResultReject  = "REJECT"
	notifyResultFailure = "FAILURE"
)

// smContextStatusNotification is SmContextStatusNotification (TS 29.502 §6.1.6.2.8).
type smContextStatusNotification struct {
	StatusInfo smContextStatusInfo `json:"statusInfo"`
}

// smContextStatusInfo is StatusInfo (TS 29.502 §6.1.6.2.29).
type smContextStatusInfo struct {
	ResourceStatus string `json:"resourceStatus"`
	Cause          string `json:"cause,omitempty"`
}

// smStatusNotice is one notification to deliver.
type smStatusNotice struct {
	uri     string
	ref     string
	supi    string
	psi     uint8
	cause   string // empty = attribute omitted
	trigger string
	corrID  string
}

// validateSMContextStatusURI checks a present smContextStatusUri: an absolute https URI with a host
// (project rule: SBI always uses mTLS). cause is the ProblemDetails cause of a rejection.
// Ref: TS 29.502 §6.1.6.2.2; docs/procedures/SMContextStatusNotify.md §6.1.
func validateSMContextStatusURI(raw any) (uri, cause string, err error) {
	s, ok := raw.(string)
	if !ok {
		return "", causeInvalidMsgFormat, errors.New("smf: smContextStatusUri is not a string")
	}
	u, perr := url.Parse(s)
	if perr != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", causeMandatoryIEIncorrect, errors.New("smf: smContextStatusUri is not an absolute https URI with a host")
	}
	return s, "", nil
}

// claimReleaseForAMF records that a ReleaseSMContext request found sess, so that request signals the
// release and no status notification is sent for it. The caller holds sessionMu.
func claimReleaseForAMF(sess *Session) {
	if sess != nil {
		sess.releaseRequested = true
	}
}

// notifySessionReleased notifies the release of sess. Call it only after releaseSessionLocal returned
// true: the context is then gone from the table, so no later ReleaseSMContext can claim it.
func (s *Server) notifySessionReleased(ref string, sess *Session, cause, trigger, corrID string) {
	if sess.SMContextStatusURI == "" {
		s.logNoStatusURI(ref, corrID)
		return
	}
	s.sessionMu.Lock()
	claimed := sess.releaseRequested
	s.sessionMu.Unlock()
	if claimed {
		s.logger.Debug("status notification not sent: ReleaseSMContext signals this release",
			"procedure", smStatusNotifyProcedure, "correlation_id", corrID, "smContextRef", ref,
			"spec_ref", specSMStatusNotify)
		return
	}
	s.startStatusNotify(smStatusNotice{
		uri: sess.SMContextStatusURI, ref: ref, supi: sess.SUPI, psi: sess.PDUSessionID,
		cause: cause, trigger: trigger, corrID: corrID,
	})
}

// logNoStatusURI records why a release is not notified. No metric: nothing was to be sent.
func (s *Server) logNoStatusURI(ref, corrID string) {
	s.logger.Debug("status notification not sent: no smContextStatusUri",
		"procedure", smStatusNotifyProcedure, "correlation_id", corrID, "smContextRef", ref,
		"spec_ref", specSMStatusNotify)
}

// startStatusNotify delivers n on a tracked goroutine, detached from any request context. It takes
// neither sessionMu nor an establishment lock.
func (s *Server) startStatusNotify(n smStatusNotice) {
	if n.uri == "" {
		return
	}
	ctx := logging.WithCorrelationID(s.statusNotifyCtx, n.corrID)
	s.statusNotifyMu.Lock()
	defer s.statusNotifyMu.Unlock()
	if s.statusNotifyClosed {
		s.finishStatusNotify(ctx, n, notifyResultFailure, 0, 0, time.Now(), errors.New("smf: shutting down, not sent"))
		return
	}
	s.statusNotifyWG.Add(1)
	go func() {
		defer s.statusNotifyWG.Done()
		s.deliverStatusNotify(ctx, n)
	}()
}

// deliverStatusNotify applies the retry matrix of docs/procedures/SMContextStatusNotify.md §6.3.
func (s *Server) deliverStatusNotify(ctx context.Context, n smStatusNotice) {
	start := time.Now()
	body, err := json.Marshal(smContextStatusNotification{StatusInfo: smContextStatusInfo{
		ResourceStatus: resourceStatusReleased, Cause: n.cause}})
	if err != nil {
		s.finishStatusNotify(ctx, n, notifyResultFailure, 0, 0, start,
			fmt.Errorf("smf: encode status notification: %w", err))
		return
	}
	backoff := s.statusNotifyBackoff
	uri := n.uri
	for attempt := 1; ; attempt++ {
		status, result, next, retry, err := s.postStatusNotify(ctx, uri, body)
		// After a 307/308 the remaining attempts go to the redirect target (TS 29.502 §5.2.2.5.1).
		uri = next
		if err == nil {
			s.finishStatusNotify(ctx, n, result, status, attempt, start, nil)
			return
		}
		retry = retry && attempt < s.statusNotifyMaxAttempts && ctx.Err() == nil
		logging.NewProcedureLogger(ctx, s.logger, smStatusNotifyProcedure).WarnContext(ctx,
			"SM context status notification attempt failed",
			"interface", "Nsmf", "direction", "OUT", "spec_ref", specSMStatusNotify,
			"supi", n.supi, "pdu_session_id", n.psi, "smContextRef", n.ref,
			"attempt", attempt, "http_status", status, "will_retry", retry, "error", err)
		if retry {
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				err = fmt.Errorf("smf: shutting down during retry backoff: %w", err)
			case <-timer.C:
				backoff *= 2
				continue
			}
		}
		s.finishStatusNotify(ctx, n, result, status, attempt, start, err)
		return
	}
}

// postStatusNotify does one POST. A nil error means delivered; otherwise result is the final result if
// no further attempt is made and retry tells whether one may be. next is the URI for a further attempt:
// the https URI that gave the last answer (the redirect target), else uri.
func (s *Server) postStatusNotify(ctx context.Context, uri string, body []byte) (status int, result, next string,
	retry bool, err error) {
	next = uri
	ctx, cancel := context.WithTimeout(ctx, s.statusNotifyAttemptTimeout)
	defer cancel()
	// A bytes.Reader body gives the request a GetBody, so a 307/308 replays it (TS 29.500 §6.10.9.1).
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return 0, notifyResultFailure, next, false, fmt.Errorf("smf: build status notification: %w", err)
	}
	req.Header.Set("Content-Type", mediaTypeJSON)
	req.Header.Set("X-Correlation-Id", logging.CorrelationID(ctx))
	// s.httpClient is the mTLS SBI client; New installed sbi.ApplyRedirectPolicy on it.
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, notifyResultFailure, next, !errors.Is(err, sbi.ErrTooManyRedirects),
			fmt.Errorf("smf: post status notification: %w", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, smStatusNotifyBodyLimit))
	closeErr := resp.Body.Close()
	status = resp.StatusCode
	if resp.Request != nil && resp.Request.URL.Scheme == "https" {
		next = resp.Request.URL.String()
	}
	if status >= 200 && status < 300 {
		// The status line already confirms delivery; a body or close error changes nothing.
		if berr := errors.Join(readErr, closeErr); berr != nil {
			s.logger.DebugContext(ctx, "status notification response body not drained",
				"procedure", smStatusNotifyProcedure, "error", berr, "spec_ref", specSMStatusNotify)
		}
		return status, notifyResultOK, next, false, nil
	}

	var pd struct {
		Cause string `json:"cause"`
	}
	var decodeErr error
	if len(raw) > 0 {
		decodeErr = json.Unmarshal(raw, &pd)
	}
	err = fmt.Errorf("smf: status notification answered %d cause %q", status, pd.Cause)
	if berr := errors.Join(readErr, closeErr, decodeErr); berr != nil {
		err = fmt.Errorf("%w: response body: %w", err, berr)
	}
	switch {
	case status == http.StatusNotFound,
		status == http.StatusBadRequest && pd.Cause == causeResourceContextNotFound:
		return status, notifyResultReject, next, false, err
	case status == http.StatusTooManyRequests, status >= 500:
		return status, notifyResultFailure, next, true, err
	}
	return status, notifyResultFailure, next, false, err
}

// finishStatusNotify writes the single result record and counts the notification once.
func (s *Server) finishStatusNotify(ctx context.Context, n smStatusNotice, result string, status, attempt int,
	start time.Time, err error) {
	metrics.ProcedureTotal.WithLabelValues("SMF", smStatusNotifyProcedure, result).Inc()
	attrs := []any{
		"interface", "Nsmf", "direction", "OUT", "spec_ref", specSMStatusNotify,
		"supi", n.supi, "pdu_session_id", n.psi, "smContextRef", n.ref,
		"resource_status", resourceStatusReleased, "trigger", n.trigger,
		"http_status", status, "attempt", attempt, "duration_ms", time.Since(start).Milliseconds(),
		"result", result,
	}
	if n.cause != "" {
		attrs = append(attrs, "cause", n.cause)
	}
	log := logging.NewProcedureLogger(ctx, s.logger, smStatusNotifyProcedure)
	switch result {
	case notifyResultFailure:
		log.WarnContext(ctx, "SM context status notification not delivered", append(attrs, "error", err)...)
	case notifyResultReject:
		log.InfoContext(ctx, "SM context status notification rejected by the consumer", append(attrs, "error", err)...)
	default:
		log.InfoContext(ctx, "SM context status notification delivered", attrs...)
	}
}

// WaitStatusNotifications blocks until no status notification is being delivered; used by tests.
func (s *Server) WaitStatusNotifications() { s.statusNotifyWG.Wait() }

// stopStatusNotify abandons the deliveries in flight and waits, at most until ctx ends, for their
// goroutines. No delivery starts afterwards.
func (s *Server) stopStatusNotify(ctx context.Context) {
	s.statusNotifyMu.Lock()
	s.statusNotifyClosed = true
	s.statusNotifyMu.Unlock()
	s.statusNotifyCancel()
	done := make(chan struct{})
	go func() { s.statusNotifyWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		s.logger.Warn("status notifications still running at the end of shutdown",
			"procedure", smStatusNotifyProcedure, "spec_ref", specSMStatusNotify)
	}
}
