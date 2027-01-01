package server

// Nsmf_PDUSession_ReleaseSMContext, SMF as producer: the "release" custom operation and the deprecated
// DELETE alias. Ref: TS 29.502 §5.2.2.4, §6.1.3.3.4.3; docs/procedures/PduSessionRelease.md §4, §5.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

const (
	specReleaseSMContext = "TS 29.502 §5.2.2.4"
	releaseProcedure     = "PduSessionRelease"
	releaseRoutePOST     = "POST release"
	releaseRouteDELETE   = "DELETE (deprecated)"
	// maxReleaseBody bounds a ReleaseSMContext request body (implementation guard, as for N16 bodies).
	maxReleaseBody = maxHRRequestBody
	// causeMaxJSONSize is the 413 application error for an oversized JSON payload
	// (TS 29.500 Table 5.2.7.2-1).
	causeMaxJSONSize = "MAX_JSON_SIZE_EXCEEDED"
)

// errReleaseMediaType marks a body with another or no media type (415).
var errReleaseMediaType = errors.New("smf: unsupported media type")

// smContextReleaseData is SmContextReleaseData (TS 29.502 §6.1.6.2.6). Every attribute is optional and
// typed so that a wrong JSON type is a malformed body; only cause, vsmfReleaseOnly and the N2 reference
// are used.
type smContextReleaseData struct {
	Cause           *string                     `json:"cause"`
	NgApCause       *map[string]json.RawMessage `json:"ngApCause"`
	FiveGMmCause    *int                        `json:"5gMmCauseValue"`
	UELocation      *map[string]json.RawMessage `json:"ueLocation"`
	UETimeZone      *string                     `json:"ueTimeZone"`
	AddUELocation   *map[string]json.RawMessage `json:"addUeLocation"`
	VsmfReleaseOnly *bool                       `json:"vsmfReleaseOnly"`
	IsmfReleaseOnly *bool                       `json:"ismfReleaseOnly"`
	N2SmInfo        *map[string]json.RawMessage `json:"n2SmInfo"`
	N2SmInfoType    *string                     `json:"n2SmInfoType"`
}

// parseReleaseBody decodes the optional request body: empty, application/json, or multipart/related
// with a JSON part (and possibly binary N2 SM information). Ref: TS 29.502 §6.1.6.2.6; TS 29.500 §5.4.
func parseReleaseBody(contentType string, raw []byte) (data smContextReleaseData, binaryBytes int, err error) {
	if len(raw) == 0 {
		return data, 0, nil
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return data, 0, errReleaseMediaType
	}
	var doc []byte
	switch mt {
	case mediaTypeJSON:
		doc = raw
	case mediaTypeMultipartRel:
		// A body cut at a part boundary would otherwise be accepted: require the closing delimiter.
		if !bytes.Contains(raw, []byte("--"+params["boundary"]+"--")) {
			return data, 0, errors.New("smf: truncated multipart/related body")
		}
		parts, derr := sbi.DecodeRelated(contentType, bytes.NewReader(raw))
		if derr != nil {
			return data, 0, fmt.Errorf("smf: decode release body: %w", derr)
		}
		for _, p := range parts {
			pmt, _, perr := mime.ParseMediaType(p.ContentType)
			if doc == nil && perr == nil && pmt == mediaTypeJSON {
				doc = p.Body
				continue
			}
			binaryBytes += len(p.Body)
		}
		if doc == nil {
			return data, 0, errors.New("smf: multipart/related without JSON part")
		}
	default:
		return data, 0, errReleaseMediaType
	}
	if !strings.HasPrefix(strings.TrimSpace(string(doc)), "{") {
		return data, 0, errors.New("smf: SmContextReleaseData is not a JSON object")
	}
	if err := json.Unmarshal(doc, &data); err != nil {
		return data, 0, fmt.Errorf("smf: decode SmContextReleaseData: %w", err)
	}
	return data, binaryBytes, nil
}

// countRelease counts one release request by outcome (OK or REJECT).
func countRelease(result string) {
	metrics.ProcedureTotal.WithLabelValues("SMF", releaseProcedure, result).Inc()
}

// releaseLogger is the procedure logger of both release routes.
func (s *Server) releaseLogger(r *http.Request, route, ref string) (*http.Request, *slog.Logger) {
	ctx := logging.WithCorrelationID(r.Context(), r.Header.Get("X-Correlation-Id"))
	log := logging.NewProcedureLogger(ctx, s.logger, releaseProcedure).With(
		"interface", "Nsmf", "direction", "IN", "http_route", route, "smContextRef", ref,
		"spec_ref", specReleaseSMContext)
	return r.WithContext(ctx), log
}

// handleReleaseSMContext serves POST /sm-contexts/{smContextRef}/release. The body is checked before
// the lookup, so a rejected request never releases anything. The answer is always 204: the 200
// SmContextReleasedData attributes belong to features this SMF does not support.
// Ref: TS 29.502 §5.2.2.4.1; TS 29.500 §5.2.7.2.
func (s *Server) handleReleaseSMContext(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("smContextRef")
	r, log := s.releaseLogger(r, releaseRoutePOST, ref)
	ctx := r.Context()

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReleaseBody))
	var data smContextReleaseData
	var binaryBytes int
	if err == nil {
		data, binaryBytes, err = parseReleaseBody(r.Header.Get("Content-Type"), raw)
	}
	if err != nil {
		status, cause, detail := http.StatusBadRequest, causeInvalidMsgFormat, "invalid SmContextReleaseData"
		var tooLarge *http.MaxBytesError
		switch {
		case errors.Is(err, errReleaseMediaType):
			status, cause = http.StatusUnsupportedMediaType, ""
		case errors.As(err, &tooLarge), errors.Is(err, sbi.ErrRelatedPartTooLarge):
			status, cause = http.StatusRequestEntityTooLarge, ""
			// MAX_JSON_SIZE_EXCEEDED describes a JSON payload only: an oversized multipart or
			// foreign-type body may be large because of non-JSON content, so it gets no cause.
			if mt, _, merr := mime.ParseMediaType(r.Header.Get("Content-Type")); merr == nil && mt == mediaTypeJSON {
				cause, detail = causeMaxJSONSize, "SmContextReleaseData too large"
			}
		}
		countRelease("REJECT")
		log.WarnContext(ctx, "Nsmf_PDUSession_ReleaseSMContext rejected", "result", "REJECT",
			"http_status", status, "error", err)
		if cause != "" {
			problem(w, status, cause, detail)
			return
		}
		// No application cause fits (415, non-JSON 413): the member is left out.
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(map[string]any{"status": status, "detail": http.StatusText(status)}); err != nil {
			log.WarnContext(ctx, "problem details not written", "result", "FAILURE", "error", err)
		}
		return
	}

	vsmfOnly := data.VsmfReleaseOnly != nil && *data.VsmfReleaseOnly
	log = log.With("vsmf_release_only", vsmfOnly)
	if data.Cause != nil {
		log = log.With("cause", sanitizeLogValue(*data.Cause))
	}

	s.sessionMu.Lock()
	sess := s.sessions[ref]
	claimReleaseForAMF(sess)
	// Only the N16 leg is skipped; UL DROP and V-UPF deletion still run, also when the cleanup is
	// deferred to a running UE-initiated release. Ignored for any other session.
	if vsmfOnly && sess != nil && sess.HR != nil && sess.HR.Role == HRRoleVSMF {
		sess.HR.SkipN16Release = true
	}
	s.sessionMu.Unlock()

	if sess == nil {
		countRelease("REJECT")
		log.WarnContext(ctx, "Nsmf_PDUSession_ReleaseSMContext: SM context not found", "result", "REJECT",
			"http_status", http.StatusNotFound)
		problem(w, http.StatusNotFound, causeContextNotFound, "SM context not found")
		return
	}
	log = log.With("supi", sess.SUPI, "pdu_session_id", sess.PDUSessionID, "seid", sess.SEID)
	if data.N2SmInfo != nil || data.N2SmInfoType != nil || binaryBytes > 0 {
		n2Type := ""
		if data.N2SmInfoType != nil {
			n2Type = sanitizeLogValue(*data.N2SmInfoType)
		}
		log.InfoContext(ctx, "N2 SM information received, not processed", "n2_sm_info_type", n2Type,
			"n2_sm_info_bytes", binaryBytes)
	}
	// A concurrent local release may have removed the context meanwhile: still 204.
	s.releaseSessionLocal(ctx, ref, sess, true)
	countRelease("OK")
	log.InfoContext(ctx, "Nsmf_PDUSession_ReleaseSMContext: SM context released", "result", "OK",
		"http_status", http.StatusNoContent)
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteSMContext serves the deprecated DELETE alias (kept for one release): body ignored, 204 for
// a known and for an unknown ref. Ref: TS 29.502 §5.2.2.4.
func (s *Server) handleDeleteSMContext(w http.ResponseWriter, r *http.Request) {
	ref := r.PathValue("smContextRef")
	r, log := s.releaseLogger(r, releaseRouteDELETE, ref)
	ctx := r.Context()

	s.sessionMu.Lock()
	sess := s.sessions[ref]
	claimReleaseForAMF(sess)
	s.sessionMu.Unlock()

	if sess != nil {
		log = log.With("supi", sess.SUPI, "pdu_session_id", sess.PDUSessionID, "seid", sess.SEID)
	}
	log.WarnContext(ctx, "DELETE sm-contexts is deprecated, use POST .../release")

	if sess != nil {
		// Idempotent: a concurrent local release (PFCP node recovery fallback)
		// may have removed the session already; releaseSessionLocal then no-ops.
		if s.releaseSessionLocal(ctx, ref, sess, true) {
			log.InfoContext(ctx, "SM context released", "result", "OK", "ueIP", sess.UEIP)
		}
	} else {
		s.deleteSession(ctx, ref)
		log.WarnContext(ctx, "SM context not found", "result", "OK")
	}

	countRelease("OK")
	w.WriteHeader(http.StatusNoContent)
}
