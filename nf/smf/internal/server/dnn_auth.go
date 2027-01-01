// dnn_auth.go — DNN authorization of a non-roaming PDU Session Establishment (SMF-015).
//
// Before any resource is spent (IP, SM policy, PFCP, secondary authentication) the SMF checks that
// the requested DNN is configured on this SMF and subscribed by the UE. Otherwise the request is
// rejected with 5GSM cause #27 "missing or unknown DNN". Design: docs/procedures/PduSessionEstablishment.md.
//
// 3GPP references:
//   - TS 23.502 §4.3.2.2.1 steps 3-5 — validity check against subscription and local policies
//   - TS 24.501 §6.4.1.4.1, §9.11.4.2 — 5GSM cause #27
//   - TS 29.502 §6.1.6.2.4, Table 6.1.7.3-1 — SmContextCreateError, DNN_DENIED / DNN_NOT_SUPPORTED
//   - TS 29.503 §5.2.2.2, §6.1.3.8.1, §6.1.6.2.8 — sm-data retrieval, Wildcard DNN
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	// wildcardDNN is the Wildcard DNN key of SessionManagementSubscriptionData.dnnConfigurations
	// (TS 29.503 §6.1.3.8.1, §6.1.6.2.8).
	wildcardDNN = "*"
	// procPduSessionEstablishment is the canonical procedure name of the DNN authorization logs.
	procPduSessionEstablishment = "PduSessionEstablishment"
	// specDNNReject is the spec_ref of the DNN authorization reject line.
	specDNNReject = "TS 24.501 §6.4.1.4.1; TS 23.502 §4.3.2.2.1 step 5"
	// unknownDNNLabel is the bounded metric label for a DNN not configured on this SMF.
	unknownDNNLabel = "unknown"
	// smDataTimeout bounds one UDM sm-data GET. Implementation guard, not a 3GPP timer: two GETs
	// (4 s worst case) stay below the AMF's CreateSMContext client timeout. A timeout is a UDM
	// error and takes the fail-open path.
	smDataTimeout = 2 * time.Second
	// smDataDrainMax caps the bytes drained from a non-200 sm-data body so the connection is reusable.
	smDataDrainMax = 4096
)

// dnnReject builds the 403 SmContextCreateError + 5GSM #27 failure of a DNN authorization reject.
func dnnReject(cause, detail string) *vsmfFailure {
	return &vsmfFailure{status: http.StatusForbidden, cause: cause, detail: detail,
		cause5GSM: n1smCauseMissingOrUnknownDNN, result: "REJECT"}
}

// rejectDNN counts, logs and answers a DNN authorization reject: no IP, SM policy, PFCP or stored
// session exists at this point. The line is built from the base logger (no duplicate procedure key).
func (s *Server) rejectDNN(ctx context.Context, w http.ResponseWriter, f *vsmfFailure, supi, dnn, dnnNI string,
	slice SliceID, psi, pti uint8, metricDNN string) {
	log := logging.NewProcedureLogger(ctx, s.logger, procPduSessionEstablishment)
	log.WarnContext(ctx, "PDU session establishment rejected: DNN not authorized",
		"interface", "Nsmf", "direction", "OUT", "result", f.result, "cause", f.cause, "cause_5gsm", f.cause5GSM,
		"supi", supi, "pdu_session_id", psi, "dnn", dnn, "dnn_ni", dnnNI,
		"snssai_sst", slice.SST, "snssai_sd", slice.SD, "spec_ref", specDNNReject)
	metrics.PDUSessionTotal.WithLabelValues("SMF", metricDNN, "REJECT").Inc()
	trace.SpanFromContext(ctx).AddEvent("dnn_rejected", trace.WithAttributes(
		attribute.String("cause", f.cause), attribute.Int("cause_5gsm", int(f.cause5GSM))))
	sendCreateError(ctx, log, w, f, psi, pti)
}

// smDataGet issues one Nudm_SDM sm-data GET. withDNN adds the dnn query parameter (the DNN exactly as
// the UE sent it, so GET #1 stays byte-identical to the pre-SMF-015 request). It returns the HTTP
// status; entries are decoded only for 200.
func (s *Server) smDataGet(ctx context.Context, supi, dnn string, withDNN bool, slice SliceID) ([]hrSubscribedEntry, int, error) {
	sn, _ := json.Marshal(map[string]any{"sst": slice.SST, "sd": slice.SD})
	var u string
	if withDNN {
		u = fmt.Sprintf("https://%s/nudm-sdm/v2/%s/sm-data?dnn=%s&single-nssai=%s",
			s.cfg.Peers.UDM, url.PathEscape(supi), url.QueryEscape(dnn), url.QueryEscape(string(sn)))
	} else {
		u = fmt.Sprintf("https://%s/nudm-sdm/v2/%s/sm-data?single-nssai=%s",
			s.cfg.Peers.UDM, url.PathEscape(supi), url.QueryEscape(string(sn)))
	}
	ctx, cancel := context.WithTimeout(ctx, smDataTimeout)
	defer cancel()
	rq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	if id := logging.CorrelationID(ctx); id != "" {
		rq.Header.Set("X-Correlation-Id", id)
	}
	resp, err := s.httpClient.Do(rq)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, smDataDrainMax))
		return nil, resp.StatusCode, nil
	}
	var entries []hrSubscribedEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxHRSmDataBody)).Decode(&entries); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("smf: decode sm-data: %w", err)
	}
	return entries, resp.StatusCode, nil
}

// matchDNNConfig scans the entries for the DNN: an exact key (case-insensitive, Network Identifier)
// in any entry wins over the Wildcard DNN key. Ref: TS 29.503 §6.1.6.2.8, §5.3.2.2.4 step 2c.
func matchDNNConfig(entries []hrSubscribedEntry, dnnNI string) (cfg smDNNConfig, exact, wildcard bool) {
	var wc smDNNConfig
	for _, e := range entries {
		for name, c := range e.DNNConfigurations {
			switch {
			case strings.EqualFold(name, dnnNI):
				return c, true, false
			case name == wildcardDNN && !wildcard:
				wc, wildcard = c, true
			}
		}
	}
	return wc, false, wildcard
}

// authorizeDNNSubscription runs the subscription check of the non-roaming path (TS 23.502 §4.3.2.2.1
// step 4) and returns the subscribed default QoS of the matching entry (nil = operator default).
// denied=true means the DNN is not subscribed (caller rejects DNN_DENIED + #27). GET #1 carries
// dnn + single-nssai; when it does not return the DNN (404 or no entry) GET #2 asks for the slice
// only, which also returns the Wildcard DNN entry. Without peers.udm the check is skipped; a
// transport error, 5xx, other 4xx or undecodable body fails open (WARN + metric, operator default).
// Ref: TS 29.503 §5.2.2.2, §6.1.3.8.1; docs/procedures/PduSessionEstablishment.md §3.2.
func (s *Server) authorizeDNNSubscription(ctx context.Context, supi, dnn, dnnNI string, slice SliceID) (q *subscribedQoS, denied bool) {
	if s.cfg.Peers.UDM == "" || supi == "" {
		return nil, false
	}
	log := logging.NewProcedureLogger(ctx, s.logger, procPduSessionEstablishment)
	failOpen := func(reason string, err error) (*subscribedQoS, bool) {
		log.WarnContext(ctx, "UDM: sm-data lookup failed — DNN subscription check skipped (fail-open)",
			"interface", "N10", "direction", "IN", "result", "FAILURE", "reason", reason, "error", err,
			"supi", supi, "dnn", dnn, "spec_ref", "TS 29.503 §5.2.2.2")
		metrics.ProcedureTotal.WithLabelValues("SMF", "SmDataFetch", "FAILURE").Inc()
		return nil, false
	}
	accept := func(c smDNNConfig, via string) (*subscribedQoS, bool) {
		q := c.qos()
		if q != nil {
			log.InfoContext(ctx, "UDM: subscribed default QoS fetched",
				"interface", "N10", "direction", "IN", "result", "OK", "supi", supi, "dnn", dnn, "match", via,
				"5qi", q.FiveQI, "ambr_ul_mbps", q.AMBRULMbps, "ambr_dl_mbps", q.AMBRDLMbps,
				"spec_ref", "TS 29.503 §6.1.6.2.8")
		}
		return q, false
	}

	entries, status, err := s.smDataGet(ctx, supi, dnn, true, slice)
	if err != nil {
		return failOpen("get1", err)
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return failOpen("get1", fmt.Errorf("smf: sm-data status %d", status))
	}
	if c, exact, _ := matchDNNConfig(entries, dnnNI); exact {
		return accept(c, "exact")
	}

	entries, status, err = s.smDataGet(ctx, supi, dnn, false, slice)
	if err != nil {
		return failOpen("get2", err)
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return failOpen("get2", fmt.Errorf("smf: sm-data status %d", status))
	}
	if c, exact, wildcard := matchDNNConfig(entries, dnnNI); exact {
		return accept(c, "exact")
	} else if wildcard {
		return accept(c, "wildcard")
	}
	return nil, true
}
