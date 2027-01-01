package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/google/uuid"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/policy"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
	"github.com/francurieses/claudia-5gc/shared/types"
)

// ---- N15 — Npcf_UEPolicyControl -----------------------------------------
//
// The AMF calls these endpoints at UE registration to retrieve URSP rules,
// and at deregistration to release the policy association.
// Ref: TS 29.525 §4.2.2

// UE policy association procedure names, clauses and the log interface label
// (logs and fivegc_procedure_total).
const (
	procUEPolicyCreate    = "UEPolicyCreate"
	procUEPolicyDelete    = "UEPolicyDelete"
	uePolicyCreateSpecRef = "TS 29.525 §4.2.2"
	uePolicyDeleteSpecRef = "TS 29.525 §4.2.5"
	urspRuleSpecRef       = "TS 24.526 §5.2"
	ifaceN15              = "N15"
)

// handleCreateUEPolicy handles POST /npcf-ue-policy-control/v1/policies.
// The 201 body is a PolicyAssociation (TS 29.525 §5.6.2.2): the UE policy
// container is carried in `uePolicy` (Bytes, base64) and the polAssoId only in
// the Location header (TS 29.501 §4.4.1).
//
// With notificationUri, guami and servingNfId the AMF can relay the policy:
// the 201 then has no `uePolicy` and the PCF pushes it with Namf_Communication
// after the response (TS 29.525 §4.2.2.1). Without one of them the consumer is
// a legacy AMF and the policy stays in the 201.
// Ref: TS 29.525 §4.2.2 (UEPolicyControl_Create)
func (s *Server) handleCreateUEPolicy(w http.ResponseWriter, r *http.Request) {
	corrID := r.Header.Get("X-Correlation-Id")
	base := s.procLog(r, procUEPolicyCreate)
	log := dirLog(base, ifaceN15, dirIn, uePolicyCreateSpecRef)
	out := dirLog(base, ifaceN15, dirOut, uePolicyCreateSpecRef)

	var req struct {
		SUPI            string          `json:"supi"`
		NotificationURI string          `json:"notificationUri,omitempty"`
		GUAMI           json.RawMessage `json:"guami,omitempty"`
		ServingNfID     string          `json:"servingNfId,omitempty"`
		// PlmnIdNid object; a string from older AMFs is tolerated.
		ServingPlmn  json.RawMessage `json:"servingPlmn,omitempty"`
		ServingAMFID string          `json:"servingAmfId,omitempty"`
		SuppFeat     string          `json:"suppFeat,omitempty"`
	}
	ctx := logging.WithCorrelationID(r.Context(), corrID)
	peerNF := peerNFType(r, apiUEPolicy)
	if tooLarge, err := decodeBody(w, r, &req); err != nil {
		if tooLarge {
			s.payloadTooLarge(ctx, w, apiUEPolicy, procUEPolicyCreate)
			return
		}
		if features.IsTypeErrorOn(err, apiInfos[apiUEPolicy].field) {
			s.rejectSuppFeat(ctx, w, apiUEPolicy, peerNF, "<non-string>", err, detailNotString)
			return
		}
		log.Warn("UEPolicyControl_Create: request body rejected", "error", err,
			"result", "REJECT", "cause", "MANDATORY_IE_MISSING")
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", err.Error())
		return
	}
	if p := bytes.TrimSpace(req.ServingPlmn); present(p) && p[0] != '{' && p[0] != '"' {
		log.Warn("UEPolicyControl_Create: servingPlmn is not an object",
			"result", "REJECT", "cause", "MANDATORY_IE_MISSING")
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "servingPlmn must be a PlmnIdNid")
		return
	}
	// suppFeat must be schema-valid before any state is touched.
	// Ref: TS 29.500 §5.2.7.2, §6.6.2.
	if err := features.Validate(req.SuppFeat); err != nil {
		s.rejectSuppFeat(ctx, w, apiUEPolicy, peerNF, req.SuppFeat, err, detailNotHex)
		return
	}
	// Producer side (decision D1). Ref: TS 29.525 §5.8.
	suppAnswer, suppSet := s.answer(apiUEPolicy, req.SuppFeat)
	if req.SUPI == "" {
		log.Warn("UEPolicyControl_Create: supi missing", "result", "REJECT", "cause", "MANDATORY_IE_MISSING")
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "supi is required")
		return
	}

	log = log.With("supi", req.SUPI)
	out = out.With("supi", req.SUPI)
	base = base.With("supi", req.SUPI)
	log.Info("UEPolicyControl_Create received")

	rules, err := s.resolveURSPRules(ctx, req.SUPI, base)
	if err != nil {
		out.Error("failed to resolve URSP rules", "error", err, "result", "FAILURE")
		problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}

	// A rule that cannot be encoded as configured is left out. With no rule left
	// there is no UE policy; a UDR override does not fall back to the defaults.
	rules, rejected := policy.SplitURSPRules(rules)
	if len(rejected) > 0 {
		ursp := dirLog(base, ifaceN15, dirOut, urspRuleSpecRef)
		for _, r := range rejected {
			ursp.Warn("URSP rule left out of the UE policy",
				"precedence", r.Precedence, "reason", r.Reason.Error(), "result", "REJECT")
		}
		if len(rules) == 0 {
			ursp.Warn("no URSP rule left, no UE policy to deliver", "result", "REJECT")
		}
	}

	container, err := policy.EncodeURSPRules(rules, s.cfg.PLMN.MCC+s.cfg.PLMN.MNC)
	if err != nil {
		out.Error("failed to encode URSP rules", "error", err, "result", "FAILURE")
		problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", err.Error())
		return
	}

	polAssoID := uuid.NewString()

	s.policiesMu.Lock()
	s.policies[polAssoID] = map[string]interface{}{
		"supi":        req.SUPI,
		recordTypeKey: recordTypeUEPolicy,
	}
	s.ueFeatures[polAssoID] = suppSet
	s.policiesMu.Unlock()

	// PolicyAssociation (TS 29.525 §5.6.2.2): `uePolicy` is the UE policy
	// container as Bytes (TS 29.571 §5.2.2, base64); there is no polAssoId
	// attribute - the identifier is only in the Location header.
	push := req.NotificationURI != "" && present(req.GUAMI) && req.ServingNfID != ""
	resp := map[string]interface{}{}
	if !push && len(container) > 0 {
		resp["uePolicy"] = base64.StdEncoding.EncodeToString(container)
	}

	if suppAnswer != "" {
		resp["suppFeat"] = suppAnswer
	}
	// Request accepted: record the negotiation (TS 29.500 §6.6.2).
	s.logAccepted(ctx, apiUEPolicy, peerNF, req.SuppFeat, suppSet)

	mode := "response"
	var start func()
	if push {
		mode = "push"
		n1URI, failureURI := uePolicyCallbackURIs(s.apiRoot(r), req.SUPI, polAssoID)
		start = s.uePolicy.prepare(uePolicyPush{
			supi: req.SUPI, polAssoID: polAssoID, amfID: req.ServingNfID, corrID: corrID,
			n1URI: n1URI, failureURI: failureURI, container: container,
		})
	} else {
		// A legacy AMF takes over: stop any push still running for the UE.
		start = s.uePolicy.release(req.SUPI, "", corrID)
	}

	out.Info("UEPolicyControl_Create responded",
		"pol_asso_id", polAssoID,
		"container_bytes", len(container),
		"rule_count", len(rules),
		"delivery_mode", mode,
		"result", "OK",
	)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", s.apiRoot(r)+"/npcf-ue-policy-control/v1/policies/"+polAssoID)
	w.WriteHeader(http.StatusCreated)
	encodeBody(out, w, resp)
	if push {
		// The 201 is on the wire before the AMF sees any Namf request.
		if err := http.NewResponseController(w).Flush(); err != nil {
			out.Debug("response flush not supported", "error", err)
		}
	}
	start()
}

// present reports whether an optional JSON attribute holds a value.
func present(raw json.RawMessage) bool {
	v := bytes.TrimSpace(raw)
	return len(v) > 0 && string(v) != "null"
}

// handleDeleteUEPolicy handles DELETE /npcf-ue-policy-control/v1/policies/{polAssoId}.
// 204 when the UE policy association exists, 404 ProblemDetails
// POLICY_ASSOCIATION_NOT_FOUND when it does not. The 404 ProblemDetails is per
// the TS 29.525 YAML (DeleteIndividualUEPolicyAssociation 404); the cause name
// is in TS 29.525 Table 5.7.3-1.
// Ref: TS 29.525 §4.2.5 (UEPolicyControl_Delete)
func (s *Server) handleDeleteUEPolicy(w http.ResponseWriter, r *http.Request) {
	polAssoID := r.PathValue("polAssoId")
	base := s.procLog(r, procUEPolicyDelete).With("pol_asso_id", polAssoID)
	dirLog(base, ifaceN15, dirIn, uePolicyDeleteSpecRef).Info("UEPolicyControl_Delete received")
	out := dirLog(base, ifaceN15, dirOut, uePolicyDeleteSpecRef)

	// The policies map is shared with SM policies: only a "ue-policy" record is
	// a UE policy association.
	s.policiesMu.Lock()
	rec, found := s.policies[polAssoID]
	known := found && isRecordType(rec, recordTypeUEPolicy)
	var supi string
	if known {
		supi, _ = rec["supi"].(string)
		delete(s.policies, polAssoID)
		delete(s.ueFeatures, polAssoID)
	}
	s.policiesMu.Unlock()

	if !known {
		out.Warn("UEPolicyControl_Delete: UE policy association not found",
			"result", "REJECT", "cause", "POLICY_ASSOCIATION_NOT_FOUND")
		problem(w, http.StatusNotFound, "POLICY_ASSOCIATION_NOT_FOUND",
			"UE policy association "+polAssoID+" not found")
		return
	}
	unsubscribe := s.uePolicy.release(supi, polAssoID, r.Header.Get("X-Correlation-Id"))
	out.Info("UEPolicyControl_Delete", "result", "OK")
	w.WriteHeader(http.StatusNoContent)
	unsubscribe()
}

// resolveURSPRules returns URSP rules for a SUPI.
// Priority: per-subscriber UDR override → PCF config defaults.
// base is the procedure-level logger (no interface/direction/spec_ref set).
func (s *Server) resolveURSPRules(ctx context.Context, supi string, base *slog.Logger) ([]types.URSPRule, error) {
	if s.udrClient != nil {
		udrLog := dirLog(base, "N36", dirOut, udrQuerySpecRef)
		sub, err := s.udrClient.GetPolicySubscription(ctx, supi)
		if err != nil {
			udrLog.Warn("UDR GetPolicySubscription failed (using config defaults)",
				"error", err, "result", "FAILURE")
		} else if sub != nil && len(sub.Rules) > 0 {
			udrLog.Info("using per-subscriber URSP rules from UDR",
				"rule_count", len(sub.Rules), "result", "OK")
			return sub.Rules, nil
		}
	}
	rules := s.defaultURSPRules()
	dirLog(base, ifaceN15, dirIn, uePolicyCreateSpecRef).Info("using config default URSP rules", "rule_count", len(rules))
	return rules, nil
}

// defaultURSPRules converts the PCF config URSP defaults into types.URSPRule values.
func (s *Server) defaultURSPRules() []types.URSPRule {
	var rules []types.URSPRule
	for _, rc := range s.cfg.DefaultURSP.Rules {
		r := types.URSPRule{
			Precedence: rc.Precedence,
			TrafficDescriptor: types.TrafficDescriptor{
				MatchAll:    rc.TrafficDescriptor.MatchAll,
				DNNs:        rc.TrafficDescriptor.DNNs,
				FQDNs:       rc.TrafficDescriptor.FQDNs,
				IPv4Addrs:   rc.TrafficDescriptor.IPv4Addrs,
				ProtocolIDs: rc.TrafficDescriptor.ProtocolIDs,

				ConnCapabilities: rc.TrafficDescriptor.ConnCapabilities,
			},
		}
		for _, pr := range rc.TrafficDescriptor.PortRanges {
			r.TrafficDescriptor.PortRanges = append(r.TrafficDescriptor.PortRanges,
				types.PortRange{Low: pr.Low, High: pr.High})
		}
		for _, rd := range rc.RouteDescriptors {
			rsd := types.RouteSelectionDescriptor{
				Precedence:     rd.Precedence,
				SSCMode:        rd.SSCMode,
				PDUSessionType: rd.PDUSessionType,
				DNN:            rd.DNN,
			}
			if rd.SNSSAI != nil {
				rsd.SNSSAI = &types.SNSSAI{
					SST: rd.SNSSAI.SST,
					SD:  rd.SNSSAI.SD,
				}
			}
			r.RouteSelDescriptors = append(r.RouteSelDescriptors, rsd)
		}
		rules = append(rules, r)
	}
	return rules
}
