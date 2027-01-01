package server

// policy_routes.go - routing of the per-subscriber policy-data resources.
// Ref: TS 29.519 §5.2.4 (UEPolicySet), §5.2.5 (SessionManagementPolicyData).

import (
	"net/http"
	"strings"
)

const (
	policyDataRoot = "/nudr-dr/v2/policy-data/"

	// canonicalPolicySegment precedes {ueId} in the TS 29.519 resource URIs.
	canonicalPolicySegment = "ues/"

	uePolicySetResource  = "ue-policy-set"
	smPolicyDataResource = "sm-data"

	specRefUEPolicySet  = "TS 29.519 §5.2.4"
	specRefSmPolicyData = "TS 29.519 §5.2.5"
)

// registerPolicyData registers each operation on the canonical URI
// .../policy-data/ues/{ueId}/... and on the deprecated alias
// .../policy-data/{supi}/..., both served by the same handler and store. The
// wildcard is named supi in both: {ueId} is resolved as a SUPI only. The routes
// are not gated by the release profile (same URIs in Rel-17 and Rel-19).
func (s *Server) registerPolicyData(mux *http.ServeMux) {
	alias := func(method, resource, procedure, specRef string, h http.HandlerFunc) {
		mux.HandleFunc(method+" "+policyDataRoot+"{supi}/"+resource,
			s.deprecatedAlias(resource, procedure, specRef, h))
	}
	both := func(method, resource, procedure, specRef string, h http.HandlerFunc) {
		mux.HandleFunc(method+" "+policyDataRoot+canonicalPolicySegment+"{supi}/"+resource, h)
		alias(method, resource, procedure, specRef, h)
	}

	both(http.MethodGet, uePolicySetResource, "GetUEPolicySet", specRefUEPolicySet, s.handleGetUEPolicySet)
	both(http.MethodPut, uePolicySetResource, "PutUEPolicySet", specRefUEPolicySet, s.handlePutUEPolicySet)
	both(http.MethodPatch, uePolicySetResource, "PatchUEPolicySet", specRefUEPolicySet, s.handlePatchUEPolicySet)
	// DELETE is not in the YAML: deprecated path only.
	alias(http.MethodDelete, uePolicySetResource, "DeleteUEPolicySet", specRefUEPolicySet, s.handleDeleteUEPolicySet)

	both(http.MethodGet, smPolicyDataResource, "GetSmPolicyData", specRefSmPolicyData, s.handleGetSmPolicyData)
	both(http.MethodPut, smPolicyDataResource, "PutSmPolicyData", specRefSmPolicyData, s.handlePutSmPolicyData)
	both(http.MethodPatch, smPolicyDataResource, "PatchSmPolicyData", specRefSmPolicyData, s.handlePatchSmPolicyData)

	mux.HandleFunc("GET "+policyDataRoot+"default-policies", s.handleListDefaultPolicies)
}

// deprecatedAlias logs one WARN per request on a legacy route and then runs h.
// The answer is not altered.
func (s *Server) deprecatedAlias(resource, procedure, specRef string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		supi := r.PathValue("supi")
		s.logger.WarnContext(r.Context(), "deprecated policy-data path used",
			"procedure", procedure,
			// The middleware puts a correlation id on the response when the
			// request has none.
			"correlation_id", w.Header().Get("X-Correlation-Id"),
			"interface", "Nudr",
			"direction", "IN",
			"spec_ref", specRef,
			"supi", supi,
			"deprecated_path", r.URL.Path,
			"canonical_path", policyDataRoot+canonicalPolicySegment+supi+"/"+resource,
		)
		h(w, r)
	}
}

// isCanonicalPolicyRoute reports whether the request matched a canonical route.
// It tests the matched pattern, not the URL, so a legacy SUPI cannot confuse it.
func isCanonicalPolicyRoute(r *http.Request) bool {
	return strings.Contains(r.Pattern, policyDataRoot+canonicalPolicySegment)
}
