package mgmt

// ue_subtree.go - method-less handler of /amf/v1/ue-contexts/: the UE list,
// network-initiated deregistration and PDU session release. Any other
// sub-path is 404.

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// ueSubtreeRoot is the subtree of the UE context resources on the mgmt API.
const ueSubtreeRoot = "/amf/v1/ue-contexts/"

// UESource is the UE context store needed by the subtree handler (satisfied by
// *context.Manager).
type UESource interface {
	UELookup
	ListContexts() []amfctx.UESnapshot
}

// UENetworkActions are the network-initiated procedures reachable over the
// subtree (satisfied by *nas.Handler).
type UENetworkActions interface {
	PDUSessionReleaser
	SendNetworkDeregistration(ctx context.Context, ue *amfctx.UEContext, cause5GMM byte, accessType uint8, reregRequired bool) error
}

// RegisterUESubtree registers the method-less handler of the UE context subtree.
// Known paths: "" (GET list), {supi} (DELETE) and {supi}/pdu-sessions/{psi}
// (DELETE); another method on them, or on a sub-resource routed elsewhere with
// its own method, is 405. Any other sub-path is 404 for every method, the same
// answer as for a route that does not exist.
func RegisterUESubtree(mux *http.ServeMux, ues UESource, act UENetworkActions, logger *slog.Logger) {
	mux.HandleFunc(ueSubtreeRoot, func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, ueSubtreeRoot)
		methodNotAllowed := func() { http.Error(w, "method not allowed", http.StatusMethodNotAllowed) }

		if path == "" {
			switch r.Method {
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(ues.ListContexts())
			case http.MethodDelete:
				http.Error(w, "supi required", http.StatusBadRequest)
			default:
				methodNotAllowed()
			}
			return
		}
		if !strings.Contains(path, "/") {
			if r.Method != http.MethodDelete {
				methodNotAllowed()
				return
			}
			deregisterUE(w, r, ues, act, path, logger)
			return
		}
		if supi, psiText, ok := SplitPDUSessionPath(path); ok &&
			!strings.Contains(supi, "/") && !strings.Contains(psiText, "/") {
			if r.Method != http.MethodDelete {
				methodNotAllowed()
				return
			}
			HandlePDUSessionRelease(w, r, ues, act, supi, psiText, logger)
			return
		}
		if isMethodRoutedSubResource(path) {
			methodNotAllowed()
			return
		}
		http.NotFound(w, r)
	})
}

// isMethodRoutedSubResource reports whether path (below the subtree root) is a
// sub-resource registered elsewhere for one method, so that reaching this
// handler means the method was wrong. A new method-specific route under
// {supi}/ must be listed here to keep answering 405.
func isMethodRoutedSubResource(path string) bool {
	supi, rest, ok := strings.Cut(path, "/")
	if !ok || supi == "" {
		return false
	}
	switch rest {
	case "push-policies", "nssaa/reauth", "nssaa/revoke":
		return true
	}
	psi, ok := strings.CutPrefix(rest, "pdu-sessions/")
	if !ok {
		return false
	}
	psi, ok = strings.CutSuffix(psi, "/qos")
	return ok && psi != "" && !strings.Contains(psi, "/")
}

// deregisterUE serves DELETE /amf/v1/ue-contexts/{supi}: network-initiated
// deregistration. Ref: TS 23.502 §4.2.2.3.3.
func deregisterUE(w http.ResponseWriter, r *http.Request, ues UELookup, act UENetworkActions,
	supi string, logger *slog.Logger) {
	ue, found := ues.GetBySUPI(supi)
	if !found {
		http.Error(w, "UE not found", http.StatusNotFound)
		return
	}
	// No 5GMM cause + "re-registration required": the UE must come back and
	// re-fetch its (possibly updated) subscription. A cause like 0x06 (illegal
	// ME) would invalidate the USIM on the UE (5U3) — TS 24.501 §5.5.2.3.4.
	if err := act.SendNetworkDeregistration(r.Context(), ue, 0, 1, true); err != nil {
		logger.Error("NW-initiated Deregistration failed", "nf", "AMF", "interface", "OAM", "direction", "IN",
			"supi", supi, "procedure", "NetworkDeregistration", "result", "FAILURE", "error", err,
			"spec_ref", "TS 23.502 §4.2.2.3.3")
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	logger.Info("NW-initiated Deregistration triggered",
		"supi", supi,
		"procedure", "NetworkDeregistration",
		"spec_ref", "TS 23.502 §4.2.2.3.3",
	)
	w.WriteHeader(http.StatusAccepted)
}
