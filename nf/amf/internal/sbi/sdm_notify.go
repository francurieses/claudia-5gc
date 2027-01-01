package sbi

// sdm_notify.go - rel19 handling of the Nudm_SDM ModificationNotification:
// validation, correlation and hand-over. The notification is only a trigger;
// the AMF re-fetches the data and never patches from changes[].
// Ref: TS 29.503 §5.2.2.5.2, §6.1.5.2, §6.1.6.2.21; TS 29.571 §5.2.4.8-9;
// docs/procedures/SdmModificationNotification.md §5.1, §7.1

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

const procSDMNotification = "SdmModificationNotification"

// sdmAppliedAttributes are the am-data attributes the AMF applies (design §2).
var sdmAppliedAttributes = []string{"nssai", "subscribedUeAmbr", "ratRestrictions",
	"primaryRatRestrictions", "allowedRATs", "coreNetworkTypeRestrictions", "gpsis"}

// sdmChangeWire is a ChangeItem of either body shape; pointers and raw values
// distinguish an absent key from an empty string or JSON null.
type sdmChangeWire struct {
	Op       *string         `json:"op"`
	Path     *string         `json:"path"`
	From     *string         `json:"from"`
	NewValue json.RawMessage `json:"newValue"`
	// Legacy (resourceChanges) names.
	ChangeType   *string `json:"changeType"`
	ResourcePath *string `json:"resourcePath"`
}

type sdmNotificationWire struct {
	NotifyItems []struct {
		ResourceID string          `json:"resourceId"`
		Changes    []sdmChangeWire `json:"changes"`
	} `json:"notifyItems"`
	ResourceChanges []sdmChangeWire `json:"resourceChanges"`
	SubscriptionID  string          `json:"subscriptionId"`
}

// sdmNotification is the validated content of a notification.
type sdmNotification struct {
	change amfctx.SDMChange
	supis  []string // SUPIs named by the am-data resources
	amData bool     // at least one am-data change
}

// parseSDMResource reads a resource URI or path ".../nudm-sdm/v2/{supi}/{res}".
func parseSDMResource(id string) (supi, resource string, ok bool) {
	if u, err := url.Parse(id); err == nil {
		id = u.Path
	}
	_, rest, found := strings.Cut(id, "/nudm-sdm/")
	if !found {
		return "", "", false
	}
	seg := strings.Split(strings.Trim(rest, "/"), "/")
	if len(seg) < 3 {
		return "", "", false
	}
	return seg[1], strings.Join(seg[2:], "/"), true
}

func (n *sdmNotification) add(op, path string) {
	n.amData = true
	n.change.Ops = append(n.change.Ops, op)
	n.change.Paths = append(n.change.Paths, path)
	attr, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if attr != "" && !slices.Contains(sdmAppliedAttributes, attr) {
		n.change.IgnoredPaths = append(n.change.IgnoredPaths, path)
	}
}

// validate checks the mandatory and conditional attributes of the body and
// returns a detail string when one is missing. Ref: TS 29.571 §5.2.4.8-9
func (b *sdmNotificationWire) validate() (*sdmNotification, string) {
	if len(b.NotifyItems) == 0 && len(b.ResourceChanges) == 0 {
		return nil, "notifyItems is mandatory"
	}
	n := &sdmNotification{change: amfctx.SDMChange{SubscriptionID: b.SubscriptionID}}
	for _, item := range b.NotifyItems {
		if item.ResourceID == "" {
			return nil, "resourceId is mandatory"
		}
		if len(item.Changes) == 0 {
			return nil, "changes is mandatory"
		}
		for _, c := range item.Changes {
			switch {
			case c.Op == nil || *c.Op == "":
				return nil, "op is mandatory"
			case c.Path == nil:
				return nil, "path is mandatory"
			case *c.Op == "MOVE" && c.From == nil:
				return nil, "from is mandatory for MOVE"
			case (*c.Op == "ADD" || *c.Op == "REPLACE") && len(c.NewValue) == 0:
				return nil, "newValue is mandatory for ADD and REPLACE"
			}
		}
		supi, resource, ok := parseSDMResource(item.ResourceID)
		if !ok || resource != "am-data" {
			continue
		}
		n.supis = append(n.supis, supi)
		for _, c := range item.Changes {
			n.add(*c.Op, *c.Path)
		}
	}
	// Legacy shape of a rel17 UDM: resourcePath is a resource URI or a JSON
	// pointer inside am-data; newValue / from are not required.
	for _, c := range b.ResourceChanges {
		if c.ChangeType == nil || *c.ChangeType == "" {
			return nil, "changeType is mandatory"
		}
		if c.ResourcePath == nil {
			return nil, "resourcePath is mandatory"
		}
		path := *c.ResourcePath
		if supi, resource, ok := parseSDMResource(path); ok {
			if resource != "am-data" {
				continue
			}
			n.supis, path = append(n.supis, supi), ""
		}
		n.add(*c.ChangeType, path)
	}
	return n, ""
}

// correlate finds the UE of a notification: by subscriptionId when present (the
// SUPI of the resources must then name the same UE), else by SUPI.
func (s *Server) correlate(n *sdmNotification) (*amfctx.UEContext, bool) {
	id := n.change.SubscriptionID
	var ue *amfctx.UEContext
	ok := false
	if len(n.supis) > 0 {
		ue, ok = s.mgr.GetBySUPI(n.supis[0])
		ok = ok && (id == "" || ue.SDMSubscription() == id)
	} else {
		ue, ok = s.mgr.GetBySDMSubscription(id)
	}
	if !ok {
		return nil, false
	}
	for _, supi := range n.supis {
		if supi != ue.SUPI {
			return nil, false
		}
	}
	return ue, true
}

// handleUDMSDMNotifyRel19 answers 204 before the refresh runs, 400 for an
// invalid body (nothing applied) or 404 CONTEXT_NOT_FOUND.
// Ref: TS 29.503 §5.2.2.5.2 step 2, Table 6.1.5.2-3; TS 29.500 §5.2.7.2
func (s *Server) handleUDMSDMNotifyRel19(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	log := logging.NewProcedureLogger(ctx, s.logger, procSDMNotification).With(
		"nf", "AMF", "interface", "Nudm", "direction", "IN",
		"spec_ref", "TS 29.503 §5.2.2.5.2, §6.1.6.2.21")
	reject := func(status int, cause, detail string) {
		metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "REJECT").Inc()
		log.Warn("UDM SDM notification rejected", "result", "REJECT", "cause", cause,
			"http_status", status, "detail", detail)
		s.problem(w, status, cause, detail)
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCallbackBodyBytes))
	var body sdmNotificationWire
	if err == nil {
		err = json.Unmarshal(raw, &body)
	}
	if err != nil {
		reject(http.StatusBadRequest, "INVALID_MSG_FORMAT", err.Error())
		return
	}
	n, missing := body.validate()
	if missing != "" {
		reject(http.StatusBadRequest, "MANDATORY_IE_MISSING", missing)
		return
	}
	ue, ok := s.correlate(n)
	if !ok {
		reject(http.StatusNotFound, "CONTEXT_NOT_FOUND", "no UE context for the subscription or SUPI")
		return
	}
	log = log.With("supi", ue.SUPI, "subscription_id", n.change.SubscriptionID, "ops", n.change.Ops)
	for _, op := range n.change.Ops {
		if !slices.Contains([]string{"ADD", "MOVE", "REMOVE", "REPLACE"}, op) {
			log.Warn("unknown change operation", "op", op, "result", "OK",
				"spec_ref", "TS 29.571 §5.2.4.8")
		}
	}
	if !n.amData {
		metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "OK").Inc()
		log.Info("UDM SDM notification for a resource other than am-data ignored", "result", "OK")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if s.onSDMChange == nil {
		metrics.ProcedureTotal.WithLabelValues("AMF", procSDMNotification, "FAILURE").Inc()
		log.Error("UDM SDM notification: no refresh handler wired", "result", "FAILURE", "cause", "NOT_WIRED")
		s.problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "notification handling not available")
		return
	}
	coalesced := s.onSDMChange(ctx, ue, n.change)
	log.Info("UDM SDM modification notification accepted", "result", "OK",
		"coalesced", coalesced, "ignored_paths", n.change.IgnoredPaths)
	w.WriteHeader(http.StatusNoContent)
}
