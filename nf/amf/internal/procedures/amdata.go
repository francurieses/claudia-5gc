package procedures

// amdata.go - pure rules for a change of am-data: mobility restriction check and
// classification of a subscribed NSSAI change, plus the registration-handler
// helpers of the Nudm_SDM refresh.
// Ref: TS 23.502 §4.2.4.2, §4.5.1; TS 23.501 §5.3.4.1.1, §5.15.5.2.2;
// docs/procedures/SdmModificationNotification.md §5

import (
	"context"
	"errors"
	"slices"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// RatType values used here. Ref: TS 29.571 §5.4.3.2 (RatType), §5.4.3.9 (CoreNetworkType)
const (
	ratNR             = "NR"
	coreNetworkType5G = "5GC"
)

// AMDataFromSubscription extracts the change-tracked restrictions. A "5GC"
// core network type restriction is discarded. Ref: TS 29.503 Table 6.1.6.2.4-1
func AMDataFromSubscription(s *UDMAMSubscription) *amfctx.AMData {
	d := &amfctx.AMData{
		RATRestrictions:        s.RATRestrictions,
		PrimaryRATRestrictions: s.PrimaryRATRestrictions,
		AllowedRATs:            s.AllowedRATs,
	}
	for _, t := range s.CoreNetworkTypeRestrictions {
		if t != coreNetworkType5G {
			d.CoreNetworkTypeRestrictions = append(d.CoreNetworkTypeRestrictions, t)
		}
	}
	return d
}

// NRRestricted reports whether NR access is restricted: NR is listed in
// primaryRatRestrictions when present, else in ratRestrictions, or allowedRATs
// is present without NR. A nil d restricts nothing.
// Ref: TS 29.503 §6.1.6.2.4 NOTE 2; TS 23.501 §5.3.4.1.1
func NRRestricted(d *amfctx.AMData) bool {
	if d == nil {
		return false
	}
	restricted := d.RATRestrictions
	if d.PrimaryRATRestrictions != nil {
		restricted = *d.PrimaryRATRestrictions
	}
	if slices.Contains(restricted, ratNR) {
		return true
	}
	return d.AllowedRATs != nil && !slices.Contains(*d.AllowedRATs, ratNR)
}

// NSSAICase is the class of a subscribed NSSAI change (design §5.3).
type NSSAICase string

const (
	// NSSAIUnchanged: the subscribed and default S-NSSAIs are the same.
	NSSAIUnchanged NSSAICase = ""
	// NSSAICaseA: no allowed slice lost.
	NSSAICaseA NSSAICase = "a"
	// NSSAICaseB: some allowed slices lost, at least one left.
	NSSAICaseB NSSAICase = "b"
	// NSSAICaseC: no allowed slice left, subscription not empty.
	NSSAICaseC NSSAICase = "c"
	// NSSAICaseD: the subscription has no S-NSSAI.
	NSSAICaseD NSSAICase = "d"
)

// NSSAIChange is the classified difference between the stored and the fetched
// subscribed NSSAI.
type NSSAIChange struct {
	Case NSSAICase
	// Subscribed / Default are the fetched lists.
	Subscribed, Default []amfctx.SNSSAISubscribed
	// NewAllowed is old Allowed ∩ Subscribed without slices newly subject to
	// NSSAA; Removed are the other old Allowed slices.
	NewAllowed, Removed []amfctx.SNSSAISubscribed
}

func sameSubscribedSlice(a, b amfctx.SNSSAISubscribed) bool { return a.SST == b.SST && a.SD == b.SD }

func findSlice(list []amfctx.SNSSAISubscribed, s amfctx.SNSSAISubscribed) (amfctx.SNSSAISubscribed, bool) {
	for _, x := range list {
		if sameSubscribedSlice(x, s) {
			return x, true
		}
	}
	return amfctx.SNSSAISubscribed{}, false
}

// sameSliceSet compares SST, SD and the NSSAA flag, ignoring order and DNN.
func sameSliceSet(a, b []amfctx.SNSSAISubscribed) bool {
	covers := func(x, y []amfctx.SNSSAISubscribed) bool {
		for _, s := range x {
			o, ok := findSlice(y, s)
			if !ok || o.SubjectToNSSAA != s.SubjectToNSSAA {
				return false
			}
		}
		return true
	}
	return covers(a, b) && covers(b, a)
}

// ClassifyNSSAIChange classifies a subscribed NSSAI change. The new Allowed
// NSSAI never grants a slice the UE did not already have. A slice that becomes
// subject to NSSAA has no successful result yet and is removed.
// Ref: TS 23.501 §5.15.5.2.2, §5.15.10; TS 23.502 §4.2.4.2
func ClassifyNSSAIChange(oldAllowed, oldSubscribed, oldDefault,
	newSubscribed, newDefault []amfctx.SNSSAISubscribed) NSSAIChange {
	c := NSSAIChange{Subscribed: newSubscribed, Default: newDefault}
	for _, a := range oldAllowed {
		n, ok := findSlice(newSubscribed, a)
		o, _ := findSlice(oldSubscribed, a)
		if ok && (!n.SubjectToNSSAA || o.SubjectToNSSAA) {
			c.NewAllowed = append(c.NewAllowed, a)
		} else {
			c.Removed = append(c.Removed, a)
		}
	}
	switch {
	case sameSliceSet(oldSubscribed, newSubscribed) && sameSliceSet(oldDefault, newDefault):
		c.NewAllowed, c.Removed = oldAllowed, nil
	case len(newSubscribed) == 0:
		c.Case = NSSAICaseD
	case len(c.Removed) == 0:
		c.Case = NSSAICaseA
	case len(c.NewAllowed) > 0:
		c.Case = NSSAICaseB
	default:
		c.Case = NSSAICaseC
	}
	return c
}

// WithAMDataSpecLiteral enables the rel19 handling of am-data changes and
// mobility restrictions.
func (h *RegistrationHandler) WithAMDataSpecLiteral(on bool) { h.amDataSpec = on }

// AMDataSpecLiteral reports whether rel19 am-data handling is enabled.
func (h *RegistrationHandler) AMDataSpecLiteral() bool { return h.amDataSpec }

// FetchAMDataForUpdate runs the strict Nudm_SDM_Get for ue, routed to its home
// UDM when roaming. Ref: TS 29.503 §5.2.2.2
func (h *RegistrationHandler) FetchAMDataForUpdate(ctx context.Context, ue *amfctx.UEContext) (*UDMAMSubscription, error) {
	r, ok := h.udm.(UDMAMDataRefresher)
	if !ok {
		return nil, errors.New("amf: udm client cannot refresh am-data")
	}
	return r.FetchAMDataForUpdate(ueRouteCtx(ctx, ue), ue.SUPI)
}

// IsCurrentUE reports whether ue is still the context the manager holds for its
// SUPI (false once removed or replaced by a new registration).
func (h *RegistrationHandler) IsCurrentUE(ue *amfctx.UEContext) bool {
	cur, ok := h.mgr.GetBySUPI(ue.SUPI)
	return ok && cur == ue
}
