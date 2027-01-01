package procedures

// configupdate.go - NAS contents of a subscribed NSSAI change: the CONFIGURATION
// UPDATE COMMAND and the NSSAI IEs of a registration update Accept.
// Ref: TS 24.501 §5.4.4.2, §5.5.1.3.4, Table 8.2.19.1.1; docs/procedures/SdmModificationNotification.md §6.2

import (
	"context"
	"slices"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

const (
	// maxConfiguredNSSAI is the maximum number of S-NSSAIs of a Configured NSSAI.
	// Ref: TS 24.501 §4.6.2.2
	maxConfiguredNSSAI = 16
	// cucACK / cucRED are the bits of the Configuration update indication IE.
	// Ref: TS 24.501 §9.11.3.18
	cucACK, cucRED = byte(0x01), byte(0x02)
	// nssciChanged is the NSSCI bit of the Network slicing indication IE.
	// Ref: TS 24.501 §9.11.3.36
	nssciChanged = byte(0x01)
)

// configuredNSSAI returns the Configured NSSAI of ue, nil for a roaming UE (its
// mapped S-NSSAIs are not built). The caller holds the UE lock.
func configuredNSSAI(ue *amfctx.UEContext, roaming bool) *nas.NSSAI {
	if roaming || len(ue.SubscribedNSSAI) == 0 {
		return nil
	}
	n := &nas.NSSAI{}
	for i, s := range ue.SubscribedNSSAI {
		if i == maxConfiguredNSSAI {
			break
		}
		n.SNSSAIs = append(n.SNSSAIs, toNASSNSSAI(s))
	}
	return n
}

// SubscriptionConfigUpdate builds the CONFIGURATION UPDATE COMMAND of a changed
// subscribed NSSAI from the stored UE context, and returns the Allowed NSSAI it
// carries (empty: no Allowed NSSAI IE, "registration requested"). Slices that
// failed NSSAA and are still subscribed are repeated as rejected NSSAI, because
// a new Configured NSSAI makes the UE delete them (TS 24.501 §4.6.2.2).
func (h *RegistrationHandler) SubscriptionConfigUpdate(ue *amfctx.UEContext) (*nas.ConfigurationUpdateCommand, []amfctx.SNSSAISubscribed) {
	roaming := ue.HomeRoute() != nil
	erNSSAI := h.UseExtendedRejectedNSSAI(ue)
	ue.Lock()
	defer ue.Unlock()
	indication, nssci := cucACK, nssciChanged
	allowed := append([]amfctx.SNSSAISubscribed(nil), capAllowedNSSAI(ue.AllowedNSSAI)...)
	cmd := &nas.ConfigurationUpdateCommand{
		ConfigUpdateIndication:   &indication,
		NetworkSlicingIndication: &nssci,
		ConfiguredNSSAI:          configuredNSSAI(ue, roaming),
	}
	if len(allowed) > 0 {
		n := buildAllowedNSSAI(allowed)
		cmd.AllowedNSSAI = &n
	} else {
		indication |= cucRED
	}
	var failed []amfctx.SNSSAISubscribed
	for _, s := range ue.RejectedNSSAI {
		if hasSubscribed(ue.SubscribedNSSAI, s) {
			failed = append(failed, s)
		}
	}
	if len(failed) > 0 {
		rejected, _ := NASRejectedNSSAI(failed)
		if erNSSAI {
			cmd.ExtendedRejectedNSSAI = nas.ExtendedRejectedNSSAIFromList(rejected)
		} else {
			cmd.RejectedNSSAI = rejected
		}
	}
	return cmd, allowed
}

// ApplyConfigUpdateToAccept adds the NSSAIs of a pending configuration update to
// a registration update Accept and marks the update as carried by it. Without a
// pending update the Accept is left untouched.
// Ref: TS 24.501 §5.5.1.3.4
func (h *RegistrationHandler) ApplyConfigUpdateToAccept(ue *amfctx.UEContext, ra *nas.RegistrationAccept) {
	roaming := ue.HomeRoute() != nil
	ue.Lock()
	defer ue.Unlock()
	if ue.ConfigUpdate == nil {
		return
	}
	cu := *ue.ConfigUpdate
	cu.InAccept = true
	ue.ConfigUpdate = &cu
	nssci := nssciChanged
	ra.NetworkSlicingIndication = &nssci
	if n := configuredNSSAI(ue, roaming); n != nil {
		ra.ConfiguredNSSAI = n
	}
	if len(ue.AllowedNSSAI) == 0 {
		ra.AllowedNSSAI = nil
	}
}

// ApplyConfigUpdateNSSAA sets what NSSAA owes a UE with a pending configuration
// update, before the ACCEPT is built (or on the CONFIGURATION UPDATE COMPLETE):
// PendingNSSAA is what is announced and then authenticated. requested is the
// Requested NSSAI of the request being answered, nil when there is none.
//
// With NSSAA support the slices newly subject to it and the requested ones not
// yet allowed become pending; EAP-failed and already PENDING ones are left to
// their own rules. Without it nothing is pending and a requested slice subject to
// NSSAA is rejected as not available.
// Ref: TS 23.501 §5.15.10; TS 24.501 §5.4.7.1, §5.5.1.3.4
func (h *RegistrationHandler) ApplyConfigUpdateNSSAA(ue *amfctx.UEContext, requested []amfctx.SNSSAISubscribed) {
	if h.nssaa == nil {
		return
	}
	h.DropNSSAAForUnsupportedUE(ue)
	ue.Lock()
	defer ue.Unlock()
	if ue.ConfigUpdate == nil {
		return
	}
	capable := ueSupportsNSSAA(ue)
	list := requested
	if capable {
		list = append(slices.Clone(ue.ConfigUpdate.NSSAA), requested...)
	} else {
		ue.PendingNSSAA = nil
	}
	for _, s := range list {
		sub, ok := findSlice(ue.SubscribedNSSAI, s)
		if !ok || !sub.SubjectToNSSAA || hasSubscribed(ue.AllowedNSSAI, s) {
			continue
		}
		switch {
		case !capable:
			if !hasSubscribed(ue.NotAvailableNSSAI, s) {
				ue.NotAvailableNSSAI = append(ue.NotAvailableNSSAI, s)
			}
		case !hasSubscribed(ue.RejectedNSSAI, s) && !hasSubscribed(ue.NSSAAPendingStatus, s):
			ue.PendingNSSAA = appendAllowed(ue.PendingNSSAA, sub)
		}
	}
}

// ResolveEmptyAllowedNSSAI decides what a registration update with a pending
// configuration update answers when the re-evaluation left no Allowed NSSAI. It
// runs the selection of the initial registration on the requested (nil: none in
// this request) else default S-NSSAIs. A nil result means the ACCEPT carries an
// Allowed NSSAI, or a Pending NSSAI for slices whose NSSAA follows the
// REGISTRATION COMPLETE; a UE without NSSAA support never gets the latter.
// Otherwise the registration is rejected with #62.
// Ref: TS 23.501 §5.15.5.2.1; TS 24.501 §5.5.1.3.4, §5.5.1.3.5 b)
func (h *RegistrationHandler) ResolveEmptyAllowedNSSAI(ctx context.Context, ue *amfctx.UEContext,
	requested []amfctx.SNSSAISubscribed) *NoNetworkSlicesError {
	notFailed := func(list []amfctx.SNSSAISubscribed) (out []amfctx.SNSSAISubscribed) {
		for _, s := range list {
			if !hasSubscribed(ue.RejectedNSSAI, s) {
				out = append(out, s)
			}
		}
		return out
	}
	h.applyAllowedNSSAISelection(ctx, ue, notFailed(requested), ue.SubscribedNSSAI, notFailed(ue.DefaultNSSAI))
	if !h.restrictNSSAAForUnsupportedUE(ctx, ue) {
		h.SplitPendingNSSAA(ue)
	}
	// After the restriction, which also looks at an earlier Requested NSSAI.
	if len(requested) == 0 {
		ue.NotAvailableNSSAI = nil
	}
	h.ApplyConfigUpdateNSSAA(ue, requested)
	ue.Lock()
	defer ue.Unlock()
	if len(ue.AllowedNSSAI) > 0 || len(ue.PendingNSSAA) > 0 {
		return nil
	}
	return &NoNetworkSlicesError{Rejected: rejectedNSSAIForRegistration(ue)}
}
