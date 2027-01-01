package nasmsg

// sm_status_notify.go - AMF side of Nsmf_PDUSession_SMContextStatusNotify: the
// SMF released an SM context on its own, so the AMF drops its association for
// that PDU session. No SMF, N1 or N2 signalling results.
// Design: docs/procedures/SMContextStatusNotify.md §6.2, §7, §8.
//
// Ref: TS 29.502 §5.2.2.5.1; TS 23.502 §4.3.4.2 NOTE 7.

import (
	"context"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// resourceStatusReleased is ResourceStatus RELEASED (TS 29.502 §6.1.6.3.9).
const resourceStatusReleased = "RELEASED"

// HandleSMContextStatusNotify applies a status notification for psi. It returns
// false when the UE holds no PDU session psi subscribed with notifyID (stale or
// unknown: nothing changes). On RELEASED the session is removed, the T3592 and
// paging guards of this PSI only are stopped and the context is persisted.
// It runs outside the per-UE serial queue, which may be blocked in the very
// CreateSMContext that triggered the notification (TS 29.502 §5.2.2.2.1).
func (h *Handler) HandleSMContextStatusNotify(ctx context.Context, ue *amfctx.UEContext, psi uint8, notifyID, resourceStatus string) bool {
	ue.Lock()
	sess, ok := ue.PDUSessions[psi]
	if !ok || notifyID == "" || sess.NotifyID != notifyID {
		ue.Unlock()
		return false
	}
	if resourceStatus != resourceStatusReleased {
		ue.Unlock()
		return true
	}
	h.dropPDUSessionLocked(ue, psi, sess)
	ue.Unlock()
	h.reg.PersistUE(context.WithoutCancel(ctx), ue)
	return true
}

// dropPDUSessionLocked removes PDU session psi as long as it is still sess (the
// one the caller read), together with its pending paging release and the
// in-flight NW release that belongs to sess's SM context, stopping their guards.
// A newer session on the same PSI is left untouched. The caller holds ue.Lock.
func (h *Handler) dropPDUSessionLocked(ue *amfctx.UEContext, psi uint8, sess *amfctx.PDUSession) {
	if cur, ok := ue.PDUSessions[psi]; ok && cur != sess {
		return
	}
	delete(ue.PDUSessions, psi)
	ue.ClearPendingSMReleaseLocked(psi)
	key := pendingReleaseKey(ue.AMFUENGAPId, psi)
	if v, loaded := h.releaseSBICause.Load(key); loaded && v.(sliceReleaseCause).smContextRef == sess.SMFInstanceID {
		h.releaseSBICause.CompareAndDelete(key, v)
	}
	if v, loaded := h.pendingRelease.Load(key); loaded {
		st := v.(*pendingReleaseState)
		if st.smContextRef == sess.SMFInstanceID && h.pendingRelease.CompareAndDelete(key, v) && st.guard != nil {
			st.guard.Stop()
		}
	}
}
