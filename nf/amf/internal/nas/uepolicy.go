package nasmsg

// uepolicy.go - AMF relay of the UE policy container: downlink delivery of a
// container received with Namf_Communication_N1N2MessageTransfer (directly or
// stored for a CM-IDLE UE) and the uplink relay of the UE's answer.
//
// Ref: TS 23.502 §4.2.4.3; TS 24.501 §5.4.5, Annex D;
// docs/procedures/UEPolicyDelivery.md §7.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
)

const procUEPolicy = "UEPolicyDelivery"

// Cause "Protocol error, unspecified", the only cause of the UE policy section
// management result; any other value is treated as this one.
// Ref: TS 24.501 §D.6.3.
const updsCauseProtocolError = 111

// UEPolicyNotifier relays an uplink UE policy container to the consumer that
// subscribed for it (implemented by the inbound SBI server). It must not block;
// it returns false when the UE has no UPDP subscription.
// Ref: TS 29.518 §5.2.2.3.5.4.
type UEPolicyNotifier interface {
	NotifyUEPolicy(ctx context.Context, ue *amfctx.UEContext, container []byte) bool
}

// SetUEPolicyNotifier wires the Namf_Communication_N1MessageNotify producer.
func (h *Handler) SetUEPolicyNotifier(n UEPolicyNotifier) { h.uePolicyNotifier = n }

// UEPolicyPagingGuard is how long a stored UE policy container waits for the
// paged UE (the same bound as a pending PDU session release).
func (h *Handler) UEPolicyPagingGuard() time.Duration { return h.pagingGuard() }

// DeliverUEPolicy queues the delivery of container to a CM-CONNECTED UE on the
// UE serial queue, so the downlink NAS COUNT order holds. A UE that turned
// CM-IDLE (or started a registration) meanwhile gets the container stored and
// is paged. The transfer was already answered 200, so onDrop (may be nil) is
// called once if the container ends up not delivered: send failure, UE
// deregistered or context removed, paging guard expiry.
// Ref: TS 29.518 §5.2.2.3.1.2, §5.2.2.3.2; TS 24.501 §D.2.1.2.
func (h *Handler) DeliverUEPolicy(ctx context.Context, ue *amfctx.UEContext, container []byte, onDrop func(cause string)) {
	detached := context.WithoutCancel(ctx)
	ue.EnqueueSerial(func() {
		log := h.uePolicyLog(ue, "N1", "OUT", "TS 23.502 §4.2.4.3 step 3")
		drop := func(cause string) {
			log.Warn("accepted UE policy container not delivered", "result", "FAILURE", "cause", cause)
			if onDrop != nil {
				onDrop(cause)
			}
		}
		if ue.UEPolicyContextRemoved() {
			drop(amfctx.UEPolicyDropContextRemoved)
			return
		}
		if !ue.RegistrationOngoing() {
			ue.Lock()
			gone := ue.State == amfctx.GMMDeregistered || ue.State == amfctx.GMMDeregisteredInitiated
			ue.Unlock()
			if gone {
				drop(amfctx.UEPolicyDropContextRemoved)
				return
			}
			err := h.SendUEPolicyContainer(detached, ue, container)
			if err == nil {
				return
			}
			if !errors.Is(err, procedures.ErrNotConnected) {
				log.Warn("UE policy delivery failed", "result", "FAILURE", "error", err)
				drop(amfctx.UEPolicyDropContextRemoved)
				return
			}
		}
		p := &amfctx.StoredUEPolicy{Container: container, OnDrop: drop}
		if !ue.StoreUEPolicy(p, h.pagingGuard()) {
			// Another container is stored, or the context was just removed.
			drop(amfctx.UEPolicyDropContextRemoved)
			return
		}
		ue.Lock()
		idle := ue.CMState == amfctx.CMIdle
		ue.Unlock()
		if idle && h.pager != nil {
			if err := h.pager.SendPaging(ue); err != nil {
				log.Warn("paging for stored UE policy container failed", "interface", "N2",
					"result", "FAILURE", "error", err)
			}
		}
	})
}

// DeliverStoredUEPolicy queues the delivery of a stored container. It is a
// no-op while the UE is CM-IDLE, not registered or registering; the container
// then stays stored under its guard.
func (h *Handler) DeliverStoredUEPolicy(ue *amfctx.UEContext) {
	if !ue.HasStoredUEPolicy() {
		return
	}
	ue.EnqueueSerial(func() {
		if ue.RegStage() != amfctx.RegStageNone {
			return // sent after the REGISTRATION COMPLETE
		}
		ue.Lock()
		reachable := ue.CMState == amfctx.CMConnected &&
			ue.State != amfctx.GMMDeregistered && ue.State != amfctx.GMMDeregisteredInitiated
		ue.Unlock()
		if !reachable {
			return
		}
		p := ue.TakeStoredUEPolicy()
		if p == nil {
			return
		}
		if err := h.SendUEPolicyContainer(context.Background(), ue, p.Container); err != nil {
			h.uePolicyLog(ue, "N1", "OUT", "TS 23.502 §4.2.4.3 step 3").
				Warn("delivery of stored UE policy container failed - kept", "result", "FAILURE", "error", err)
			if !ue.StoreUEPolicy(p, h.pagingGuard()) && p.OnDrop != nil {
				p.OnDrop(amfctx.UEPolicyDropContextRemoved)
			}
		}
	})
}

// SendUEPolicyContainerSerial runs SendUEPolicyContainer on the UE serial queue
// and waits for its result. Must not be called from that queue.
func (h *Handler) SendUEPolicyContainerSerial(ctx context.Context, ue *amfctx.UEContext, container []byte) error {
	done := make(chan error, 1)
	detached := context.WithoutCancel(ctx)
	ue.EnqueueSerial(func() { done <- h.SendUEPolicyContainer(detached, ue, container) })
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("nas: send UE policy container: %w", ctx.Err())
	}
}

func (h *Handler) uePolicyLog(ue *amfctx.UEContext, iface, direction, specRef string) *slog.Logger {
	return h.logger.With(
		"nf", "AMF", "procedure", procUEPolicy,
		"amf_ue_ngap_id", ue.AMFUENGAPId, "supi", ue.SUPI,
		"interface", iface, "direction", direction, "spec_ref", specRef,
	)
}

// logUEPolicyReject logs every instruction of the UE policy section management
// result of a MANAGE UE POLICY COMMAND REJECT: LV-E holding, per PLMN, the
// number of results, the PLMN ID and 5-octet results (UPSC, failed instruction
// order, cause). Ref: TS 24.501 §D.5.3, §D.6.3.
func logUEPolicyReject(log *slog.Logger, ie []byte) {
	logged := false
	if len(ie) >= 2 {
		if n := int(binary.BigEndian.Uint16(ie)); n <= len(ie)-2 {
			for rest := ie[2 : 2+n]; len(rest) >= 4; {
				count, plmn := int(rest[0]), plmnString(rest[1:4])
				for rest = rest[4:]; count > 0 && len(rest) >= 5; count-- {
					log.Warn("MANAGE UE POLICY COMMAND REJECT received — UE rejected URSP delivery",
						"plmn", plmn,
						"upsc", binary.BigEndian.Uint16(rest),
						"instruction_order", binary.BigEndian.Uint16(rest[2:]),
						"cause", updsCauseProtocolError, "received_cause", rest[4],
						"result", "REJECT")
					rest, logged = rest[5:], true
				}
			}
		}
	}
	if !logged {
		log.Warn("MANAGE UE POLICY COMMAND REJECT received — UE rejected URSP delivery",
			"cause", updsCauseProtocolError, "detail", "malformed or empty result IE", "result", "REJECT")
	}
}

// plmnString renders the 3-octet PLMN ID. Ref: TS 24.501 §D.6.2 (TS 24.008 coding).
func plmnString(b []byte) string {
	mcc := fmt.Sprintf("%X%X%X", b[0]&0x0f, b[0]>>4, b[1]&0x0f)
	mnc := fmt.Sprintf("%X%X", b[2]&0x0f, b[2]>>4)
	if d := b[1] >> 4; d != 0x0f {
		mnc += fmt.Sprintf("%X", d)
	}
	return mcc + "-" + mnc
}
