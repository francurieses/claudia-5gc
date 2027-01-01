package procedures

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// ErrNotConnected is returned by the UE policy delivery path when the UE is
// CM-IDLE and cannot receive a downlink NAS message directly.
// The caller should log a warning and defer the delivery until the next
// Service Request or Periodic Registration Update.
var ErrNotConnected = errors.New("UE is CM-IDLE — UE policy delivery deferred until reconnection")

// FetchUEPolicyContainer fetches updated URSP rules from the PCF (N15) and returns
// the encoded UE policy container ready to be carried in a DL NAS TRANSPORT message
// (payload container type = UE policy container).
//
// The container is a MANAGE UE POLICY COMMAND per TS 24.501 Annex D; the AMF relays
// it transparently and does not interpret its contents.
//
// Returns ErrNotConnected if the UE is CM-IDLE.
// Returns (nil, polAssoID, nil) when the PCF has no policy to deliver.
// Ref: TS 23.502 §4.2.4.3, TS 29.525 §4.2.2.2
func FetchUEPolicyContainer(
	ctx context.Context,
	ue *amfctx.UEContext,
	pcf PCFClient,
	plmn string,
) (container []byte, polAssoID string, err error) {
	ue.Lock()
	cmState := ue.CMState
	supi := ue.SUPI
	ue.Unlock()

	if cmState == amfctx.CMIdle {
		return nil, "", ErrNotConnected
	}

	polAssoID, container, err = pcf.CreateUEPolicyAssociation(ctx, supi, plmn)
	if err != nil {
		return nil, "", fmt.Errorf("uce: PCF CreateUEPolicyAssociation: %w", err)
	}
	return container, polAssoID, nil
}

// ErrUEGone is returned by RefreshUEPolicy when the UE was deregistered while
// the association was created; the new association has been released.
var ErrUEGone = errors.New("UE deregistered during the UE policy association")

// uePolicyReleaseTimeout bounds the release of a replaced UE policy association
// (implementation value).
const uePolicyReleaseTimeout = 5 * time.Second

// RefreshUEPolicy creates a new UE policy association for a registered UE,
// stores its id on the context and releases the previous one, so none leaks. A
// PCF that already replaced it answers 404, which the client tolerates. An
// empty container means the PCF pushes the policy itself.
// Ref: TS 29.525 §4.2.2.1, §4.2.5; TS 23.502 §4.16.11
func RefreshUEPolicy(
	ctx context.Context,
	ue *amfctx.UEContext,
	pcf PCFClient,
	plmn string,
) (container []byte, polAssoID string, err error) {
	epoch, state := ue.UEPolicyAssocEpoch()
	container, polAssoID, err = FetchUEPolicyContainer(ctx, ue, pcf, plmn)
	if err != nil || polAssoID == "" {
		return container, polAssoID, err
	}
	ue.Lock()
	supi := ue.SUPI
	ue.Unlock()
	release := func(id, what string) {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), uePolicyReleaseTimeout)
		defer cancel()
		if derr := pcf.DeleteUEPolicyAssociation(rctx, id); derr != nil {
			slog.WarnContext(rctx, "release of the "+what+" UE policy association failed",
				"nf", "AMF", "procedure", "UEPolicyDelivery", "supi", supi,
				"interface", "N15", "direction", "OUT", "pol_asso_id", id,
				"result", "FAILURE", "error", derr, "spec_ref", "TS 29.525 §4.2.5")
		}
	}
	previous, stored := ue.StoreRefreshedUEPolicyAssoc(epoch, state, polAssoID)
	if !stored {
		release(polAssoID, "unused")
		return nil, "", fmt.Errorf("uce: refresh UE policy: %w", ErrUEGone)
	}
	if previous != "" && previous != polAssoID {
		release(previous, "replaced")
	}
	return container, polAssoID, nil
}
