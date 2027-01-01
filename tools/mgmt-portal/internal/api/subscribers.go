package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/francurieses/claudia-5gc/tools/mgmt-portal/internal/store"
	"github.com/go-chi/chi/v5"
)

// subscriberStore is the part of store.Store the subscriber routes use.
type subscriberStore interface {
	ListSubscribers(ctx context.Context) ([]store.Subscriber, error)
	GetSubscriber(ctx context.Context, supi string) (*store.Subscriber, error)
	UpsertSubscriber(ctx context.Context, sub store.SubscriberWrite, preserveSQN bool) error
	DeleteSubscriber(ctx context.Context, supi string) error
}

// subscribers returns the subscriber store, or nil when there is none.
func (d Deps) subscribers() subscriberStore {
	if d.Subscribers != nil {
		return d.Subscribers
	}
	if d.Store == nil {
		return nil
	}
	return d.Store
}

func (d Deps) handleListSubscribers(w http.ResponseWriter, r *http.Request) {
	st := d.subscribers()
	if st == nil {
		writeJSON(w, http.StatusOK, []store.Subscriber{})
		return
	}
	subs, err := st.ListSubscribers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if subs == nil {
		subs = []store.Subscriber{}
	}
	writeJSON(w, http.StatusOK, subs)
}

func (d Deps) handleGetSubscriber(w http.ResponseWriter, r *http.Request) {
	st := d.subscribers()
	if st == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	supi := chi.URLParam(r, "supi")
	sub, err := st.GetSubscriber(r.Context(), supi)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sub == nil {
		writeError(w, http.StatusNotFound, "subscriber not found")
		return
	}
	writeJSON(w, http.StatusOK, sub)
}

func (d Deps) handleCreateSubscriber(w http.ResponseWriter, r *http.Request) {
	st := d.subscribers()
	if st == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var sub store.SubscriberWrite
	if err := decodeJSON(r, &sub); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sub.SUPI == "" || sub.K == "" || sub.OPc == "" {
		writeError(w, http.StatusBadRequest, "supi, k, opc are required")
		return
	}
	if err := sub.ValidateKeys(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sub.AMF == "" {
		sub.AMF = "b9b9"
	}
	if sub.SQN == "" {
		sub.SQN = "000000000020"
	}
	if sub.AMBRUL == 0 {
		sub.AMBRUL = 100000
	}
	if sub.AMBRDL == 0 {
		sub.AMBRDL = 100000
	}
	if sub.Slices == nil {
		sub.Slices = []store.SNSSAI{}
	}
	if err := store.ValidateGPSIs(sub.GPSIs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := st.UpsertSubscriber(r.Context(), sub, false); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Derive sm-data for the new subscriber's slices (see syncSMData).
	d.syncSMData(r.Context(), sub.SUPI)
	writeJSON(w, http.StatusCreated, map[string]string{"supi": sub.SUPI})
}

func (d Deps) handleUpdateSubscriber(w http.ResponseWriter, r *http.Request) {
	st := d.subscribers()
	if st == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	supi := chi.URLParam(r, "supi")
	var sub store.SubscriberWrite
	if err := decodeJSON(r, &sub); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sub.SUPI = supi
	// An empty or absent k or opc keeps the stored value (reads never return them).
	if err := sub.ValidateKeys(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if sub.Slices == nil {
		sub.Slices = []store.SNSSAI{}
	}
	if err := store.ValidateGPSIs(sub.GPSIs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// preserveSQN: the SQN advances on every authentication; writing back the
	// value the form read would rewind it and break UERANSIM key derivation
	// (SMC integrity failure). See UpsertSubscriber.
	if err := st.UpsertSubscriber(r.Context(), sub, true); err != nil {
		if errors.Is(err, store.ErrSubscriberNotFound) {
			writeError(w, http.StatusNotFound, "subscriber not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Re-derive sm-data before the UE comes back: the slice set may have changed,
	// and the SMF reads sm-data on the next PDU session (see syncSMData).
	smSynced := d.syncSMData(r.Context(), supi)

	// Trigger NW-initiated deregistration so the UE re-registers and AMF re-fetches
	// subscription data (AllowedNSSAI) from UDM/UDR. Without this, a registered UE
	// would keep using the stale AllowedNSSAI from its existing in-memory context.
	// Best-effort: the DB update is already committed regardless of this outcome.
	deregistered := d.deregisterUE(r.Context(), supi)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"supi":           supi,
		"deregistered":   deregistered,
		"sm_data_synced": smSynced,
	})
}

// syncSMData asks the UDR to re-derive the subscriber's session management
// subscription data from the slices just written to subscription_am.
//
// The portal provisions slices by writing am-data straight to PostgreSQL, but
// sm-data (the per-slice DNN + subscribed default QoS the SMF reads over N10) is
// only generated by the UDR. Without this call a portal-added slice reaches the
// UE's Allowed NSSAI but has no DNNConfiguration, so the SMF silently falls back
// to OPERATOR_DEFAULT QoS. Deriving it in the UDR keeps the slice→QoS mapping in
// one place rather than duplicating it here.
//
// Best-effort, like deregisterUE: the am-data write is already committed, and a
// UDR that is down must not fail the provisioning request. Returns true when the
// UDR resynced.
func (d Deps) syncSMData(ctx context.Context, supi string) bool {
	if d.UDRBaseURL == "" || d.MTLSClient == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		d.UDRBaseURL+"/nudr-internal/v1/subscribers/"+supi+"/sync-sm-data", nil)
	if err != nil {
		return false
	}
	resp, err := d.MTLSClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// deregisterUE calls the AMF management API to initiate NW-initiated deregistration
// for the given SUPI. Returns true if the AMF accepted the request (UE was registered).
// Returns false if the UE was not registered or the AMF is unreachable.
func (d Deps) deregisterUE(ctx context.Context, supi string) bool {
	if d.AMFBaseURL == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		d.AMFBaseURL+"/amf/v1/ue-contexts/"+supi, nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusAccepted
}

func (d Deps) handleDeleteSubscriber(w http.ResponseWriter, r *http.Request) {
	st := d.subscribers()
	if st == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	supi := chi.URLParam(r, "supi")
	if err := st.DeleteSubscriber(r.Context(), supi); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
