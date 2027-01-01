package context

// amdata.go - the parts of the Nudm_SDM am-data the AMF keeps to detect and
// apply a later change, and the small state the refresh needs on the UE.
// Ref: TS 29.503 §5.2.2.5, §6.1.6.2.4; docs/procedures/SdmModificationNotification.md

import (
	"sync"
	"sync/atomic"
)

// AMData holds the mobility restrictions of the UE's am-data. It is set only
// under the rel19 release profile; nil means "not tracked" (rel17).
// A nil pointer field means the attribute is absent, which differs from an
// empty list. Ref: TS 29.503 Table 6.1.6.2.4-1
type AMData struct {
	RATRestrictions             []string
	PrimaryRATRestrictions      *[]string
	AllowedRATs                 *[]string
	CoreNetworkTypeRestrictions []string // "5GC" is never stored
}

// SDMChange describes one accepted Nudm_SDM ModificationNotification, for
// logging only: the AMF re-fetches the data and never patches from it.
// Ref: TS 29.503 §5.2.2.5.2 NOTE 1; TS 29.571 §5.2.4.8-9
type SDMChange struct {
	SubscriptionID string
	Ops            []string
	Paths          []string
	IgnoredPaths   []string // paths of attributes the AMF does not apply
}

// sdmState is the refresh and release bookkeeping of a UE context.
type sdmState struct {
	refreshPending atomic.Bool
	// stale: a notified am-data change could not be applied yet.
	stale atomic.Bool

	relMu   sync.Mutex
	relAddr string // gNB of the N2 association being released
	relRAN  int64
	relSet  bool
}

// MarkSDMRefreshPending sets the refresh-pending flag and reports whether this
// call set it (false: a refresh is already queued, the notification coalesces).
func (u *UEContext) MarkSDMRefreshPending() bool {
	return u.sdm.refreshPending.CompareAndSwap(false, true)
}

// ClearSDMRefreshPending clears the flag, just before the Nudm_SDM_Get.
func (u *UEContext) ClearSDMRefreshPending() { u.sdm.refreshPending.Store(false) }

// SetAMDataStale records (or clears) that a notified am-data change was not
// applied, so that the next activity of the UE fetches it again.
func (u *UEContext) SetAMDataStale(v bool) { u.sdm.stale.Store(v) }

// AMDataStale reports a notified am-data change that was not applied.
func (u *UEContext) AMDataStale() bool { return u.sdm.stale.Load() }

// MarkN2Release records that a UE CONTEXT RELEASE COMMAND is outstanding for the
// association (gnbAddr, ranID). Ref: TS 38.413 §8.3.3
func (u *UEContext) MarkN2Release(gnbAddr string, ranID int64) {
	u.sdm.relMu.Lock()
	defer u.sdm.relMu.Unlock()
	u.sdm.relAddr, u.sdm.relRAN, u.sdm.relSet = gnbAddr, ranID, true
}

// ClearN2Release forgets the outstanding release (RELEASE COMPLETE received).
func (u *UEContext) ClearN2Release() {
	u.sdm.relMu.Lock()
	defer u.sdm.relMu.Unlock()
	u.sdm.relSet = false
}

// N2ReleaseOutstandingFor reports whether the release recorded by MarkN2Release
// concerns the given association. A new association makes it false.
func (u *UEContext) N2ReleaseOutstandingFor(gnbAddr string, ranID int64) bool {
	u.sdm.relMu.Lock()
	defer u.sdm.relMu.Unlock()
	return u.sdm.relSet && u.sdm.relAddr == gnbAddr && u.sdm.relRAN == ranID
}

// SDMSubscription returns the current Nudm_SDM subscription id ("" if none).
func (u *UEContext) SDMSubscription() string {
	u.sdmMu.Lock()
	defer u.sdmMu.Unlock()
	return u.SDMSubscriptionID
}

// GetBySDMSubscription returns the UE holding the Nudm_SDM subscription id.
func (m *Manager) GetBySDMSubscription(id string) (*UEContext, bool) {
	if id == "" {
		return nil, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ue := range m.uesBySUPI {
		if ue.SDMSubscription() == id {
			return ue, true
		}
	}
	return nil, false
}
