package context

// configupdate.go - the pending UE configuration update of a subscribed NSSAI
// change, its T3555 supervision and the hook run at the next N2 release.
// Ref: TS 23.502 §4.2.4.2; TS 24.501 §5.4.4; docs/procedures/SdmModificationNotification.md §5.3, §5.6

import (
	"slices"
	"sort"

	"github.com/francurieses/claudia-5gc/nf/amf/internal/store"
)

// ConfigUpdate is what is still to be done after a subscribed NSSAI change. It
// is immutable once stored: writers replace the pointer under the UE lock.
type ConfigUpdate struct {
	// CommandPending: the UE has not acknowledged the new NSSAIs yet.
	CommandPending bool
	// AwaitRegistration: no allowed slice was left and the UE has to register
	// again. Ref: TS 24.501 §5.4.4.4
	AwaitRegistration bool
	// WasIdle: no NG-RAN resources exist for the sessions on removed slices.
	WasIdle bool
	// Removed are the S-NSSAIs taken out of the Allowed NSSAI.
	Removed []SNSSAISubscribed
	// NSSAA are the removed slices to authenticate after the update.
	NSSAA []SNSSAISubscribed
	// InAccept: a REGISTRATION ACCEPT carrying the update awaits its COMPLETE.
	InAccept bool
}

// GetConfigUpdate returns a copy of the pending configuration update.
func (u *UEContext) GetConfigUpdate() (ConfigUpdate, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ConfigUpdate == nil {
		return ConfigUpdate{}, false
	}
	return *u.ConfigUpdate, true
}

// SetConfigUpdate stores (nil clears) the pending configuration update.
func (u *UEContext) SetConfigUpdate(c *ConfigUpdate) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ConfigUpdate = c
}

// SessionsOnRemovedSlices returns, in ascending order, the PDU sessions whose
// S-NSSAI was removed and is not (again) in the Allowed NSSAI.
func (u *UEContext) SessionsOnRemovedSlices() []uint8 {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ConfigUpdate == nil {
		return nil
	}
	has := func(list []SNSSAISubscribed, s SNSSAISubscribed) bool {
		return slices.ContainsFunc(list, func(x SNSSAISubscribed) bool { return x.SST == s.SST && x.SD == s.SD })
	}
	var out []uint8
	for psi, sess := range u.PDUSessions {
		if has(u.ConfigUpdate.Removed, sess.SNSSAI) && !has(u.AllowedNSSAI, sess.SNSSAI) {
			out = append(out, psi)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ArmUCUTimer (re)starts T3555; cmd is the command to retransmit.
// Ref: TS 24.501 §5.4.4.6 a)
func (u *UEContext) ArmUCUTimer(cmd any, expiries int, start func(gen uint64) TimerStopper) {
	u.ucuT.Arm(cmd, expiries, start)
}

// StopUCUTimer stops T3555 and invalidates callbacks already fired.
func (u *UEContext) StopUCUTimer() { u.ucuT.Stop() }

// UCUTimerCurrent returns the command and expiry count of generation gen.
func (u *UEContext) UCUTimerCurrent(gen uint64) (cmd any, expiries int, ok bool) {
	return u.ucuT.Current(gen)
}

// UCUTimerRunning reports whether T3555 is running.
func (u *UEContext) UCUTimerRunning() bool { return u.ucuT.Running() }

// UCUTimerCommand returns the command supervised by T3555, ok=false when T3555
// is not running.
func (u *UEContext) UCUTimerCommand() (any, bool) {
	cmd, _, ok := u.ucuT.State()
	return cmd, ok
}

// SetN2ReleasedHook sets (nil clears) the function run at the next release of
// the UE-associated N2 connection.
func (u *UEContext) SetN2ReleasedHook(f func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.n2Released = f
}

// TakeN2ReleasedHook is called when the N2 connection is released: it forgets
// the acknowledgements awaited on it and returns the hook (nil if none).
func (u *UEContext) TakeN2ReleasedHook() func() {
	u.mu.Lock()
	defer u.mu.Unlock()
	f := u.n2Released
	u.n2Released, u.otherCUCAcks = nil, 0
	return f
}

// NoteOtherCUCAck records that a CONFIGURATION UPDATE COMMAND of another
// procedure, sent while T3555 was not running, requests a COMPLETE.
func (u *UEContext) NoteOtherCUCAck() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.otherCUCAcks++
}

// ConsumeOtherCUCAck attributes a COMPLETE to such a command, if one is awaited.
// COMPLETE carries no identifier; the UE answers in order.
func (u *UEContext) ConsumeOtherCUCAck() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.otherCUCAcks == 0 {
		return false
	}
	u.otherCUCAcks--
	return true
}

func snssaiRecords(in []SNSSAISubscribed) []store.SNSSAIRecord {
	var out []store.SNSSAIRecord
	for _, s := range in {
		out = append(out, store.SNSSAIRecord{SST: s.SST, SD: s.SD, DNN: s.DNN, SubjectToNSSAA: s.SubjectToNSSAA})
	}
	return out
}

func snssaiFromRecords(in []store.SNSSAIRecord) []SNSSAISubscribed {
	var out []SNSSAISubscribed
	for _, s := range in {
		out = append(out, SNSSAISubscribed{SST: s.SST, SD: s.SD, DNN: s.DNN, SubjectToNSSAA: s.SubjectToNSSAA})
	}
	return out
}

func configUpdateRecord(c *ConfigUpdate) *store.ConfigUpdateRecord {
	if c == nil {
		return nil
	}
	return &store.ConfigUpdateRecord{CommandPending: c.CommandPending, AwaitRegistration: c.AwaitRegistration,
		WasIdle: c.WasIdle, Removed: snssaiRecords(c.Removed), NSSAA: snssaiRecords(c.NSSAA)}
}

func restoreConfigUpdate(r *store.ConfigUpdateRecord) *ConfigUpdate {
	if r == nil {
		return nil
	}
	return &ConfigUpdate{CommandPending: r.CommandPending, AwaitRegistration: r.AwaitRegistration,
		WasIdle: r.WasIdle, Removed: snssaiFromRecords(r.Removed), NSSAA: snssaiFromRecords(r.NSSAA)}
}
