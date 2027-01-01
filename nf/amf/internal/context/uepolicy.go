package context

// uepolicy.go - in-memory UE policy delivery state of a UE context: the UE
// policy container waiting for a CM-IDLE UE (with its paging guard), the
// N1N2MessageSubscribe subscriptions, the ordered queue of notifications to the
// consumer and the "registration message being processed" marker.
//
// Nothing here is persisted: the PCF starts a new delivery after an AMF restart.
//
// Ref: TS 23.502 §4.2.4.3; TS 29.518 §5.2.2.3; docs/procedures/UEPolicyDelivery.md §7.

import (
	"sync"
	"time"
)

// N1N2MessageTransferCause values of the failure notification of a stored UE
// policy container. Ref: TS 29.518 §6.1.6.3.6.
const (
	// UEPolicyDropNotResponding: the UE did not answer paging.
	UEPolicyDropNotResponding = "UE_NOT_RESPONDING"
	// UEPolicyDropContextRemoved (unspecified failure): the UE context was
	// removed, or the container could not be sent for another reason.
	UEPolicyDropContextRemoved = "FAILURE_CAUSE_UNSPECIFIED"
)

// maxN1Subscriptions bounds the subscriptions kept per UE (implementation
// bound, not a 3GPP value); the oldest one is dropped.
const maxN1Subscriptions = 8

// maxNotifyQueue bounds the notifications waiting per UE behind the one being
// sent (implementation bound, not a 3GPP value).
const maxNotifyQueue = 16

// StoredUEPolicy is a UE policy container waiting for the UE to be reachable.
type StoredUEPolicy struct {
	Container []byte
	// OnDrop is called once, outside every lock, when the container is discarded
	// undelivered; cause is one of the UEPolicyDrop* values. May be nil.
	OnDrop func(cause string)

	timer *time.Timer
}

// N1Subscription is one N1N2MessageSubscribe subscription.
// Ref: TS 29.518 §6.1.6.2.12.
type N1Subscription struct {
	ID          string
	Class       string
	CallbackURI string
}

type uePolicyState struct {
	mu      sync.Mutex
	stored  *StoredUEPolicy
	removed bool
	subs    []N1Subscription

	regBusy int

	queue    []func()
	draining bool

	// State of UEContext.PolicyAssociationID: assocEpoch moves on every release
	// and registration, assocReleased holds from a release to the next
	// registration.
	assocEpoch    uint64
	assocReleased bool
}

// StoreUEPolicy keeps p until it is taken, the guard expires (OnDrop with
// UE_NOT_RESPONDING) or the context is removed. It returns false, storing
// nothing, when a container is already stored or the context was removed.
// Ref: TS 29.518 §5.2.2.3.1.2 case A.
func (u *UEContext) StoreUEPolicy(p *StoredUEPolicy, guard time.Duration) bool {
	s := &u.uePolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed || s.stored != nil {
		return false
	}
	s.stored = p
	p.timer = time.AfterFunc(guard, func() {
		s.mu.Lock()
		mine := s.stored == p
		if mine {
			s.stored = nil
		}
		s.mu.Unlock()
		if mine && p.OnDrop != nil {
			p.OnDrop(UEPolicyDropNotResponding)
		}
	})
	return true
}

// HasStoredUEPolicy reports whether a container is stored.
func (u *UEContext) HasStoredUEPolicy() bool {
	u.uePolicy.mu.Lock()
	defer u.uePolicy.mu.Unlock()
	return u.uePolicy.stored != nil
}

// TakeStoredUEPolicy removes and returns the stored container (nil when none)
// and cancels its guard; OnDrop is not called.
func (u *UEContext) TakeStoredUEPolicy() *StoredUEPolicy {
	s := &u.uePolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.stored
	s.stored = nil
	if p != nil && p.timer != nil {
		p.timer.Stop()
	}
	return p
}

// dropUEPolicy marks the context removed: the stored container is discarded
// with one OnDrop and the subscriptions go with the context.
func (u *UEContext) dropUEPolicy() {
	s := &u.uePolicy
	s.mu.Lock()
	s.removed = true
	s.subs = nil
	p := s.stored
	s.stored = nil
	if p != nil && p.timer != nil {
		p.timer.Stop()
	}
	s.mu.Unlock()
	if p != nil && p.OnDrop != nil {
		p.OnDrop(UEPolicyDropContextRemoved)
	}
}

// AddN1Subscription records sub; false when the context was removed.
func (u *UEContext) AddN1Subscription(sub N1Subscription) bool {
	s := &u.uePolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return false
	}
	s.subs = append(s.subs, sub)
	if len(s.subs) > maxN1Subscriptions {
		s.subs = append([]N1Subscription(nil), s.subs[1:]...)
	}
	return true
}

// RemoveN1Subscription deletes the subscription id; false when unknown.
func (u *UEContext) RemoveN1Subscription(id string) bool {
	s := &u.uePolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sub := range s.subs {
		if sub.ID == id {
			s.subs = append(s.subs[:i:i], s.subs[i+1:]...)
			return true
		}
	}
	return false
}

// N1SubscriptionFor returns the newest subscription of the N1 message class.
func (u *UEContext) N1SubscriptionFor(class string) (N1Subscription, bool) {
	s := &u.uePolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.subs) - 1; i >= 0; i-- {
		if s.subs[i].Class == class {
			return s.subs[i], true
		}
	}
	return N1Subscription{}, false
}

// EnqueueNotify runs f after every previously enqueued notification of this UE.
// The queue is separate from the NAS serial queue, so a slow consumer never
// blocks NAS processing. It returns false, dropping f, when maxNotifyQueue
// notifications are already waiting.
func (u *UEContext) EnqueueNotify(f func()) bool {
	s := &u.uePolicy
	s.mu.Lock()
	if len(s.queue) >= maxNotifyQueue {
		s.mu.Unlock()
		return false
	}
	s.queue = append(s.queue, f)
	if s.draining {
		s.mu.Unlock()
		return true
	}
	s.draining = true
	s.mu.Unlock()
	go func() {
		for {
			s.mu.Lock()
			if len(s.queue) == 0 {
				s.draining = false
				s.mu.Unlock()
				return
			}
			next := s.queue[0]
			s.queue = s.queue[1:]
			s.mu.Unlock()
			next()
		}
	}()
	return true
}

// UEPolicyContextRemoved reports whether the context was removed.
func (u *UEContext) UEPolicyContextRemoved() bool {
	u.uePolicy.mu.Lock()
	defer u.uePolicy.mu.Unlock()
	return u.uePolicy.removed
}

// UEPolicyAssocEpoch is taken before a UE policy association is created, for
// StoreRefreshedUEPolicyAssoc.
func (u *UEContext) UEPolicyAssocEpoch() (epoch uint64, state GMM5State) {
	u.Lock()
	defer u.Unlock()
	u.uePolicy.mu.Lock()
	defer u.uePolicy.mu.Unlock()
	return u.uePolicy.assocEpoch, u.State
}

// MarkUEPolicyAssocReleased records that the UE policy association is being
// released (deregistration), so a Create still in flight is not stored.
func (u *UEContext) MarkUEPolicyAssocReleased() { u.markUEPolicyAssoc(true) }

// MarkUEPolicyAssocRegistered records that a registration set the association.
func (u *UEContext) MarkUEPolicyAssocRegistered() { u.markUEPolicyAssoc(false) }

func (u *UEContext) markUEPolicyAssoc(released bool) {
	u.uePolicy.mu.Lock()
	defer u.uePolicy.mu.Unlock()
	u.uePolicy.assocEpoch++
	u.uePolicy.assocReleased = released
}

// StoreRefreshedUEPolicyAssoc stores id, the association created since
// UEPolicyAssocEpoch returned epoch and before, and returns the replaced one.
// It stores nothing and returns false when the UE was deregistered or removed,
// or the association was released or re-created by a registration meanwhile.
// Ref: TS 23.502 §4.2.2.3.2 step 6a.
func (u *UEContext) StoreRefreshedUEPolicyAssoc(epoch uint64, before GMM5State, id string) (previous string, ok bool) {
	deregistering := func(s GMM5State) bool { return s == GMMDeregistered || s == GMMDeregisteredInitiated }
	u.Lock()
	defer u.Unlock()
	s := &u.uePolicy
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed || s.assocReleased || s.assocEpoch != epoch || (deregistering(u.State) && !deregistering(before)) {
		return "", false
	}
	previous, u.PolicyAssociationID = u.PolicyAssociationID, id
	return previous, true
}

// BeginRegistrationMessage marks a registration NAS message as being processed;
// the returned function ends the mark.
func (u *UEContext) BeginRegistrationMessage() (end func()) {
	s := &u.uePolicy
	s.mu.Lock()
	s.regBusy++
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		s.regBusy--
		s.mu.Unlock()
	}
}

// RegistrationOngoing reports whether an initial, mobility or periodic
// registration is ongoing: a registration message is being processed or the AMF
// waits for the UE's answer to one (up to the REGISTRATION COMPLETE). A failed
// or aborted registration ends both, so it never stays ongoing.
// Ref: TS 29.518 §5.2.2.3.1.2; TS 24.501 §5.5.1.2.4.
func (u *UEContext) RegistrationOngoing() bool {
	u.uePolicy.mu.Lock()
	busy := u.uePolicy.regBusy > 0
	u.uePolicy.mu.Unlock()
	return busy || u.RegStage() != RegStageNone
}
