// ue_policy_delivery.go is the delivery engine of the UE policy: it pushes the
// MANAGE UE POLICY COMMAND through the AMF and supervises it with T3501.
//
// One delivery exists per SUPI. Its goroutine subscribes to the UPDP N1
// messages (Namf_Communication_N1N2MessageSubscribe), transfers the command
// (N1N2MessageTransfer), retries within bounds and retransmits on T3501 expiry.
// The answer of the UE and the transfer failure notification arrive on the PCF
// callback handlers (ue_policy_callback.go). State is in memory; the engine
// lock is never held across an SBI call.
//
// Ref: TS 23.502 §4.2.4.3, TS 29.525 §4.2.2, TS 29.518 §5.2.2.3,
// TS 24.501 Annex D, docs/procedures/UEPolicyDelivery.md.

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// Procedure labels and clauses of the delivery.
const (
	procUEPolicyDelivery = "UEPolicyDelivery"
	ifaceNamf            = "Namf"

	specUEPolicyTransfer  = "TS 29.525 §4.2.2.2.1.0; TS 29.518 §5.2.2.3.1"
	specUEPolicySubscribe = "TS 29.518 §5.2.2.3.3.1"
	specUEPolicyUnsub     = "TS 29.525 §4.2.5; TS 29.518 §5.2.2.3.4.1"
	specUEPolicyResult    = "TS 24.501 §D.2.1.3, §D.2.1.4; TS 29.518 §5.2.2.3.5.4"
	specUEPolicyFailure   = "TS 29.518 §5.2.2.3.2"
	specT3501             = "TS 24.501 §D.2.1.5"
	specUEPolicySize      = "TS 29.525 §4.2.2.2.1.0; TS 23.502 §4.2.4.3 NOTE 1"
)

const (
	// ptiFirst and ptiLast bound the PTI values of network-requested UE policy
	// procedures. Ref: TS 24.501 §D.1.2.
	ptiFirst byte = 0x80
	ptiLast  byte = 0xFE
	// t3501MaxRetransmissions is the number of T3501 expiries that retransmit
	// the command; the next one aborts. Ref: TS 24.501 §D.2.1.5 a).
	t3501MaxRetransmissions = 4
	// maxRetryAfter is the longest errInfo.retryAfter the PCF waits for; a
	// longer one ends the delivery (the next Create sends the policy).
	maxRetryAfter = 5 * time.Minute
)

// amfBusy reports whether a 409 cause says that the AMF is busy with the UE for
// a while; such a transfer is retried within a time budget, not a count.
// Ref: TS 29.518 §5.2.2.3.1.2.
func amfBusy(status int, cause string) bool {
	if status != http.StatusConflict {
		return false
	}
	switch cause {
	case "TEMPORARY_REJECT_REGISTRATION_ONGOING", "TEMPORARY_REJECT_HANDOVER_ONGOING",
		"HIGHER_PRIORITY_REQUEST_ONGOING":
		return true
	}
	return false
}

// Delivery states reported by UEPolicyDeliveryStatus.
const (
	UEPolicyInProgress  = "in progress"
	UEPolicyDelivered   = "delivered"
	UEPolicyUndelivered = "undelivered"
	UEPolicyRejected    = "rejected"
	UEPolicyAborted     = "aborted"
)

// deliveryPhase is what the goroutine of a delivery is waiting for.
type deliveryPhase int

const (
	phaseSending   deliveryPhase = iota // an SBI request is outstanding
	phaseRetry                          // waiting to retry a failed request
	phaseSupervise                      // T3501 is running
)

// UEPolicyDeliveryStatus is a snapshot of the latest delivery of a SUPI.
//
// oapi: none in-memory PCF delivery status, never serialised
type UEPolicyDeliveryStatus struct {
	State     string
	PTI       byte
	PolAssoID string
}

// ptiPool allocates the PTIs of one UE in sequence and keeps a PTI out of use
// after its procedure ended. Ref: TS 24.501 §D.1.2, §D.2.1.3, §D.2.1.4.
type ptiPool struct {
	next byte
	held map[byte]time.Time // PTI -> end of the hold
}

// alloc returns the next free PTI, or false when every value is held.
func (p *ptiPool) alloc(now time.Time) (byte, bool) {
	if p.next < ptiFirst || p.next > ptiLast {
		p.next = ptiFirst
	}
	for i := 0; i <= int(ptiLast-ptiFirst); i++ {
		v := p.next
		if p.next++; p.next > ptiLast {
			p.next = ptiFirst
		}
		if !now.Before(p.held[v]) {
			delete(p.held, v)
			return v, true
		}
	}
	return 0, false
}

// hold keeps pti out of use until the given time.
func (p *ptiPool) hold(pti byte, until time.Time) {
	if p.held == nil {
		p.held = make(map[byte]time.Time)
	}
	p.held[pti] = until
}

// ueDelivery is one delivery of a UE policy container. All fields except the
// channels and supi are protected by uePolicyEngine.mu.
type ueDelivery struct {
	supi, polAssoID, amfID string
	corrID                 string
	n1URI, failureURI      string // PCF callback URIs
	container              []byte // starts with the PTI

	state    string
	phase    deliveryPhase
	deadline time.Time // end of the retry wait or of T3501
	retries  int
	expiries int

	busySince time.Time // first of the latest unbroken run of busy AMF rejections
	// acceptedStatus is 200 or 202 while the latest transfer is accepted.
	acceptedStatus int

	subscribed     bool // a subscription exists for the current association
	resubscribeNow bool // adoption: subscribe without waiting for a transfer

	// dataURIs and earlyFailures belong to the current association only.
	dataURIs      map[string]bool   // Location of each 202 answer
	earlyFailures map[string]string // failure notifications that overtook the 202

	kick chan struct{} // state changed (buffered)
	done chan struct{} // closed when the delivery is finished
}

func (d *ueDelivery) active() bool { return d != nil && d.state == UEPolicyInProgress }

func (d *ueDelivery) pti() byte {
	if len(d.container) == 0 {
		return 0
	}
	return d.container[0]
}

// amfSubscription is the N1 message subscription of the PCF for one UE.
type amfSubscription struct{ uri string }

// ueDeliveryState is the per-SUPI state. It outlives the association so that
// the PTI hold is kept.
type ueDeliveryState struct {
	ptis      ptiPool
	polAssoID string // latest push association; "" once deleted
	current   *ueDelivery
	sub       *amfSubscription
	// notBefore is the end of the retryAfter the AMF gave for this UE: no
	// transfer before it. Ref: TS 29.525 §4.2.2.2.1.0.
	notBefore time.Time
}

// throttle records a retryAfter of the AMF.
func (u *ueDeliveryState) throttle(retryAfter time.Duration) {
	if t := time.Now().Add(retryAfter); retryAfter > 0 && t.After(u.notBefore) {
		u.notBefore = t
	}
}

// uePolicyEngine owns the deliveries and their goroutines.
type uePolicyEngine struct {
	s      *Server
	ctx    context.Context // server lifetime
	cancel context.CancelFunc
	wg     sync.WaitGroup

	disc   NFDiscoverer
	client *http.Client
	// ptiStart gives the first PTI of a UE; replaced in tests.
	ptiStart func() byte

	mu     sync.Mutex
	closed bool
	ues    map[string]*ueDeliveryState
}

func newUEPolicyEngine(s *Server) *uePolicyEngine {
	ctx, cancel := context.WithCancel(context.Background())
	return &uePolicyEngine{s: s, ctx: ctx, cancel: cancel, ues: make(map[string]*ueDeliveryState),
		ptiStart: randomPTI}
}

// randomPTI is the first PTI of a UE: after a PCF restart a fixed start would
// make the UE take a new command for a repeat. Ref: TS 24.501 §D.2.1.6 e).
func randomPTI() byte {
	var b [1]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return ptiFirst + b[0]%(ptiLast-ptiFirst+1)
}

// WithAMFDiscovery wires the NRF discovery and the mTLS client the PCF uses to
// reach the serving AMF. Call it before Start. Without it a push ends as
// undelivered.
func (s *Server) WithAMFDiscovery(d NFDiscoverer, client *http.Client) {
	s.uePolicy.disc, s.uePolicy.client = d, client
}

// UEPolicyDeliveryStatus returns the latest delivery of supi; false when the
// SUPI has none (never pushed, or its association was deleted).
func (s *Server) UEPolicyDeliveryStatus(supi string) (UEPolicyDeliveryStatus, bool) {
	e := s.uePolicy
	e.mu.Lock()
	defer e.mu.Unlock()
	ue := e.ues[supi]
	if ue == nil || ue.current == nil {
		return UEPolicyDeliveryStatus{}, false
	}
	d := ue.current
	return UEPolicyDeliveryStatus{State: d.state, PTI: d.pti(), PolAssoID: d.polAssoID}, true
}

// CloseUEPolicyDelivery ends every delivery and waits for the goroutines.
// Start calls it on shutdown; it is safe to call more than once.
func (s *Server) CloseUEPolicyDelivery() {
	e := s.uePolicy
	var logs []func()
	e.mu.Lock()
	e.closed = true
	for _, ue := range e.ues {
		if ue.current.active() {
			logs = append(logs, e.finishLocked(ue, ue.current, UEPolicyUndelivered, "PCF_SHUTDOWN", specUEPolicyTransfer))
		}
	}
	e.mu.Unlock()
	for _, f := range logs {
		f()
	}
	e.cancel()
	e.wg.Wait()
}

func (e *uePolicyEngine) t3501() time.Duration {
	if v := e.s.cfg.UEPolicyDelivery.T3501; v > 0 {
		return v
	}
	return config.DefaultT3501
}

func (e *uePolicyEngine) retryLimit() int {
	if v := e.s.cfg.UEPolicyDelivery.RetryLimit; v > 0 {
		return v
	}
	return config.DefaultUEPolicyRetryLimit
}

func (e *uePolicyEngine) retryBackoff() time.Duration {
	if v := e.s.cfg.UEPolicyDelivery.RetryBackoff; v > 0 {
		return v
	}
	return config.DefaultUEPolicyRetryBackoff
}

func (e *uePolicyEngine) busyBudget() time.Duration {
	if v := e.s.cfg.UEPolicyDelivery.BusyRetryBudget; v > 0 {
		return v
	}
	return config.DefaultUEPolicyBusyRetryBudget
}

func (e *uePolicyEngine) maxPolicySize() int {
	if v := e.s.cfg.UEPolicyDelivery.MaxPolicySize; v > 0 {
		return v
	}
	return config.DefaultMaxUEPolicySize
}

// goLocked runs f in a tracked goroutine. The caller holds e.mu.
func (e *uePolicyEngine) goLocked(f func()) {
	if e.closed {
		return
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		f()
	}()
}

func (e *uePolicyEngine) log(supi, corrID string, pti byte, direction, specRef string) *slog.Logger {
	base := logging.NewProcedureLogger(logging.WithCorrelationID(e.ctx, corrID), e.s.baseLogger, procUEPolicyDelivery)
	l := dirLog(base, ifaceNamf, direction, specRef).With("supi", supi)
	if pti != 0 {
		l = l.With("pti", int(pti))
	}
	return l
}

// finishLocked ends an active delivery: it holds the PTI, counts the outcome
// once and returns the function that logs it (call it without the lock).
func (e *uePolicyEngine) finishLocked(ue *ueDeliveryState, d *ueDelivery, state, cause, specRef string) func() {
	if !d.active() {
		return func() {}
	}
	d.state = state
	if d.pti() != 0 {
		ue.ptis.hold(d.pti(), time.Now().Add(e.t3501()))
	}
	close(d.done)
	result := "FAILURE"
	switch state {
	case UEPolicyDelivered:
		result = "OK"
	case UEPolicyRejected:
		result = "REJECT"
	}
	metrics.ProcedureTotal.WithLabelValues("PCF", procUEPolicyDelivery, result).Inc()
	supi, corrID, pti, polAssoID := d.supi, d.corrID, d.pti(), d.polAssoID
	return func() {
		l := e.log(supi, corrID, pti, dirOut, specRef).With("pol_asso_id", polAssoID, "result", result)
		if cause != "" {
			l = l.With("cause", cause)
		}
		switch state {
		case UEPolicyDelivered:
			l.Info("UE policy delivered")
		case UEPolicyRejected:
			l.Warn("UE policy rejected by the UE, not repeated")
		case UEPolicyAborted:
			l.Info("UE policy delivery aborted")
		default:
			l.Warn("UE policy undelivered, it is sent at the next Create")
		}
	}
}

// uePolicyPush is the input of a push mode Create.
type uePolicyPush struct {
	supi, polAssoID, amfID string
	corrID                 string
	n1URI, failureURI      string
	container              []byte // encoded with any PTI; nil = no policy
}

// prepare records the association of a push mode Create and decides between a
// new delivery and adopting the one in progress. It returns the function that
// starts the work; the caller runs it after the 201 is written.
// Ref: docs/procedures/UEPolicyDelivery.md §5.
func (e *uePolicyEngine) prepare(p uePolicyPush) (start func()) {
	var logs []func()
	defer func() {
		for _, f := range logs {
			f()
		}
	}()
	e.mu.Lock()
	defer e.mu.Unlock()

	ue := e.ues[p.supi]
	if ue == nil {
		ue = &ueDeliveryState{ptis: ptiPool{next: e.ptiStart()}}
		e.ues[p.supi] = ue
	}
	ue.polAssoID = p.polAssoID
	cur := ue.current

	if len(p.container) == 0 {
		if cur.active() {
			logs = append(logs, e.finishLocked(ue, cur, UEPolicyAborted, "NO_UE_POLICY", specUEPolicyTransfer))
		}
		ue.current = nil
		e.dropSubscriptionLocked(ue, p.supi, p.corrID)
		return func() {}
	}

	if cur.active() && cur.amfID == p.amfID && bytes.Equal(cur.container[1:], p.container[1:]) {
		// Adoption: what was sent or is in flight for the replaced association
		// no longer counts, the AMF may have a new UE context.
		cur.polAssoID, cur.corrID = p.polAssoID, p.corrID
		cur.n1URI, cur.failureURI = p.n1URI, p.failureURI
		cur.subscribed, cur.resubscribeNow = false, true
		cur.retries, cur.expiries, cur.busySince = 0, 0, time.Time{}
		clear(cur.dataURIs)
		clear(cur.earlyFailures)
		if cur.phase != phaseSending { // else decided when the answer arrives
			e.carryOverLocked(ue, cur)
		}
		return func() {
			select {
			case cur.kick <- struct{}{}:
			default:
			}
		}
	}

	if cur.active() {
		logs = append(logs, e.finishLocked(ue, cur, UEPolicyAborted, "SUPERSEDED", specUEPolicyTransfer))
	}
	d := &ueDelivery{
		supi: p.supi, polAssoID: p.polAssoID, amfID: p.amfID, corrID: p.corrID,
		n1URI: p.n1URI, failureURI: p.failureURI,
		container: bytes.Clone(p.container), state: UEPolicyInProgress,
		dataURIs: map[string]bool{}, earlyFailures: map[string]string{},
		kick: make(chan struct{}, 1), done: make(chan struct{}),
	}
	ue.current = d
	undelivered := func(cause, specRef string) func() {
		logs = append(logs, e.finishLocked(ue, d, UEPolicyUndelivered, cause, specRef))
		return func() {}
	}
	d.container[0] = 0
	if len(d.container) > e.maxPolicySize() { // never split
		return undelivered("UE_POLICY_TOO_LARGE", specUEPolicySize)
	}
	pti, ok := ue.ptis.alloc(time.Now())
	if !ok {
		return undelivered("NO_FREE_PTI", specUEPolicyTransfer)
	}
	d.container[0] = pti
	if e.closed {
		return undelivered("PCF_SHUTDOWN", specUEPolicyTransfer)
	}
	if time.Now().Before(ue.notBefore) { // delayed, not dropped
		d.phase, d.deadline = phaseRetry, ue.notBefore
	}
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.goLocked(func() { e.run(d) })
	}
}

// carryOverLocked schedules an adopted delivery, or one whose answer belongs to
// a replaced association. After a 200 the command went to the UE and T3501
// restarts; otherwise (202, stored on a possibly replaced UE context, or not
// accepted) it is transferred again as soon as retryAfter allows.
func (e *uePolicyEngine) carryOverLocked(ue *ueDeliveryState, d *ueDelivery) {
	now := time.Now()
	if d.acceptedStatus == http.StatusOK {
		d.phase, d.deadline = phaseSupervise, now.Add(e.t3501())
		return
	}
	d.phase, d.deadline = phaseRetry, now
	if ue.notBefore.After(now) {
		d.deadline = ue.notBefore
	}
}

// release ends the delivery of a deleted (or legacy-replaced) association.
// polAssoID "" matches any. The returned function unsubscribes; the caller runs
// it after its response. Ref: TS 29.525 §4.2.5.
func (e *uePolicyEngine) release(supi, polAssoID, corrID string) (unsubscribe func()) {
	e.mu.Lock()
	ue := e.ues[supi]
	if ue == nil || (polAssoID != "" && ue.polAssoID != polAssoID) {
		e.mu.Unlock()
		return func() {}
	}
	logDone := func() {}
	if ue.current.active() {
		logDone = e.finishLocked(ue, ue.current, UEPolicyAborted, "ASSOCIATION_RELEASED", specUEPolicyUnsub)
	}
	ue.current, ue.polAssoID = nil, ""
	e.mu.Unlock()
	logDone()
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		// A Create may have arrived meanwhile: keep its subscription.
		if ue.current == nil {
			e.dropSubscriptionLocked(ue, supi, corrID)
		}
	}
}

func (e *uePolicyEngine) dropSubscriptionLocked(ue *ueDeliveryState, supi, corrID string) {
	if sub := ue.sub; sub != nil {
		ue.sub = nil
		e.goLocked(func() { e.unsubscribe(supi, corrID, sub.uri) })
	}
}

// run drives one delivery until it is finished or the server stops.
func (e *uePolicyEngine) run(d *ueDelivery) {
	e.mu.Lock()
	send := d.phase != phaseRetry // a delayed delivery waits first
	e.mu.Unlock()
	for {
		if send {
			e.attempt(d)
		}
		e.mu.Lock()
		if !d.active() {
			e.mu.Unlock()
			return
		}
		resubscribe := d.resubscribeNow && d.phase == phaseSupervise
		wait := time.Until(d.deadline)
		e.mu.Unlock()
		if resubscribe {
			e.resubscribe(d)
			send = false
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-e.ctx.Done():
			timer.Stop()
			return
		case <-d.done:
			timer.Stop()
			return
		case <-d.kick:
			timer.Stop()
			send = false
		case <-timer.C:
			send = e.expire(d)
		}
	}
}

// expire handles the end of the retry wait or of T3501 and reports whether the
// command is to be sent. Ref: TS 24.501 §D.2.1.5 a).
func (e *uePolicyEngine) expire(d *ueDelivery) bool {
	e.mu.Lock()
	// The deadline moves when the delivery is adopted while the timer fires.
	if !d.active() || time.Now().Before(d.deadline) {
		e.mu.Unlock()
		return false
	}
	if d.phase != phaseSupervise {
		e.mu.Unlock()
		return true
	}
	d.expiries++
	if d.expiries > t3501MaxRetransmissions {
		logDone := e.finishLocked(e.ues[d.supi], d, UEPolicyUndelivered, "T3501_EXPIRED", specT3501)
		e.mu.Unlock()
		logDone()
		return false
	}
	n, corrID, pti := d.expiries, d.corrID, d.pti()
	e.mu.Unlock()
	e.log(d.supi, corrID, pti, dirOut, specT3501).Info("T3501 expired, retransmitting", "expiry", n)
	return true
}

// attempt discovers the AMF, subscribes if needed and transfers the command.
// Its results count only while the association it was started for is current.
func (e *uePolicyEngine) attempt(d *ueDelivery) {
	e.mu.Lock()
	if !d.active() {
		e.mu.Unlock()
		return
	}
	d.phase = phaseSending
	clear(d.earlyFailures)
	req := *d // snapshot: container and supi never change
	if !req.subscribed {
		d.resubscribeNow = false
	}
	e.mu.Unlock()
	ctx := logging.WithCorrelationID(e.ctx, req.corrID)

	root, err := e.resolveAMF(ctx, req.amfID)
	if err != nil {
		e.retry(d, req.polAssoID, transferResult{problem: "AMF_DISCOVERY_FAILED"}, err)
		return
	}
	if !req.subscribed {
		if err := e.subscribe(ctx, d, req.polAssoID, root, req.n1URI); err != nil {
			e.retry(d, req.polAssoID, transferResult{problem: "SUBSCRIBE_FAILED"}, err)
			return
		}
	}
	e.mu.Lock()
	send := d.active() && d.polAssoID == req.polAssoID
	if d.active() && !send {
		e.carryOverLocked(e.ues[d.supi], d)
	}
	e.mu.Unlock()
	if !send {
		return
	}

	res, err := e.transfer(ctx, root, req.supi, req.failureURI, req.container)
	switch {
	case err != nil:
		e.retry(d, req.polAssoID, transferResult{problem: "TRANSPORT_ERROR"}, err)
	case res.status == http.StatusOK || res.status == http.StatusAccepted:
		e.accepted(d, req.polAssoID, res)
	case retryableStatus(res.status):
		e.retry(d, req.polAssoID, res, nil)
	default:
		e.mu.Lock()
		ue := e.ues[d.supi]
		ue.throttle(res.retryAfter) // holds for the UE, also on a stale answer
		if !e.staleLocked(d, req.polAssoID, res.status) {
			logDone := e.finishLocked(ue, d, UEPolicyUndelivered, res.cause(), specUEPolicyTransfer)
			e.mu.Unlock()
			logDone()
			return
		}
		e.mu.Unlock()
	}
}

// staleLocked reports whether an answer must not be applied: the delivery is
// finished, or was adopted since the request was sent. An adopted delivery is
// rescheduled; a stale 200 still means that the command went to the UE.
func (e *uePolicyEngine) staleLocked(d *ueDelivery, polAssoID string, status int) bool {
	if !d.active() {
		return true
	}
	if d.polAssoID == polAssoID {
		return false
	}
	if status == http.StatusOK {
		d.acceptedStatus = status
	}
	e.carryOverLocked(e.ues[d.supi], d)
	return true
}

// retryableStatus reports whether a Transfer status is retried: 409, 429 and
// 5xx except 504 (UE not reachable). Ref: TS 29.525 §4.2.2.2.1.0.
func retryableStatus(status int) bool {
	return status == http.StatusConflict || status == http.StatusTooManyRequests ||
		(status >= 500 && status != http.StatusGatewayTimeout)
}

// accepted starts T3501 for a 200 or 202 answer. Ref: TS 24.501 §D.2.1.2.
func (e *uePolicyEngine) accepted(d *ueDelivery, polAssoID string, res transferResult) {
	e.mu.Lock()
	if e.staleLocked(d, polAssoID, res.status) {
		e.mu.Unlock()
		return
	}
	d.phase, d.retries, d.busySince = phaseSupervise, 0, time.Time{}
	d.acceptedStatus = res.status
	d.deadline = time.Now().Add(e.t3501())
	if res.status == http.StatusAccepted && res.location != "" {
		d.dataURIs[res.location] = true
		if cause, failed := d.earlyFailures[res.location]; failed {
			logDone := e.finishLocked(e.ues[d.supi], d, UEPolicyUndelivered, cause, specUEPolicyFailure)
			e.mu.Unlock()
			logDone()
			return
		}
	}
	corrID, pti := d.corrID, d.pti()
	e.mu.Unlock()
	e.log(d.supi, corrID, pti, dirOut, specUEPolicyTransfer).Info("UE policy transferred, T3501 started",
		"status", res.status, "result", "OK")
}

// retry schedules a bounded retry, not before retryAfter: by count, or by time
// while the AMF is busy with the UE. res has status 0 when no transfer answer
// was received.
func (e *uePolicyEngine) retry(d *ueDelivery, polAssoID string, res transferResult, err error) {
	if e.ctx.Err() != nil {
		return // shutting down
	}
	e.mu.Lock()
	ue := e.ues[d.supi]
	ue.throttle(res.retryAfter) // holds for the UE, also on a stale answer
	if e.staleLocked(d, polAssoID, res.status) {
		e.mu.Unlock()
		return
	}
	cause := res.problem
	if cause == "" {
		cause = res.cause()
	}
	d.acceptedStatus = 0
	now, wait := time.Now(), max(e.retryBackoff(), res.retryAfter)
	var exhausted bool
	if amfBusy(res.status, res.problem) {
		if d.busySince.IsZero() {
			d.busySince = now
		}
		exhausted = now.Add(wait).Sub(d.busySince) > e.busyBudget()
	} else {
		// The busy budget restarts; retries still bounds the total.
		d.busySince = time.Time{}
		d.retries++
		exhausted = d.retries > e.retryLimit() || res.retryAfter > maxRetryAfter
	}
	corrID, pti, n := d.corrID, d.pti(), d.retries
	if exhausted {
		logDone := e.finishLocked(ue, d, UEPolicyUndelivered, cause, specUEPolicyTransfer)
		e.mu.Unlock()
		if err != nil {
			e.log(d.supi, corrID, 0, dirOut, specUEPolicyTransfer).Warn("last attempt failed",
				"error", err, "result", "FAILURE", "cause", cause)
		}
		logDone()
		return
	}
	d.phase, d.deadline = phaseRetry, now.Add(wait)
	e.mu.Unlock()
	l := e.log(d.supi, corrID, pti, dirOut, specUEPolicyTransfer)
	if err != nil {
		l = l.With("error", err)
	}
	l.Info("UE policy delivery will be retried",
		"retry", n, "retry_in_ms", wait.Milliseconds(), "result", "FAILURE", "cause", cause)
}

// resubscribe renews the subscription of an adopted delivery: the AMF may hold
// a new UE context. A failure is repeated with the next transfer.
func (e *uePolicyEngine) resubscribe(d *ueDelivery) {
	e.mu.Lock()
	d.resubscribeNow = false
	amfID, n1URI, corrID, polAssoID := d.amfID, d.n1URI, d.corrID, d.polAssoID
	e.mu.Unlock()
	ctx := logging.WithCorrelationID(e.ctx, corrID)
	root, err := e.resolveAMF(ctx, amfID)
	if err == nil {
		err = e.subscribe(ctx, d, polAssoID, root, n1URI)
	}
	if err != nil && e.ctx.Err() == nil {
		e.log(d.supi, corrID, 0, dirOut, specUEPolicySubscribe).Warn("N1N2MessageSubscribe failed",
			"error", err, "result", "FAILURE", "cause", "SUBSCRIBE_FAILED")
	}
}

// subscribe creates the N1 message subscription. It is always recorded for the
// live delivery of the SUPI, unsubscribing the one it replaces, or removed.
func (e *uePolicyEngine) subscribe(ctx context.Context, d *ueDelivery, polAssoID, root, n1URI string) error {
	id, err := e.postSubscription(ctx, root, d.supi, n1URI)
	if err != nil {
		return err
	}
	sub := &amfSubscription{uri: root + ueContextPath(d.supi) + "/subscriptions/" + url.PathEscape(id)}

	e.mu.Lock()
	defer e.mu.Unlock()
	ue := e.ues[d.supi]
	old, live := ue.sub, ue.current
	var stale string
	switch {
	case live == d:
		ue.sub = sub
		d.subscribed = d.polAssoID == polAssoID
		if old != nil && old.uri != sub.uri {
			stale = old.uri
		}
	// The live delivery has not subscribed yet: keep this one for it.
	case live.active() && live.amfID == d.amfID && old == nil:
		ue.sub = sub
	case old == nil || old.uri != sub.uri:
		stale = sub.uri
	}
	if stale != "" {
		corrID := d.corrID
		e.goLocked(func() { e.unsubscribe(d.supi, corrID, stale) })
	}
	return nil
}
