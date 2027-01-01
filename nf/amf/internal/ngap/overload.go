package ngap

// NGAP Overload Start / Stop (AMF to gNB, class 2, non-UE-associated) and the
// congestion reject of an initial NAS message with an unknown 5G-S-TMSI.
// Ref: TS 38.413 §8.7.7, §8.7.8, §9.2.6.14, §9.2.6.15; TS 23.501 §5.19.5;
// TS 24.501 §5.3.9; docs/procedures/OverloadControl.md.

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/free5gc/aper"

	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nas"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// overloadTickInterval is how often recovery is evaluated and failed sends are
// retried (implementation choice, not a 3GPP timer).
const overloadTickInterval = time.Second

// gnbOverload is the per-gNB overload state, guarded by GNBContext.mu.
type gnbOverload struct {
	startSent bool
	// crossed: an OVERLOAD START write overlapped an NG Setup, so the gNB may or
	// may not hold the overload state.
	crossed bool
	// setupPending: an NG Setup Request is received and not yet answered.
	setupPending bool
	setups       uint64 // NG Setup generation
	// sending: the one sender goroutine of this gNB is running.
	sending bool
	// failed is the send failure already logged (zero: none).
	failed overloadSend
}

// overloadSend identifies an OVERLOAD START or STOP of one episode; a failure is
// logged again when either changes.
type overloadSend struct {
	episode uint64
	start   bool
}

var overloadActions = map[string]aper.Enumerated{
	overload.ActionRejectNonEmergencyMoDt:  ngapType.OverloadActionPresentRejectNonEmergencyMoDt,
	overload.ActionRejectRRCCRSignalling:   ngapType.OverloadActionPresentRejectRrcCrSignalling,
	overload.ActionPermitEmergencyAndMT:    ngapType.OverloadActionPresentPermitEmergencySessionsAndMobileTerminatedServicesOnly,
	overload.ActionPermitHighPriorityAndMT: ngapType.OverloadActionPresentPermitHighPrioritySessionsAndMobileTerminatedServicesOnly,
}

// BuildOverloadStart builds OVERLOAD START with AMF Overload Response (IE 2) and,
// when reductionPercent > 0, AMF Traffic Load Reduction Indication (IE 9), in
// that order. Ref: TS 38.413 §9.2.6.14
func BuildOverloadStart(action string, reductionPercent int) ([]byte, error) {
	value, ok := overloadActions[action]
	if !ok {
		return nil, fmt.Errorf("amf: build overload start: unknown overload action %q", action)
	}
	msg := &ngapType.OverloadStart{}
	msg.ProtocolIEs.List = append(msg.ProtocolIEs.List, ngapType.OverloadStartIEs{
		Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFOverloadResponse},
		Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
		Value: ngapType.OverloadStartIEsValue{
			Present: ngapType.OverloadStartIEsPresentAMFOverloadResponse,
			AMFOverloadResponse: &ngapType.OverloadResponse{
				Present:        ngapType.OverloadResponsePresentOverloadAction,
				OverloadAction: &ngapType.OverloadAction{Value: value},
			},
		},
	})
	if reductionPercent > 0 {
		msg.ProtocolIEs.List = append(msg.ProtocolIEs.List, ngapType.OverloadStartIEs{
			Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFTrafficLoadReductionIndication},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.OverloadStartIEsValue{
				Present:                           ngapType.OverloadStartIEsPresentAMFTrafficLoadReductionIndication,
				AMFTrafficLoadReductionIndication: &ngapType.TrafficLoadReductionIndication{Value: int64(reductionPercent)},
			},
		})
	}
	return libngap.Encoder(ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeOverloadStart},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.InitiatingMessageValue{
				Present: ngapType.InitiatingMessagePresentOverloadStart, OverloadStart: msg},
		},
	})
}

// BuildOverloadStop builds OVERLOAD STOP with an empty IE container (the only IE,
// GUAMI List, is not sent). Ref: TS 38.413 §9.2.6.15
func BuildOverloadStop() ([]byte, error) {
	return libngap.Encoder(ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeOverloadStop},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
			Value: ngapType.InitiatingMessageValue{
				Present: ngapType.InitiatingMessagePresentOverloadStop, OverloadStop: &ngapType.OverloadStop{}},
		},
	})
}

// WithOverloadControl installs the overload controller (nil = off). Call before Start.
func (s *Server) WithOverloadControl(c *overload.Controller) *Server {
	s.overload = c
	return s
}

// runOverloadControl evaluates recovery and sends OVERLOAD START / STOP until ctx
// ends. Sends run in per-gNB goroutines, so a blocked write delays neither the
// recovery decision nor the other gNBs. It returns after its senders did.
func (s *Server) runOverloadControl(ctx context.Context) {
	var senders sync.WaitGroup
	defer senders.Wait()
	t := time.NewTicker(s.overloadTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.overload.Tick()
		case <-s.overload.Changed():
		case <-s.overloadWake:
		}
		s.reconcileOverload(ctx, &senders)
	}
}

func (s *Server) wakeOverload() {
	if s.overload == nil {
		return
	}
	select {
	case s.overloadWake <- struct{}{}:
	default:
	}
}

func (s *Server) beginOverloadNGSetup(gnb *GNBContext) {
	gnb.mu.Lock()
	defer gnb.mu.Unlock()
	gnb.ovl = gnbOverload{setupPending: true, setups: gnb.ovl.setups + 1, sending: gnb.ovl.sending}
}

// endOverloadNGSetup ends the pending state once the setup was answered. When the
// answer could not be written it stays pending until the next NG Setup.
func (s *Server) endOverloadNGSetup(gnb *GNBContext, answered bool) {
	if !answered {
		return
	}
	gnb.mu.Lock()
	gnb.ovl.setupPending = false
	gnb.mu.Unlock()
	s.wakeOverload()
}

// reconcileOverload brings every NG_READY gNB in line with the controller: START
// where it is missing while overloaded, STOP where START was sent otherwise. It
// is idempotent and does not block: for each gNB that needs a message and has no
// sender it starts one, tracked by senders. No lock is held across a write.
func (s *Server) reconcileOverload(ctx context.Context, senders *sync.WaitGroup) {
	if s.overload == nil {
		return
	}
	s.logOverloadEpisodes(ctx)
	active := 0.0
	if s.overload.Active() {
		active = 1
	}
	metrics.AMFOverloadActive.Set(active)

	s.mu.RLock()
	gnbs := make(map[string]*GNBContext, len(s.gnbs))
	for addr, g := range s.gnbs {
		gnbs[addr] = g
	}
	s.mu.RUnlock()

	for addr, gnb := range gnbs {
		gnb.mu.Lock()
		_, needed := s.nextOverloadSend(gnb)
		launch := needed && !gnb.ovl.sending
		if launch {
			gnb.ovl.sending = true
		}
		gnb.mu.Unlock()
		if launch {
			senders.Add(1)
			go func() {
				defer senders.Done()
				s.sendOverload(ctx, addr, gnb)
			}()
		}
	}
}

// logOverloadEpisodes writes one line per episode start and end.
func (s *Server) logOverloadEpisodes(ctx context.Context) {
	set := s.overload.Settings()
	for _, e := range s.overload.DrainEvents() {
		log := s.logger.With("nf", "AMF", "procedure", "OverloadControl",
			"correlation_id", fmt.Sprintf("overload-%d", e.Episode), "interface", "N2", "direction", "OUT",
			"episode", e.Episode, "count", e.Count, "start_threshold", set.StartThreshold,
			"stop_threshold", set.StopThreshold, "result", "OK", "spec_ref", "TS 23.501 §5.19.5")
		if e.Started {
			log.WarnContext(ctx, "overload started")
		} else {
			log.InfoContext(ctx, "overload ended", "duration_ms", e.Duration.Milliseconds())
		}
	}
}

// nextOverloadSend tells whether gnb needs OVERLOAD START (start) or STOP. The
// caller holds gnb.mu.
func (s *Server) nextOverloadSend(gnb *GNBContext) (start, needed bool) {
	active := s.overload.Active()
	start = active && !gnb.ovl.startSent
	stop := !active && (gnb.ovl.startSent || gnb.ovl.crossed)
	return start, gnb.State == GNBStateNGReady && !gnb.ovl.setupPending && (start || stop)
}

// sendOverload is the only sender of gnb while ovl.sending is set, so its
// messages are not reordered. It runs until the gNB matches the wanted state;
// that check and the clearing of the flag share one gnb.mu section, so a state
// change during a write is not lost. A failed write is left to the next tick.
func (s *Server) sendOverload(ctx context.Context, addr string, gnb *GNBContext) {
	for ok := true; ; {
		gnb.mu.Lock()
		start, needed := s.nextOverloadSend(gnb)
		if !ok || !needed || ctx.Err() != nil {
			gnb.ovl.sending = false
			gnb.mu.Unlock()
			return
		}
		setups, name := gnb.ovl.setups, gnb.Name
		gnb.mu.Unlock()
		ok = s.sendOverloadMessage(ctx, addr, name, gnb, start, setups)
	}
}

// sendOverloadMessage writes one OVERLOAD START or STOP and records the result;
// false when the write failed.
func (s *Server) sendOverloadMessage(ctx context.Context, addr, name string, gnb *GNBContext,
	start bool, setups uint64) bool {
	set := s.overload.Settings()
	current := overloadSend{episode: s.overload.Episode(), start: start}
	msgType, procedure, specRef := "OverloadStop", "OverloadStop", "TS 38.413 §8.7.8.2"
	var pdu []byte
	var err error
	if start {
		msgType, procedure, specRef = "OverloadStart", "OverloadStart", "TS 38.413 §8.7.7.2"
		pdu, err = BuildOverloadStart(set.Action, set.ReductionPercent)
	} else {
		pdu, err = BuildOverloadStop()
	}
	if err == nil {
		_, err = gnb.writeNGAP(pdu)
	}

	log := s.logger.With("nf", "AMF", "procedure", "OverloadControl",
		"correlation_id", overloadCorrelationID(ctx, s.overload), "interface", "N2", "direction", "OUT",
		"message_type", msgType, "gnb_name", name, "gnb_addr", addr,
		"count", s.overload.Count(), "start_threshold", set.StartThreshold,
		"stop_threshold", set.StopThreshold, "spec_ref", specRef)

	if err != nil {
		s.mu.RLock()
		gone := s.gnbs[addr] != gnb
		s.mu.RUnlock()
		if gone {
			return false // the state is dropped with the association
		}
		metrics.ProcedureTotal.WithLabelValues("AMF", procedure, "FAILURE").Inc()
		gnb.mu.Lock()
		logged := gnb.ovl.failed == current
		gnb.ovl.failed = current
		gnb.mu.Unlock()
		if !logged {
			log.ErrorContext(ctx, "send overload message failed - retried", "result", "FAILURE", "error", err)
		}
		return false
	}
	gnb.mu.Lock()
	if gnb.ovl.setups != setups {
		// An NG Setup crossed the write: START is sent again once it is answered.
		gnb.ovl.crossed = start
	} else {
		gnb.ovl.startSent, gnb.ovl.crossed, gnb.ovl.failed = start, false, overloadSend{}
	}
	gnb.mu.Unlock()
	metrics.ProcedureTotal.WithLabelValues("AMF", procedure, "OK").Inc()
	log.InfoContext(ctx, "overload message sent", "result", "OK")
	return true
}

// overloadCorrelationID falls back to an identifier of the overload episode: the
// procedure is not triggered by any request.
func overloadCorrelationID(ctx context.Context, c *overload.Controller) string {
	if id := logging.CorrelationID(ctx); id != "" {
		return id
	}
	return fmt.Sprintf("overload-%d", c.Episode())
}

// rejectUnknownTMSIForOverload answers a mobility or periodic registration update
// with an unknown 5G-S-TMSI with REGISTRATION REJECT #22 + T3346 while
// overloaded: the usual #10 would trigger an immediate initial registration. It
// returns false when the usual reject applies.
// Ref: TS 24.501 §5.3.9, §5.5.1.3.5
func (s *Server) rejectUnknownTMSIForOverload(ctx context.Context, gnb *GNBContext, req *InitialUEMessage) bool {
	if !s.overload.Active() || overload.ExemptRRCCause(req.RRCEstablishmentCause) {
		return false
	}
	var procedure string
	switch rt, _ := peekRegistrationType(req.NASPdu); rt {
	case nas.RegistrationTypeMobility:
		procedure = "MobilityRegistrationUpdate"
	case nas.RegistrationTypePeriodic:
		procedure = "PeriodicRegistrationUpdate"
	default:
		return false
	}
	corrID := logging.CorrelationID(ctx)
	if corrID == "" {
		corrID = fmt.Sprintf("init-reg-%d", req.RANUENGAPId)
	}
	backoff := s.overload.NextT3346()
	body, err := nas.EncodeRegistrationReject(&nas.RegistrationReject{
		Cause5GMM: byte(nas.CauseCongestion), T3346: &backoff})
	if err != nil {
		s.logger.ErrorContext(ctx, "build congestion reject failed", "nf", "AMF", "procedure", procedure,
			"correlation_id", corrID, "interface", "N1", "direction", "OUT",
			"result", "FAILURE", "error", err, "spec_ref", "TS 24.501 §8.2.9")
		return false
	}
	pdu := append([]byte{nas.PDMobilityManagement, byte(nas.SecurityHeaderPlainNAS),
		byte(nas.MsgTypeRegistrationReject)}, body...)
	metrics.ProcedureTotal.WithLabelValues("AMF", procedure, "REJECT").Inc()
	metrics.AMFOverloadRejectsTotal.WithLabelValues(procedure).Inc()
	s.logger.WarnContext(ctx, "congestion: registration update with unknown 5G-S-TMSI rejected",
		"nf", "AMF", "procedure", procedure, "correlation_id", corrID,
		"interface", "N1", "direction", "OUT", "message_type", "RegistrationReject",
		"ran_ue_ngap_id", req.RANUENGAPId, "result", "REJECT", "cause", int(nas.CauseCongestion),
		"t3346_secs", int(backoff/time.Second), "protected", false,
		"spec_ref", "TS 24.501 §5.3.9, §5.5.1.3.5")
	s.rejectInitialNASAndRelease(ctx, gnb, req.RANUENGAPId, pdu, "RegistrationReject")
	return true
}
