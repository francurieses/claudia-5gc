package ngap

// ue_context_modification.go - UE Context Modification (procedure code 40) used
// to give the gNB a changed UE-AMBR: request, response / failure handling and an
// own supervision timer (TS 38.413 defines none).
//
// NGAP answers carry no transaction id, so the requests outstanding on one
// association are counted: only the answer to the newest one is applied.
//
// Ref: TS 38.413 §8.3.4, §9.2.2.7-9; TS 23.502 §4.5.1

import (
	"context"
	"fmt"
	"time"

	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

// UEContextModificationGuard supervises a UE CONTEXT MODIFICATION REQUEST; its
// expiry is handled like a FAILURE, without retransmission. Own value: TS 38.413
// §8.3.4 defines no timer.
const UEContextModificationGuard = 5 * time.Second

const procUEContextModification = "UEContextModification"

// ueModState is the outstanding UE Context Modification of one association
// (guarded by Server.ueModMu).
type ueModState struct {
	ue         *amfctx.UEContext
	gnb        *GNBContext
	ran        int64
	unanswered int
	seq        int // number of the newest request, what the timer supervises
	expired    bool
	ulKbps     uint64
	dlKbps     uint64
	timer      *time.Timer
}

// UEContextModificationAnswerMsg is a decoded RESPONSE or FAILURE.
type UEContextModificationAnswerMsg struct {
	AMFUENGAPId int64
	RANUENGAPId int64
	// CausePresent / CauseValue are set on a FAILURE only.
	CausePresent int
	CauseValue   int64
}

// BuildUEContextModificationRequestAMBR builds the request with AMF UE NGAP ID,
// RAN UE NGAP ID and UE Aggregate Maximum Bit Rate, in that order.
// Ref: TS 38.413 §9.2.2.7
func BuildUEContextModificationRequestAMBR(amfUEID, ranUEID int64, ambr *UEAMBR) []byte {
	ie := func(id int64, crit ngapType.Criticality, v ngapType.UEContextModificationRequestIEsValue) ngapType.UEContextModificationRequestIEs {
		return ngapType.UEContextModificationRequestIEs{Id: ngapType.ProtocolIEID{Value: id}, Criticality: crit, Value: v}
	}
	reject := ngapType.Criticality{Value: ngapType.CriticalityPresentReject}
	pdu := ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeUEContextModification},
			Criticality:   reject,
			Value: ngapType.InitiatingMessageValue{
				Present: ngapType.InitiatingMessagePresentUEContextModificationRequest,
				UEContextModificationRequest: &ngapType.UEContextModificationRequest{
					ProtocolIEs: ngapType.ProtocolIEContainerUEContextModificationRequestIEs{
						List: []ngapType.UEContextModificationRequestIEs{
							ie(ngapType.ProtocolIEIDAMFUENGAPID, reject, ngapType.UEContextModificationRequestIEsValue{
								Present:     ngapType.UEContextModificationRequestIEsPresentAMFUENGAPID,
								AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfUEID},
							}),
							ie(ngapType.ProtocolIEIDRANUENGAPID, reject, ngapType.UEContextModificationRequestIEsValue{
								Present:     ngapType.UEContextModificationRequestIEsPresentRANUENGAPID,
								RANUENGAPID: &ngapType.RANUENGAPID{Value: ranUEID},
							}),
							ie(ngapType.ProtocolIEIDUEAggregateMaximumBitRate,
								ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
								ngapType.UEContextModificationRequestIEsValue{
									Present:                   ngapType.UEContextModificationRequestIEsPresentUEAggregateMaximumBitRate,
									UEAggregateMaximumBitRate: buildUEAMBR(ambr.ULBps, ambr.DLBps),
								}),
						},
					},
				},
			},
		},
	}
	b, err := libngap.Encoder(pdu)
	if err != nil {
		return nil
	}
	return b
}

func extractUEContextModificationResponse(m *ngapType.UEContextModificationResponse) *UEContextModificationAnswerMsg {
	out := &UEContextModificationAnswerMsg{}
	for _, ie := range m.ProtocolIEs.List {
		if v := ie.Value.AMFUENGAPID; v != nil {
			out.AMFUENGAPId = v.Value
		}
		if v := ie.Value.RANUENGAPID; v != nil {
			out.RANUENGAPId = v.Value
		}
	}
	return out
}

func extractUEContextModificationFailure(m *ngapType.UEContextModificationFailure) *UEContextModificationAnswerMsg {
	out := &UEContextModificationAnswerMsg{}
	for _, ie := range m.ProtocolIEs.List {
		if v := ie.Value.AMFUENGAPID; v != nil {
			out.AMFUENGAPId = v.Value
		}
		if v := ie.Value.RANUENGAPID; v != nil {
			out.RANUENGAPId = v.Value
		}
		if c := ie.Value.Cause; c != nil {
			present, value, ok := causeFromNGAP(*c)
			if ok {
				out.CausePresent, out.CauseValue = present, value
			}
		}
	}
	return out
}

// N2HandoverPending reports a running N2 handover of ue.
func (s *Server) N2HandoverPending(ue *amfctx.UEContext) bool {
	ue.Lock()
	id := ue.AMFUENGAPId
	ue.Unlock()
	return s.n2PendingOf(ue, id) != nil
}

// N2ReleasePending reports whether a UE CONTEXT RELEASE COMMAND for the current
// association of ue still awaits its COMPLETE, whatever triggered it.
// Ref: TS 38.413 §8.3.3
func (s *Server) N2ReleasePending(ue *amfctx.UEContext) bool {
	ue.Lock()
	addr, ran := ue.GNBAddr, ue.RANUENGAPId
	ue.Unlock()
	return ue.N2ReleaseOutstandingFor(addr, ran)
}

// SendUEContextModificationRequest sends the stored subscribed UE-AMBR to the
// serving gNB and arms the supervision. Ref: TS 38.413 §8.3.4.2
func (s *Server) SendUEContextModificationRequest(ue *amfctx.UEContext) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		metrics.ProcedureTotal.WithLabelValues("AMF", procUEContextModification, "FAILURE").Inc()
		return fmt.Errorf("ngap: ue context modification: %w", ErrNoN2Association)
	}
	ue.Lock()
	amfID, ran := ue.AMFUENGAPId, ue.RANUENGAPId
	ul, dl := ue.SubscribedAMBR.UL, ue.SubscribedAMBR.DL
	ue.Unlock()
	pdu := BuildUEContextModificationRequestAMBR(amfID, ran, NewUEAMBRFromKbps(ul, dl))
	if pdu == nil {
		metrics.ProcedureTotal.WithLabelValues("AMF", procUEContextModification, "FAILURE").Inc()
		return fmt.Errorf("ngap: ue context modification: encode failed")
	}

	s.ueModMu.Lock()
	st := s.ueMods[amfID]
	if st == nil || st.ue != ue || st.gnb != gnb || st.ran != ran {
		if st != nil {
			st.timer.Stop()
		}
		st = &ueModState{ue: ue, gnb: gnb, ran: ran}
		s.ueMods[amfID] = st
	} else {
		st.timer.Stop()
	}
	if st.expired {
		st.unanswered = 0 // given up: the new request must be answerable
	}
	st.unanswered++
	st.seq++
	st.expired, st.ulKbps, st.dlKbps = false, ul, dl
	n := st.seq
	st.timer = time.AfterFunc(s.ueModGuard(), func() {
		ue.EnqueueSerial(func() { s.expireUEContextModification(amfID, st, n) })
	})
	s.ueModMu.Unlock()

	s.logger.Info("UE Context Modification Request",
		"nf", "AMF", "procedure", procUEContextModification, "interface", "N2", "direction", "OUT",
		"message_type", "UEContextModificationRequest", "amf_ue_ngap_id", amfID,
		"ran_ue_ngap_id", ran, "supi", ue.SUPI, "ambr_ul_kbps", ul, "ambr_dl_kbps", dl,
		"spec_ref", "TS 38.413 §8.3.4.2, §9.2.2.7")
	if _, err := gnb.writeNGAP(pdu); err != nil {
		s.dropUEContextModification(ue)
		s.ambrNotDelivered(ue, gnb, ran)
		return fmt.Errorf("ngap: ue context modification: write: %w", err)
	}
	return nil
}

func (s *Server) ueModGuard() time.Duration {
	if s.ueModGuardOverride > 0 {
		return s.ueModGuardOverride
	}
	return UEContextModificationGuard
}

// ambrNotDelivered clears UEAMBRSentToRAN, if the UE is still on that
// association, so that the next setup request carries the subscribed value.
func (s *Server) ambrNotDelivered(ue *amfctx.UEContext, gnb *GNBContext, ran int64) {
	addr := gnb.remoteAddrString()
	ue.Lock()
	defer ue.Unlock()
	if ue.GNBAddr == addr && ue.RANUENGAPId == ran {
		ue.UEAMBRSentToRAN = false
	}
}

// dropUEContextModification forgets the outstanding request of ue.
func (s *Server) dropUEContextModification(ue *amfctx.UEContext) {
	var abandoned []*ueModState // unanswered and not yet counted by expiry
	s.ueModMu.Lock()
	for id, st := range s.ueMods {
		if st.ue == ue {
			st.timer.Stop()
			delete(s.ueMods, id)
			if !st.expired {
				abandoned = append(abandoned, st)
			}
		}
	}
	s.ueModMu.Unlock()
	for _, st := range abandoned {
		s.logUEModFailure(st, "request abandoned before an answer", 0, 0)
	}
}

// expireUEContextModification handles the supervision expiry; request n is
// stale when a newer one was sent. The state is kept so that a late answer is
// still counted against the expired request.
func (s *Server) expireUEContextModification(amfID int64, st *ueModState, n int) {
	s.ueModMu.Lock()
	if s.ueMods[amfID] != st || st.seq != n || st.expired {
		s.ueModMu.Unlock()
		return
	}
	st.expired = true
	snap := *st // a newer request rewrites st outside this goroutine
	s.ueModMu.Unlock()
	s.ambrNotDelivered(snap.ue, snap.gnb, snap.ran)
	s.logUEModFailure(&snap, "no answer before the supervision timer", 0, 0)
}

func (s *Server) logUEModFailure(st *ueModState, cause string, present int, value int64) {
	metrics.ProcedureTotal.WithLabelValues("AMF", procUEContextModification, "FAILURE").Inc()
	s.logger.Warn("UE Context Modification failed - the next setup request carries the UE-AMBR",
		"nf", "AMF", "procedure", procUEContextModification, "interface", "N2", "direction", "IN",
		"amf_ue_ngap_id", st.ue.AMFUENGAPId, "ran_ue_ngap_id", st.ran, "supi", st.ue.SUPI,
		"ambr_ul_kbps", st.ulKbps, "ambr_dl_kbps", st.dlKbps, "result", "FAILURE", "cause", cause,
		"cause_present", present, "cause_value", value, "spec_ref", "TS 38.413 §8.3.4.3")
}

// handleUEContextModificationAnswer applies a RESPONSE (failed=false) or FAILURE.
// An answer from another association, or to a superseded or expired request, is
// ignored. Ref: TS 38.413 §8.3.4.2, §8.3.4.3
func (s *Server) handleUEContextModificationAnswer(_ context.Context, gnb *GNBContext, msg *Message, failed bool) {
	a, ok := msg.Value.(*UEContextModificationAnswerMsg)
	if !ok {
		return
	}
	s.ueModMu.Lock()
	st := s.ueMods[a.AMFUENGAPId]
	if st == nil || st.gnb != gnb || st.ran != a.RANUENGAPId {
		s.ueModMu.Unlock()
		s.logger.Info("late UE Context Modification answer ignored",
			"nf", "AMF", "procedure", procUEContextModification, "interface", "N2", "direction", "IN",
			"amf_ue_ngap_id", a.AMFUENGAPId, "ran_ue_ngap_id", a.RANUENGAPId, "result", "OK",
			"spec_ref", "TS 38.413 §8.3.4")
		return
	}
	st.unanswered--
	stale := st.unanswered > 0 || st.expired
	if st.unanswered <= 0 {
		st.timer.Stop()
		delete(s.ueMods, a.AMFUENGAPId)
	}
	snap := *st
	s.ueModMu.Unlock()
	if stale {
		return
	}
	if failed {
		s.ambrNotDelivered(snap.ue, snap.gnb, snap.ran)
		s.logUEModFailure(&snap, "UE CONTEXT MODIFICATION FAILURE", a.CausePresent, a.CauseValue)
		return
	}
	metrics.ProcedureTotal.WithLabelValues("AMF", procUEContextModification, "OK").Inc()
	s.logger.Info("UE Context Modification Response",
		"nf", "AMF", "procedure", procUEContextModification, "interface", "N2", "direction", "IN",
		"message_type", "UEContextModificationResponse", "amf_ue_ngap_id", a.AMFUENGAPId,
		"ran_ue_ngap_id", a.RANUENGAPId, "supi", snap.ue.SUPI, "result", "OK",
		"ambr_ul_kbps", snap.ulKbps, "ambr_dl_kbps", snap.dlKbps, "spec_ref", "TS 38.413 §8.3.4.2")
}

// failUEContextModificationOnErrorIndication treats an ERROR INDICATION for a UE
// with an outstanding request as its failure.
func (s *Server) failUEContextModificationOnErrorIndication(gnb *GNBContext, amfID int64, present int, value int64) {
	s.ueModMu.Lock()
	st := s.ueMods[amfID]
	if st == nil || st.gnb != gnb || st.expired {
		s.ueModMu.Unlock()
		return
	}
	st.timer.Stop()
	delete(s.ueMods, amfID)
	s.ueModMu.Unlock()
	s.ambrNotDelivered(st.ue, st.gnb, st.ran)
	s.logUEModFailure(st, "ERROR INDICATION", present, value)
}
