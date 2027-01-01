package ngap

// handover_abort_seams.go — test seams for the N2 handover abort handling
// (docs/procedures/N2Handover.md §10). Production code must not call anything here.

import (
	"context"
	"fmt"

	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/free5gc/aper"
)

// FailHandoverRequestBuildForTest makes every later HANDOVER REQUEST build fail.
func (s *Server) FailHandoverRequestBuildForTest(fail bool) { s.failHandoverRequestBuild = fail }

// FailHandoverCommandBuildForTest makes every later HANDOVER COMMAND build fail.
func (s *Server) FailHandoverCommandBuildForTest(fail bool) { s.failHandoverCommandBuild = fail }

// WaitN2HandoverForTest waits for the UE's serial queue and every tracked SMF call of the
// N2 handover (COMPLETED, DEACTIVATED, CANCELLED), also for a UE context already removed.
func (s *Server) WaitN2HandoverForTest(amfUENGAPId int64) {
	s.WaitUESerialForTest(amfUENGAPId)
	s.hoCompleteWG.Wait()
}

// PendingN2TargetRANIDForTest returns the target RAN UE NGAP ID of the pending handover.
func (s *Server) PendingN2TargetRANIDForTest(amfUENGAPId int64) (int64, bool) {
	s.pendingN2HOMu.Lock()
	defer s.pendingN2HOMu.Unlock()
	st := s.pendingN2HO[amfUENGAPId]
	if st == nil || !st.hasTargetRAN {
		return 0, false
	}
	return st.targetRANUENGAPId, true
}

// HandleUEContextReleaseRequestForTest runs the UE CONTEXT RELEASE REQUEST handler.
func (s *Server) HandleUEContextReleaseRequestForTest(ctx context.Context, gnb *GNBContext, req *UEContextReleaseRequestMsg) {
	s.handleUEContextReleaseRequest(ctx, gnb, &Message{Value: req})
}

// HandleUEContextReleaseCompleteForTest runs the UE CONTEXT RELEASE COMPLETE handler.
func (s *Server) HandleUEContextReleaseCompleteForTest(ctx context.Context, gnb *GNBContext, cpl *UEContextReleaseCompleteMsg) {
	s.handleUEContextReleaseComplete(ctx, gnb, &Message{Value: cpl})
}

// LoseGNBAssociationForTest runs what the SCTP read loop does when gnb's association ends:
// abort its N2 handovers, then call the disconnect handler for every UE still on it.
func (s *Server) LoseGNBAssociationForTest(_ context.Context, gnb *GNBContext) {
	s.releaseGNBUEs(gnb)
	s.mu.Lock()
	delete(s.gnbs, gnb.remoteAddrString())
	s.mu.Unlock()
}

// BuildHandoverFailureForTest builds a HANDOVER FAILURE (TS 38.413 §9.2.3.6) as the target
// gNB sends it; a nil cause or empty container omits that IE.
func BuildHandoverFailureForTest(amfUEID int64, cause *ngapType.Cause, container []byte) ([]byte, error) {
	m := &ngapType.HandoverFailure{}
	add := func(id int64, v ngapType.HandoverFailureIEsValue) {
		m.ProtocolIEs.List = append(m.ProtocolIEs.List, ngapType.HandoverFailureIEs{
			Id:          ngapType.ProtocolIEID{Value: id},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value:       v,
		})
	}
	add(ngapType.ProtocolIEIDAMFUENGAPID, ngapType.HandoverFailureIEsValue{
		Present:     ngapType.HandoverFailureIEsPresentAMFUENGAPID,
		AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfUEID},
	})
	if cause != nil {
		add(ngapType.ProtocolIEIDCause, ngapType.HandoverFailureIEsValue{
			Present: ngapType.HandoverFailureIEsPresentCause, Cause: cause,
		})
	}
	if len(container) > 0 {
		add(ngapType.ProtocolIEIDTargettoSourceFailureTransparentContainer, ngapType.HandoverFailureIEsValue{
			Present: ngapType.HandoverFailureIEsPresentTargettoSourceFailureTransparentContainer,
			TargettoSourceFailureTransparentContainer: &ngapType.TargettoSourceFailureTransparentContainer{
				Value: aper.OctetString(container),
			},
		})
	}
	b, err := libngap.Encoder(ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentUnsuccessfulOutcome,
		UnsuccessfulOutcome: &ngapType.UnsuccessfulOutcome{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeHandoverResourceAllocation},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
			Value: ngapType.UnsuccessfulOutcomeValue{
				Present:         ngapType.UnsuccessfulOutcomePresentHandoverFailure,
				HandoverFailure: m,
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("ngap: encode Handover Failure: %w", err)
	}
	return b, nil
}
