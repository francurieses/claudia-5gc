package ngap

// downlink_allowed_nssai.go - DOWNLINK NAS TRANSPORT with the Allowed NSSAI IE,
// used when a new Allowed NSSAI reaches the UE in a CONFIGURATION UPDATE COMMAND.
// Ref: TS 38.413 §9.2.5.2; TS 23.502 §4.2.4.2 step 2c

import (
	"fmt"

	"github.com/free5gc/aper"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

// BuildDownlinkNASTransportWithAllowedNSSAI builds AMF UE NGAP ID, RAN UE NGAP
// ID, NAS-PDU and Allowed NSSAI, in that order. It returns nil when allowed is
// empty (the IE needs at least one item) or on an encode error.
func BuildDownlinkNASTransportWithAllowedNSSAI(amfID, ranID int64, nasPDU []byte,
	allowed []amfctx.SNSSAISubscribed) []byte {
	items := allowedNSSAIItems(allowed)
	if len(items) == 0 {
		return nil
	}
	reject := ngapType.Criticality{Value: ngapType.CriticalityPresentReject}
	ie := func(id int64, v ngapType.DownlinkNASTransportIEsValue) ngapType.DownlinkNASTransportIEs {
		return ngapType.DownlinkNASTransportIEs{Id: ngapType.ProtocolIEID{Value: id}, Criticality: reject, Value: v}
	}
	nasVal := ngapType.NASPDU{Value: aper.OctetString(nasPDU)}
	pdu := ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeDownlinkNASTransport},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.InitiatingMessageValue{
				Present: ngapType.InitiatingMessagePresentDownlinkNASTransport,
				DownlinkNASTransport: &ngapType.DownlinkNASTransport{
					ProtocolIEs: ngapType.ProtocolIEContainerDownlinkNASTransportIEs{
						List: []ngapType.DownlinkNASTransportIEs{
							ie(ngapType.ProtocolIEIDAMFUENGAPID, ngapType.DownlinkNASTransportIEsValue{
								Present:     ngapType.DownlinkNASTransportIEsPresentAMFUENGAPID,
								AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfID},
							}),
							ie(ngapType.ProtocolIEIDRANUENGAPID, ngapType.DownlinkNASTransportIEsValue{
								Present:     ngapType.DownlinkNASTransportIEsPresentRANUENGAPID,
								RANUENGAPID: &ngapType.RANUENGAPID{Value: ranID},
							}),
							ie(ngapType.ProtocolIEIDNASPDU, ngapType.DownlinkNASTransportIEsValue{
								Present: ngapType.DownlinkNASTransportIEsPresentNASPDU,
								NASPDU:  &nasVal,
							}),
							ie(ngapType.ProtocolIEIDAllowedNSSAI, ngapType.DownlinkNASTransportIEsValue{
								Present:      ngapType.DownlinkNASTransportIEsPresentAllowedNSSAI,
								AllowedNSSAI: &ngapType.AllowedNSSAI{List: items},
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

// SendDownlinkNASTransportWithAllowedNSSAI sends nasPDU with the Allowed NSSAI
// IE to the serving gNB.
func (s *Server) SendDownlinkNASTransportWithAllowedNSSAI(ue *amfctx.UEContext, nasPDU []byte,
	allowed []amfctx.SNSSAISubscribed) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return fmt.Errorf("ngap: downlink nas transport: %w", ErrNoN2Association)
	}
	ue.Lock()
	amfID, ran := ue.AMFUENGAPId, ue.RANUENGAPId
	ue.Unlock()
	pdu := BuildDownlinkNASTransportWithAllowedNSSAI(amfID, ran, nasPDU, allowed)
	if pdu == nil {
		return fmt.Errorf("ngap: downlink nas transport: encode failed")
	}
	s.logger.Info("Downlink NAS Transport",
		"nf", "AMF", "procedure", "UEConfigurationUpdate", "interface", "N2", "direction", "OUT",
		"message_type", "DownlinkNASTransport", "amf_ue_ngap_id", amfID, "ran_ue_ngap_id", ran,
		"supi", ue.SUPI, "allowed_nssai_count", len(allowed), "spec_ref", "TS 38.413 §9.2.5.2")
	if _, err := gnb.writeNGAP(pdu); err != nil {
		return fmt.Errorf("ngap: downlink nas transport: write: %w", err)
	}
	return nil
}
