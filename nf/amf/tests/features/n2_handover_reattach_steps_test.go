//go:build functional

// n2_handover_reattach_steps_test.go — in-process godog steps for
// n2_handover_reattach.feature (AMF-013, triggers T17 UE re-attached and T18 UE context
// removed, docs/procedures/N2Handover.md §10.4).
//
// The world is the one of n2_handover_abort_steps_test.go. In addition the real
// nasmsg.Handler (with a real RegistrationHandler on the same context manager) is wired to
// the NGAP server, so the abort is reached only through the NAS and NGAP entry points.
//
// Ref: TS 38.413 §8.4.1.3, §8.6.1; TS 24.501 §4.4.4.3; TS 29.502 §5.2.2.3.4.4.
package features_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/cucumber/godog"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/free5gc/aper"

	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/crypto/kdf"
	"github.com/francurieses/claudia-5gc/shared/crypto/nas/nia"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

const (
	reattachFeature = "n2_handover_reattach.feature"

	kindActivate = "ACTIVATING"

	// rtRAN is the RAN UE NGAP ID the third gNB gives the returning UE.
	rtRAN = int64(77)
)

// TestN2HandoverReattachFeatures runs the feature strictly: an undefined or pending step
// fails the run.
func TestN2HandoverReattachFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{reattachFeature},
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("n2_handover_reattach.feature failed")
	}
}

// rtSender is the NAS handler's sender: the real NGAP server (N2 messages, re-attach
// notification) plus the SMF calls of a Service Request and of a displaced context.
type rtSender struct {
	*amfngap.Server
	fake *hoFake
}

func (s rtSender) ActivateSMContext(_ context.Context, ref string) ([]byte, error) {
	s.fake.record(kindActivate, ref, nil)
	return []byte{0x01}, nil
}

func (s rtSender) ReleaseSMContext(context.Context, string, nasmsg.SMContextReleaseData) error {
	return nil
}

type rtWorld struct{}

var rtW rtWorld

// wire gives the UE a 5G-GUTI and a NAS security context and installs the real handler.
func (w *rtWorld) wire() error {
	x := &xnW
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	x.mgr.SetSUPI(x.ue, x.ue.SUPI)
	x.mgr.AssignGUTI(context.Background(), x.ue)
	x.mgr.ConfirmGUTI(x.ue)
	x.ue.SecurityCtx.Active = true
	x.ue.SecurityCtx.IntegrityAlgID, x.ue.SecurityCtx.CipheringAlgID = 2, 2
	x.ue.SecurityCtx.KNASint = kdf.KNASint(x.kamf, 2)
	x.ue.SecurityCtx.KNASenc = kdf.KNASenc(x.kamf, 2)
	reg := procedures.NewRegistrationHandler(x.mgr, &nsaAUSF{}, nsaUDM{}, nil, "nf", "001", "01", lg)
	x.srv.SetNASHandler(nasmsg.NewHandler(rtSender{x.srv, hoW.fake}, reg, lg))
	return nil
}

// protect integrity protects (NIA2, not ciphered) an uplink NAS message of the UE.
func (w *rtWorld) protect(inner []byte, validMAC bool) ([]byte, error) {
	sc := &xnW.ue.SecurityCtx
	count := sc.UplinkCount
	in := append([]byte{byte(count)}, inner...)
	mac, err := nia.NIA2(sc.KNASint, count, 0x01, 0x00, in)
	if err != nil {
		return nil, fmt.Errorf("NIA2: %w", err)
	}
	if !validMAC {
		mac[0] ^= 0xff
	}
	pdu := append([]byte{nas.PDMobilityManagement, byte(nas.SecurityHeaderIntegrityProtected)}, mac...)
	return append(pdu, in...), nil
}

// drain waits for the serial queue of a UE; a held SMF answer must not be on it.
func (w *rtWorld) drain(amfID int64) error {
	if !xnW.srv.WaitUESerialForTest(amfID) {
		return fmt.Errorf("the UE serial queue of AMF UE NGAP ID %d did not drain", amfID)
	}
	return nil
}

// initialUE sends an INITIAL UE MESSAGE (TS 38.413 §9.2.5.1) through the dispatcher.
func (w *rtWorld) initialUE(gnbName string, nasPDU []byte, tmsi *uint32) error {
	msg := &ngapType.InitialUEMessage{}
	add := func(id int64, v ngapType.InitialUEMessageIEsValue) {
		msg.ProtocolIEs.List = append(msg.ProtocolIEs.List, ngapType.InitialUEMessageIEs{
			Id:          ngapType.ProtocolIEID{Value: id},
			Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
			Value:       v,
		})
	}
	add(ngapType.ProtocolIEIDRANUENGAPID, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: rtRAN}})
	add(ngapType.ProtocolIEIDNASPDU, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentNASPDU, NASPDU: &ngapType.NASPDU{Value: nasPDU}})
	plmn := ngapType.PLMNIdentity{Value: aper.OctetString{0x00, 0xf1, 0x10}}
	add(ngapType.ProtocolIEIDUserLocationInformation, ngapType.InitialUEMessageIEsValue{
		Present: ngapType.InitialUEMessageIEsPresentUserLocationInformation,
		UserLocationInformation: &ngapType.UserLocationInformation{
			Present: ngapType.UserLocationInformationPresentUserLocationInformationNR,
			UserLocationInformationNR: &ngapType.UserLocationInformationNR{
				NRCGI: ngapType.NRCGI{PLMNIdentity: plmn,
					NRCellIdentity: ngapType.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}}},
				TAI: ngapType.TAI{PLMNIdentity: plmn, TAC: ngapType.TAC{Value: aper.OctetString{0, 0, 1}}},
			}}})
	add(ngapType.ProtocolIEIDRRCEstablishmentCause, ngapType.InitialUEMessageIEsValue{
		Present:               ngapType.InitialUEMessageIEsPresentRRCEstablishmentCause,
		RRCEstablishmentCause: &ngapType.RRCEstablishmentCause{Value: ngapType.RRCEstablishmentCausePresentMoSignalling}})
	if tmsi != nil {
		t := *tmsi
		add(ngapType.ProtocolIEIDFiveGSTMSI, ngapType.InitialUEMessageIEsValue{
			Present: ngapType.InitialUEMessageIEsPresentFiveGSTMSI,
			FiveGSTMSI: &ngapType.FiveGSTMSI{
				AMFSetID:   ngapType.AMFSetID{Value: aper.BitString{Bytes: []byte{0, 0}, BitLength: 10}},
				AMFPointer: ngapType.AMFPointer{Value: aper.BitString{Bytes: []byte{0}, BitLength: 6}},
				FiveGTMSI:  ngapType.FiveGTMSI{Value: aper.OctetString{byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}},
			}})
	}
	b, err := libngap.Encoder(ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeInitialUEMessage},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			Value: ngapType.InitiatingMessageValue{
				Present: ngapType.InitiatingMessagePresentInitialUEMessage, InitialUEMessage: msg},
		},
	})
	if err != nil {
		return fmt.Errorf("encode INITIAL UE MESSAGE: %w", err)
	}
	return abW.dispatch(gnbName, b, nil)
}

func (w *rtWorld) uplink(gnb *amfngap.GNBContext, amfID, ran int64, pdu []byte) error {
	xnW.srv.HandleUplinkNASTransportForTest(hoW.ctx(), gnb,
		&amfngap.UplinkNASTransport{AMFUENGAPId: amfID, RANUENGAPId: ran, NASPdu: pdu})
	return w.drain(amfID)
}

func initN2HandoverReattachSteps(sc *godog.ScenarioContext) {
	w := &rtW
	sc.Step(`^the UE has a 5G-GUTI and an active NAS security context, and the real NAS handler serves the NGAP server$`, w.wire)
	sc.Step(`^gNB "(gnb-third)" completed NG Setup with the AMF$`, func(name string) error {
		abW.addSecondTarget(name)
		return nil
	})
	sc.Step(`^the UE sends a Service Request with (a valid|an invalid) MAC in an INITIAL UE MESSAGE on gNB "([^"]+)" for PDU session ids "([^"]+)"$`,
		func(mac, gnbName, list string) error {
			var psis []uint8
			for _, p := range hoPSIList(list) {
				psis = append(psis, uint8(p))
			}
			tmsi := xnW.ue.GUTI.TMSI
			pdu, err := w.protect(buildServiceRequestIEs(1, tmsi, psis, nil, true, false), mac == "a valid")
			if err != nil {
				return err
			}
			before := xnW.ue.SecurityCtx.UplinkCount
			if err := w.initialUE(gnbName, pdu, &tmsi); err != nil {
				return err
			}
			if err := w.drain(xnW.amfID); err != nil {
				return err
			}
			// The COUNT advances only on a matching MAC: the message was really processed.
			if moved := xnW.ue.SecurityCtx.UplinkCount != before; moved != (mac == "a valid") {
				return fmt.Errorf("uplink NAS COUNT advanced = %v for %s MAC", moved, mac)
			}
			return nil
		})
	sc.Step(`^the UE sends a verified NAS message in an UPLINK NAS TRANSPORT on the source gNB$`, func() error {
		// 5GMM STATUS, cause #111 (TS 24.501 §8.2.29).
		pdu, err := w.protect([]byte{nas.PDMobilityManagement, 0x00, 0x64, 0x6f}, true)
		if err != nil {
			return err
		}
		before := xnW.ue.SecurityCtx.UplinkCount
		if err := w.uplink(xnW.src, xnW.amfID, xnW.ranOld, pdu); err != nil {
			return err
		}
		if xnW.ue.SecurityCtx.UplinkCount != before+1 {
			return fmt.Errorf("the uplink NAS message was not verified")
		}
		return nil
	})
	sc.Step(`^the UE registers afresh with its SUCI on gNB "([^"]+)" and passes authentication$`, func(gnbName string) error {
		n := &nsaWorld{ea: [4]bool{false, false, true}, ia: [4]bool{false, false, true}}
		if err := w.initialUE(gnbName, n.registrationRequest(), nil); err != nil {
			return err
		}
		fresh := xnW.amfID + 1
		if err := w.drain(fresh); err != nil {
			return err
		}
		g, err := abW.gnb(gnbName)
		if err != nil {
			return err
		}
		if _, ok := xnW.mgr.GetByNGAPId(fresh); !ok {
			return fmt.Errorf("no new UE context for the fresh registration")
		}
		// AUTHENTICATION RESPONSE with RES* (TS 24.501 §8.2.2).
		res := append([]byte{nas.PDMobilityManagement, 0x00, 0x57, 0x2d, 0x10}, make([]byte, 16)...)
		return w.uplink(g.ctx, fresh, rtRAN, res)
	})

	sc.Step(`^the old UE context is replaced by a new one for the same SUPI$`, func() error {
		if _, ok := xnW.mgr.GetByNGAPId(xnW.amfID); ok {
			return fmt.Errorf("the old UE context is still there")
		}
		ue, ok := xnW.mgr.GetBySUPI(xnW.ue.SUPI)
		if !ok || ue == xnW.ue {
			return fmt.Errorf("no new UE context owns %s", xnW.ue.SUPI)
		}
		return nil
	})
	sc.Step(`^every HO cancel was received before the SMF was asked to activate any PDU session$`, func() error {
		cancels, acts := hoW.fake.callsOf(kindCancel, -1), hoW.fake.callsOf(kindActivate, -1)
		if len(cancels) == 0 || len(acts) == 0 {
			return fmt.Errorf("cancels = %d, activations = %d, want both", len(cancels), len(acts))
		}
		for _, a := range acts {
			for _, c := range cancels {
				if a.at.Before(c.at) {
					return fmt.Errorf("activation of PDU session id %d preceded the HO cancel of %d", a.psi, c.psi)
				}
			}
		}
		return nil
	})
}
