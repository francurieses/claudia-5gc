//go:build functional

// ng_setup_steps_test.go — in-process godog steps for ng_setup.feature (AMF-046:
// served Tracking Area enforcement at NG Setup, TS 38.413 §8.7.1.2-§8.7.1.4,
// §9.3.1.2, §9.3.1.56, and Registration Reject #15 for an unserved TAI,
// TS 24.501 §5.5.1.2.5 / §5.5.1.3.5).
//
// NG Setup: the real ngap.Server (the registry server of gnb_registry_steps_test.go,
// re-created with the served PLMN/TACs) receives an APER-encoded NG SETUP REQUEST
// through DispatchNGAPForTest; the gNB has a fake SCTP transport, and the PDU the
// AMF writes back is decoded (NG SETUP RESPONSE / NG SETUP FAILURE with Cause and
// Time to Wait). Registration: the real nasmsg.Handler + procedures.RegistrationHandler
// run over a recording AUSF fake (the production Nausf client lives in package main
// and cannot be imported here); "no AUSF authentication is started" asserts that the
// fake saw zero InitiateAuth calls. Reused steps: gnb_registry_steps_test.go.
package features_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cucumber/godog"
	"github.com/free5gc/aper"
	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

// ngsSender records the NAS PDUs the AMF sends down to the UE.
type ngsSender struct {
	mu sync.Mutex
	dl [][]byte
}

func (s *ngsSender) SendDownlinkNASTransport(_ *amfctx.UEContext, pdu []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dl = append(s.dl, append([]byte(nil), pdu...))
	return nil
}
func (*ngsSender) SendInitialContextSetupRequest(*amfctx.UEContext, []byte, [32]byte, byte, byte, uint16, uint16, []amfngap.PDUSessionSetupItemCxtReq) error {
	return nil
}
func (*ngsSender) SendPDUSessionResourceSetupRequest(*amfctx.UEContext, uint8, []byte, []byte) error {
	return nil
}
func (*ngsSender) SendPDUSessionResourceReleaseCommand(*amfctx.UEContext, uint8, []byte) error {
	return nil
}
func (*ngsSender) SendPDUSessionResourceModifyRequest(*amfctx.UEContext, uint8, []byte, []byte) error {
	return nil
}
func (*ngsSender) SendUEContextReleaseCommandForUE(*amfctx.UEContext, int, int64) error { return nil }

// ngsAUSF counts every authentication initiation reaching the AUSF.
type ngsAUSF struct {
	mu    sync.Mutex
	calls int
}

func (a *ngsAUSF) InitiateAuth(context.Context, string, string) (*procedures.AUSFInitResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	return &procedures.AUSFInitResponse{AuthCtxID: "auth-1", SUPI: "imsi-001010000000001"}, nil
}
func (*ngsAUSF) ResyncAuth(context.Context, string, string, [16]byte, []byte) (*procedures.AUSFInitResponse, error) {
	return nil, errors.New("ngsAUSF: resync not used")
}
func (*ngsAUSF) ConfirmAuth(context.Context, string, string) (*procedures.AUSFConfirmResponse, error) {
	return nil, errors.New("ngsAUSF: confirm not used")
}
func (a *ngsAUSF) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

// ngsUDM answers UECM and SDM successfully.
type ngsUDM struct{}

func (ngsUDM) RegisterAMF(context.Context, string, string, string) error { return nil }
func (ngsUDM) GetAMSubscriptionData(context.Context, string) (*procedures.UDMAMSubscription, error) {
	s := []amfctx.SNSSAISubscribed{{SST: 1}}
	return &procedures.UDMAMSubscription{AllowedNSSAI: s, DefaultNSSAI: s}, nil
}
func (ngsUDM) DeregisterUECM(context.Context, string) error { return nil }

type ngsWorld struct {
	// active is true while a scenario of ng_setup.feature runs; shared step texts
	// bound earlier (roaming_registration_steps_test.go) delegate here.
	active bool

	mcc, mnc string
	served   []uint32

	mu   sync.Mutex
	out  [][]byte // PDUs written by the AMF to the gNB
	wire map[string]bool

	ausf   *ngsAUSF
	sender *ngsSender
	reg    *procedures.RegistrationHandler
	ue     *amfctx.UEContext
}

var ngsW = &ngsWorld{}

func (w *ngsWorld) reset() {
	w.mcc, w.mnc, w.served = "", "", nil
	w.mu.Lock()
	w.out = nil
	w.mu.Unlock()
	w.ausf, w.sender, w.reg, w.ue = nil, nil, nil, nil
}

func (w *ngsWorld) written() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([][]byte(nil), w.out...)
}

// ngsEncodePLMN encodes MCC/MNC as the 3-octet PLMN Identity (TS 38.413 §9.3.3.5).
func ngsEncodePLMN(mcc, mnc string) (aper.OctetString, error) {
	if len(mcc) != 3 || (len(mnc) != 2 && len(mnc) != 3) {
		return nil, fmt.Errorf("bad PLMN %s/%s", mcc, mnc)
	}
	d := func(s string, i int) byte { return s[i] - '0' }
	m3 := byte(0x0F)
	if len(mnc) == 3 {
		m3 = d(mnc, 2)
	}
	return aper.OctetString{d(mcc, 1)<<4 | d(mcc, 0), m3<<4 | d(mcc, 2), d(mnc, 1)<<4 | d(mnc, 0)}, nil
}

// ngsBuildRequest encodes an NG SETUP REQUEST for a 32-bit gNB ID with one
// Supported TA Item per TAC, each broadcasting the given PLMN.
func ngsBuildRequest(gnbPLMN aper.OctetString, gnbID uint32, name string, plmn aper.OctetString, tacs []uint32) ([]byte, error) {
	var items []ngapType.SupportedTAItem
	for _, t := range tacs {
		items = append(items, ngapType.SupportedTAItem{
			TAC: ngapType.TAC{Value: aper.OctetString{byte(t >> 16), byte(t >> 8), byte(t)}},
			BroadcastPLMNList: ngapType.BroadcastPLMNList{List: []ngapType.BroadcastPLMNItem{{
				PLMNIdentity: ngapType.PLMNIdentity{Value: plmn},
				TAISliceSupportList: ngapType.SliceSupportList{List: []ngapType.SliceSupportItem{{
					SNSSAI: ngapType.SNSSAI{SST: ngapType.SST{Value: aper.OctetString{1}}},
				}}},
			}}},
		})
	}
	pdu := ngapType.NGAPPDU{
		Present: ngapType.NGAPPDUPresentInitiatingMessage,
		InitiatingMessage: &ngapType.InitiatingMessage{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeNGSetup},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
			Value: ngapType.InitiatingMessageValue{
				Present: ngapType.InitiatingMessagePresentNGSetupRequest,
				NGSetupRequest: &ngapType.NGSetupRequest{
					ProtocolIEs: ngapType.ProtocolIEContainerNGSetupRequestIEs{List: []ngapType.NGSetupRequestIEs{
						{
							Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDGlobalRANNodeID},
							Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
							Value: ngapType.NGSetupRequestIEsValue{
								Present: ngapType.NGSetupRequestIEsPresentGlobalRANNodeID,
								GlobalRANNodeID: &ngapType.GlobalRANNodeID{
									Present: ngapType.GlobalRANNodeIDPresentGlobalGNBID,
									GlobalGNBID: &ngapType.GlobalGNBID{
										PLMNIdentity: ngapType.PLMNIdentity{Value: gnbPLMN},
										GNBID: ngapType.GNBID{
											Present: ngapType.GNBIDPresentGNBID,
											GNBID: &aper.BitString{
												Bytes:     []byte{byte(gnbID >> 24), byte(gnbID >> 16), byte(gnbID >> 8), byte(gnbID)},
												BitLength: 32,
											},
										},
									},
								},
							},
						},
						{
							Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANNodeName},
							Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
							Value: ngapType.NGSetupRequestIEsValue{
								Present:     ngapType.NGSetupRequestIEsPresentRANNodeName,
								RANNodeName: &ngapType.RANNodeName{Value: name},
							},
						},
						{
							Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDSupportedTAList},
							Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
							Value: ngapType.NGSetupRequestIEsValue{
								Present:         ngapType.NGSetupRequestIEsPresentSupportedTAList,
								SupportedTAList: &ngapType.SupportedTAList{List: items},
							},
						},
						{
							Id:          ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDDefaultPagingDRX},
							Criticality: ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
							Value: ngapType.NGSetupRequestIEsValue{
								Present:          ngapType.NGSetupRequestIEsPresentDefaultPagingDRX,
								DefaultPagingDRX: &ngapType.PagingDRX{Value: ngapType.PagingDRXPresentV128},
							},
						},
					}},
				},
			},
		},
	}
	return libngap.Encoder(pdu)
}

// ngsLastPDU decodes the last NGAP PDU the AMF wrote to the gNB.
func ngsLastPDU() (*ngapType.NGAPPDU, error) {
	out := ngsW.written()
	if len(out) != 1 {
		return nil, fmt.Errorf("AMF wrote %d NGAP PDUs to the gNB, want exactly 1", len(out))
	}
	pdu, err := libngap.Decoder(out[0])
	if err != nil {
		return nil, fmt.Errorf("decode NGAP PDU: %w", err)
	}
	return pdu, nil
}

func ngsFailure() (*ngapType.NGSetupFailure, error) {
	pdu, err := ngsLastPDU()
	if err != nil {
		return nil, err
	}
	if pdu.UnsuccessfulOutcome == nil || pdu.UnsuccessfulOutcome.Value.NGSetupFailure == nil {
		return nil, errors.New("AMF answer is not an NG SETUP FAILURE")
	}
	return pdu.UnsuccessfulOutcome.Value.NGSetupFailure, nil
}

func ngsParseTACs(s string) ([]uint32, error) {
	var out []uint32
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		n, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

// ngsSendRegistration builds the NAS handler lazily and feeds one plain
// REGISTRATION REQUEST of the given 5GS registration type from a UE located in tai.
func ngsSendRegistration(regType byte, mcc, mnc string, tac int) error {
	w := ngsW
	if w.mcc == "" {
		return errors.New("AMF serving PLMN not configured")
	}
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: w.mcc, MNC: w.mnc, AMFRegionID: 2, AMFID: 1}, nil, nil, nil)
	w.ausf = &ngsAUSF{}
	w.sender = &ngsSender{}
	w.reg = procedures.NewRegistrationHandler(mgr, w.ausf, ngsUDM{}, nil, "nf", w.mcc, w.mnc, lg)
	w.reg.WithServedTACs(w.served)
	h := nasmsg.NewHandler(w.sender, w.reg, lg)

	ue := mgr.AllocateUEContext(1)
	ue.RANUENGAPId = 1
	ue.GNBAddr = "172.30.1.20:48211"
	ue.TAI = amfctx.TAI{MCC: mcc, MNC: mnc, TAC: uint32(tac)}
	w.ue = ue
	// 5GS registration type in the low nibble, null-scheme SUCI, ngKSI 0.
	suci := []byte{0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10}
	msg := append([]byte{0x7e, 0x00, 0x41, 0x70 | regType, 0x00, byte(len(suci))}, suci...)
	msg = append(msg, 0x2e, 0x02, 0xa0, 0xa0)             // UE security capability (EA0-2, IA1-2)
	_ = h.HandleNASMessage(context.Background(), ue, msg) // outcome asserted on the DL PDUs
	return nil
}

func ngsRegType(name string) (byte, error) {
	switch name {
	case "initial":
		return 1, nil
	case "mobility updating":
		return 2, nil
	case "periodic updating":
		return 3, nil
	}
	return 0, fmt.Errorf("unknown registration type %q", name)
}

func ngsDL() [][]byte {
	if ngsW.sender == nil {
		return nil
	}
	ngsW.sender.mu.Lock()
	defer ngsW.sender.mu.Unlock()
	return append([][]byte(nil), ngsW.sender.dl...)
}

// ngsRejectCause asserts the single DL NAS PDU is a plain Registration Reject with the
// 5GMM cause. The step text is bound in roaming_registration_steps_test.go
// (rrRejectCause), which delegates here while ng_setup.feature runs.
func ngsRejectCause(cause int) error {
	dl := ngsDL()
	if len(dl) != 1 {
		return fmt.Errorf("AMF sent %d NAS PDUs, want exactly 1 Registration Reject", len(dl))
	}
	p := dl[0]
	if len(p) < 4 || p[0] != nas.PDMobilityManagement || p[1] != byte(nas.SecurityHeaderPlainNAS) ||
		p[2] != byte(nas.MsgTypeRegistrationReject) {
		return fmt.Errorf("DL NAS PDU %x is not a plain Registration Reject", p)
	}
	if int(p[3]) != cause {
		return fmt.Errorf("5GMM cause = %d, want %d", p[3], cause)
	}
	return nil
}

func initNgSetupSteps(sc *godog.ScenarioContext) {
	sc.Before(func(ctx context.Context, sn *godog.Scenario) (context.Context, error) {
		ngsW.reset()
		ngsW.active = strings.HasSuffix(sn.Uri, "ng_setup.feature")
		return ctx, nil
	})

	sc.Step(`^the AMF serves PLMN "(\d+)"/"(\d+)" with served_tacs \[([\d, ]*)\]$`,
		func(mcc, mnc, tacs string) error {
			served, err := ngsParseTACs(tacs)
			if err != nil {
				return err
			}
			ngsW.mcc, ngsW.mnc, ngsW.served = mcc, mnc, served
			gnbW.srv = amfngap.NewServer("0.0.0.0:38412", nil, nil,
				amfngap.AMFConfig{Name: "5GC-AMF", MCC: mcc, MNC: mnc, ServedTACs: served},
				slog.New(slog.NewTextHandler(io.Discard, nil)))
			gnbW.srv.SetClockForTest(func() time.Time { return gnbW.now })
			return nil
		})

	sc.Step(`^the gNB sends an NG Setup Request broadcasting PLMN "(\d+)"/"(\d+)" with TACs (\d+)(?: and (\d+))?$`,
		func(mcc, mnc, tac1, tac2 string) error {
			if len(gnbW.gnbs) != 1 {
				return fmt.Errorf("expected exactly one connected gNB, have %d", len(gnbW.gnbs))
			}
			var name string
			var g *amfngap.GNBContext
			for n, c := range gnbW.gnbs {
				name, g = n, c
			}
			tacs, err := ngsParseTACs(tac1 + " " + tac2)
			if err != nil {
				return err
			}
			plmn, err := ngsEncodePLMN(mcc, mnc)
			if err != nil {
				return err
			}
			gnbPLMN, _ := ngsEncodePLMN("001", "01")
			pdu, err := ngsBuildRequest(gnbPLMN, g.RANNode.GNBID, name, plmn, tacs)
			if err != nil {
				return fmt.Errorf("encode NG SETUP REQUEST: %w", err)
			}
			g.SetTransportForTest(gnbW.addr[name], func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
				ngsW.mu.Lock()
				ngsW.out = append(ngsW.out, append([]byte(nil), b...))
				ngsW.mu.Unlock()
				return len(b), nil
			})
			gnbW.srv.DispatchNGAPForTest(context.Background(), g, pdu)
			return nil
		})

	sc.Step(`^the AMF answers with an NG SETUP RESPONSE$`, func() error {
		pdu, err := ngsLastPDU()
		if err != nil {
			return err
		}
		if pdu.SuccessfulOutcome == nil || pdu.SuccessfulOutcome.Value.NGSetupResponse == nil {
			return errors.New("AMF answer is not an NG SETUP RESPONSE")
		}
		return nil
	})

	sc.Step(`^the AMF answers with an NG SETUP FAILURE$`, func() error {
		_, err := ngsFailure()
		return err
	})

	sc.Step(`^the NG SETUP FAILURE has Cause misc "([^"]+)"$`, func(want string) error {
		f, err := ngsFailure()
		if err != nil {
			return err
		}
		if want != "unknown-PLMN-or-SNPN" {
			return fmt.Errorf("unsupported Cause misc name %q", want)
		}
		for _, ie := range f.ProtocolIEs.List {
			if ie.Value.Present != ngapType.NGSetupFailureIEsPresentCause {
				continue
			}
			c := ie.Value.Cause
			if c == nil || c.Present != ngapType.CausePresentMisc || c.Misc.Value != ngapType.CauseMiscPresentUnknownPLMNOrSNPN {
				return fmt.Errorf("Cause = %+v, want misc %s", c, want)
			}
			return nil
		}
		return errors.New("NG SETUP FAILURE carries no Cause IE")
	})

	sc.Step(`^the NG SETUP FAILURE has Time to Wait "([^"]+)"$`, func(want string) error {
		f, err := ngsFailure()
		if err != nil {
			return err
		}
		if want != "v10s" {
			return fmt.Errorf("unsupported Time to Wait name %q", want)
		}
		for _, ie := range f.ProtocolIEs.List {
			if ie.Value.Present != ngapType.NGSetupFailureIEsPresentTimeToWait {
				continue
			}
			if ie.Value.TimeToWait == nil || ie.Value.TimeToWait.Value != ngapType.TimeToWaitPresentV10s {
				return fmt.Errorf("Time to Wait = %+v, want %s", ie.Value.TimeToWait, want)
			}
			return nil
		}
		return errors.New("NG SETUP FAILURE carries no Time to Wait IE")
	})

	sc.Step(`^the gNB list contains (\d+) NG_READY gNBs?$`, func(want int) error {
		got := 0
		for _, s := range gnbW.srv.GNBSnapshots() {
			if string(s.State) == "NG_READY" {
				got++
			}
		}
		if got != want {
			return fmt.Errorf("%d NG_READY gNBs, want %d", got, want)
		}
		return nil
	})

	sc.Step(`^gNB "([^"]+)" supported TA list contains only TAC (\d+)$`, func(name string, tac int) error {
		s, err := gnbW.find(name)
		if err != nil {
			return err
		}
		if len(s.SupportedTAs) != 1 || s.SupportedTAs[0].TAC != uint32(tac) {
			return fmt.Errorf("supported_tas = %+v, want only TAC %d", s.SupportedTAs, tac)
		}
		return nil
	})

	sc.Step(`^a UE sends an initial Registration Request with user location TAI PLMN "(\d+)"/"(\d+)" TAC (\d+)$`,
		func(mcc, mnc string, tac int) error { return ngsSendRegistration(1, mcc, mnc, tac) })

	sc.Step(`^a UE sends a "([^"]+)" Registration Request with user location TAI PLMN "(\d+)"/"(\d+)" TAC (\d+)$`,
		func(typ, mcc, mnc string, tac int) error {
			t, err := ngsRegType(typ)
			if err != nil {
				return err
			}
			return ngsSendRegistration(t, mcc, mnc, tac)
		})

	sc.Step(`^no TAI list sent to the UE contains TAC (\d+)$`, func(tac int) error {
		bad := nas.EncodeTAIList(ngsW.mcc, ngsW.mnc, []uint32{uint32(tac)})
		for _, p := range ngsDL() {
			if len(p) >= 3 && p[2] == byte(nas.MsgTypeRegistrationAccept) {
				return fmt.Errorf("a Registration Accept was sent: %x", p)
			}
			if bytes.Contains(p, bad) {
				return fmt.Errorf("DL NAS PDU %x contains a TAI list with TAC %d", p, tac)
			}
		}
		return nil
	})

	sc.Step(`^no AUSF authentication is started$`, func() error {
		if ngsW.ausf == nil {
			return errors.New("no registration was driven")
		}
		if n := ngsW.ausf.count(); n != 0 {
			return fmt.Errorf("AUSF saw %d authentication request(s), want 0", n)
		}
		for _, p := range ngsDL() {
			if len(p) >= 3 && p[2] == byte(nas.MsgTypeAuthenticationRequest) {
				return fmt.Errorf("an Authentication Request was sent: %x", p)
			}
		}
		return nil
	})

	sc.Step(`^the AMF starts AUSF authentication$`, func() error {
		if ngsW.ausf == nil {
			return errors.New("no registration was driven")
		}
		if n := ngsW.ausf.count(); n != 1 {
			return fmt.Errorf("AUSF saw %d authentication request(s), want 1", n)
		}
		dl := ngsDL()
		if len(dl) == 0 || len(dl[0]) < 3 || dl[0][2] != byte(nas.MsgTypeAuthenticationRequest) {
			return fmt.Errorf("first DL NAS PDU %x is not an Authentication Request", dl)
		}
		return nil
	})

	// The Registration Accept is not reachable in-process before the AKA exchange, so
	// the registration-area TAI list is taken from the Accept the real handler builds
	// for this UE (same buildTAIList as Initial Registration).
	sc.Step(`^every TAI list sent to the UE contains only served TACs$`, func() error {
		if ngsW.reg == nil || ngsW.ue == nil {
			return errors.New("no registration was driven")
		}
		ra, err := ngsW.reg.BuildRegistrationUpdateAccept(context.Background(), ngsW.ue)
		if err != nil {
			return err
		}
		want := nas.EncodeTAIList(ngsW.mcc, ngsW.mnc, ngsW.served)
		if !bytes.Equal(ra.TAIList, want) {
			return fmt.Errorf("TAI list = %x, want only served TACs %v (%x)", ra.TAIList, ngsW.served, want)
		}
		return nil
	})
}
