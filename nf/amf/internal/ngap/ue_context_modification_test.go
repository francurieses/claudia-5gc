package ngap

// ue_context_modification_test.go - UE Context Modification for the UE-AMBR.
// Ref: TS 38.413 §8.3.4, §9.2.2.7-9

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

// goldenUEContextModification: AMF UE NGAP ID 1, RAN UE NGAP ID 101, UE-AMBR
// 500 Mbit/s uplink / 800 Mbit/s downlink.
const goldenUEContextModification = "0028001d000003000a00020001005500020065006e400a0c2faf0800301dcd6500"

func TestUEContextModificationRequestPDU(t *testing.T) {
	b := BuildUEContextModificationRequestAMBR(1, 101, NewUEAMBRFromKbps(500_000, 800_000))
	pdu, err := libngap.Decoder(b)
	if err != nil {
		t.Fatal(err)
	}
	im := pdu.InitiatingMessage
	if im.ProcedureCode.Value != 40 {
		t.Fatalf("procedure code %d", im.ProcedureCode.Value)
	}
	ies := im.Value.UEContextModificationRequest.ProtocolIEs.List
	want := []int64{ngapType.ProtocolIEIDAMFUENGAPID, ngapType.ProtocolIEIDRANUENGAPID, ngapType.ProtocolIEIDUEAggregateMaximumBitRate}
	if len(ies) != len(want) {
		t.Fatalf("%d IEs", len(ies))
	}
	for i, id := range want {
		if ies[i].Id.Value != id {
			t.Fatalf("IE %d is %d, want %d", i, ies[i].Id.Value, id)
		}
	}
	a := ies[2].Value.UEAggregateMaximumBitRate
	if a.UEAggregateMaximumBitRateUL.Value != 500_000_000 || a.UEAggregateMaximumBitRateDL.Value != 800_000_000 {
		t.Fatalf("AMBR %+v", a)
	}
	t.Logf("golden %s", hex.EncodeToString(b))
	if got := hex.EncodeToString(b); got != goldenUEContextModification {
		t.Fatalf("PDU %s, want %s", got, goldenUEContextModification)
	}
}

func ueModAnswer(t *testing.T, failed bool, amfID, ran int64) []byte {
	t.Helper()
	ignore := ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore}
	pdu := ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentSuccessfulOutcome,
		SuccessfulOutcome: &ngapType.SuccessfulOutcome{
			ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeUEContextModification},
			Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
			Value: ngapType.SuccessfulOutcomeValue{
				Present: ngapType.SuccessfulOutcomePresentUEContextModificationResponse,
				UEContextModificationResponse: &ngapType.UEContextModificationResponse{
					ProtocolIEs: ngapType.ProtocolIEContainerUEContextModificationResponseIEs{List: []ngapType.UEContextModificationResponseIEs{
						{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFUENGAPID}, Criticality: ignore,
							Value: ngapType.UEContextModificationResponseIEsValue{Present: ngapType.UEContextModificationResponseIEsPresentAMFUENGAPID, AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfID}}},
						{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID}, Criticality: ignore,
							Value: ngapType.UEContextModificationResponseIEsValue{Present: ngapType.UEContextModificationResponseIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: ran}}},
					}},
				},
			},
		}}
	if failed {
		pdu = ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentUnsuccessfulOutcome,
			UnsuccessfulOutcome: &ngapType.UnsuccessfulOutcome{
				ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeUEContextModification},
				Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentReject},
				Value: ngapType.UnsuccessfulOutcomeValue{
					Present: ngapType.UnsuccessfulOutcomePresentUEContextModificationFailure,
					UEContextModificationFailure: &ngapType.UEContextModificationFailure{
						ProtocolIEs: ngapType.ProtocolIEContainerUEContextModificationFailureIEs{List: []ngapType.UEContextModificationFailureIEs{
							{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDAMFUENGAPID}, Criticality: ignore,
								Value: ngapType.UEContextModificationFailureIEsValue{Present: ngapType.UEContextModificationFailureIEsPresentAMFUENGAPID, AMFUENGAPID: &ngapType.AMFUENGAPID{Value: amfID}}},
							{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDRANUENGAPID}, Criticality: ignore,
								Value: ngapType.UEContextModificationFailureIEsValue{Present: ngapType.UEContextModificationFailureIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: ran}}},
							{Id: ngapType.ProtocolIEID{Value: ngapType.ProtocolIEIDCause}, Criticality: ignore,
								Value: ngapType.UEContextModificationFailureIEsValue{Present: ngapType.UEContextModificationFailureIEsPresentCause,
									Cause: &ngapType.Cause{Present: ngapType.CausePresentRadioNetwork, RadioNetwork: &ngapType.CauseRadioNetwork{}}}},
						}},
					},
				},
			}}
	}
	b, err := libngap.Encoder(pdu)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUEContextModificationOutcomes(t *testing.T) {
	setup := func(t *testing.T) (*ehHarness, func() bool) {
		h := newEHHarness(t)
		h.srv.AddGNBForTest("10.0.0.1:38412", h.gnb)
		ue, _ := h.srv.mgr.GetByNGAPId(1)
		ue.GNBAddr, ue.RANUENGAPId, ue.UEAMBRSentToRAN = "10.0.0.1:38412", 101, true
		ue.SubscribedAMBR.UL, ue.SubscribedAMBR.DL = 500, 800
		if err := h.srv.SendUEContextModificationRequest(ue); err != nil {
			t.Fatal(err)
		}
		return h, func() bool { ue.Lock(); defer ue.Unlock(); return ue.UEAMBRSentToRAN }
	}
	t.Run("response", func(t *testing.T) {
		h, sent := setup(t)
		h.dispatch(ueModAnswer(t, false, 1, 101))
		if !sent() || len(h.srv.ueMods) != 0 {
			t.Fatal("response not applied")
		}
	})
	t.Run("failure", func(t *testing.T) {
		h, sent := setup(t)
		h.dispatch(ueModAnswer(t, true, 1, 101))
		if sent() {
			t.Fatal("UEAMBRSentToRAN must be cleared")
		}
	})
	t.Run("answer of another association", func(t *testing.T) {
		h, sent := setup(t)
		h.dispatch(ueModAnswer(t, true, 1, 7))
		if !sent() || len(h.srv.ueMods) != 1 {
			t.Fatal("late answer must be ignored")
		}
	})
	t.Run("failure of a superseded request", func(t *testing.T) {
		h, sent := setup(t)
		ue, _ := h.srv.mgr.GetByNGAPId(1)
		if err := h.srv.SendUEContextModificationRequest(ue); err != nil {
			t.Fatal(err)
		}
		h.dispatch(ueModAnswer(t, true, 1, 101))
		if !sent() {
			t.Fatal("older answer must be ignored")
		}
		h.dispatch(ueModAnswer(t, true, 1, 101))
		if sent() {
			t.Fatal("answer of the newest request not applied")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		h := newEHHarness(t)
		h.srv.ueModGuardOverride = time.Millisecond
		h.srv.AddGNBForTest("10.0.0.1:38412", h.gnb)
		ue, _ := h.srv.mgr.GetByNGAPId(1)
		ue.GNBAddr, ue.RANUENGAPId, ue.UEAMBRSentToRAN = "10.0.0.1:38412", 101, true
		if err := h.srv.SendUEContextModificationRequest(ue); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			ue.Lock()
			sent := ue.UEAMBRSentToRAN
			ue.Unlock()
			if !sent {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("supervision did not expire")
			}
			time.Sleep(time.Millisecond)
		}
	})
}

func TestN2ReleasePending(t *testing.T) {
	h := newEHHarness(t)
	h.srv.AddGNBForTest("10.0.0.1:38412", h.gnb)
	ue, _ := h.srv.mgr.GetByNGAPId(1)
	ue.GNBAddr, ue.RANUENGAPId = "10.0.0.1:38412", 101
	if h.srv.N2ReleasePending(ue) {
		t.Fatal("pending before any release")
	}
	if err := h.srv.SendUEContextReleaseCommand(h.gnb, 1, 101, 1, 0); err != nil {
		t.Fatal(err)
	}
	if !h.srv.N2ReleasePending(ue) {
		t.Fatal("release not pending")
	}
	ue.RANUENGAPId = 102 // a new association
	if h.srv.N2ReleasePending(ue) {
		t.Fatal("pending on a new association")
	}
}

// A request sent after an expiry is supervised and answerable, and an ERROR
// INDICATION fails the outstanding one. Ref: TS 38.413 §8.3.4
func TestUEContextModificationAfterExpiry(t *testing.T) {
	setup := func(t *testing.T) (*ehHarness, *amfctx.UEContext, func() bool) {
		h := newEHHarness(t)
		h.srv.ueModGuardOverride = 20 * time.Millisecond
		h.srv.AddGNBForTest("10.0.0.1:38412", h.gnb)
		ue, _ := h.srv.mgr.GetByNGAPId(1)
		ue.GNBAddr, ue.RANUENGAPId = "10.0.0.1:38412", 101
		return h, ue, func() bool { ue.Lock(); defer ue.Unlock(); return ue.UEAMBRSentToRAN }
	}
	send := func(t *testing.T, h *ehHarness, ue *amfctx.UEContext) {
		ue.Lock()
		ue.UEAMBRSentToRAN = true
		ue.Unlock()
		if err := h.srv.SendUEContextModificationRequest(ue); err != nil {
			t.Fatal(err)
		}
	}
	expired := func(t *testing.T, sent func() bool) {
		deadline := time.Now().Add(2 * time.Second)
		for sent() {
			if time.Now().After(deadline) {
				t.Fatal("supervision did not expire")
			}
			time.Sleep(time.Millisecond)
		}
	}
	t.Run("second request answered", func(t *testing.T) {
		h, ue, sent := setup(t)
		send(t, h, ue)
		expired(t, sent)
		h.srv.ueModGuardOverride = time.Minute
		send(t, h, ue)
		h.dispatch(ueModAnswer(t, true, 1, 101))
		if sent() || len(h.srv.ueMods) != 0 {
			t.Fatal("answer of the second request not applied")
		}
	})
	t.Run("second request supervised", func(t *testing.T) {
		h, ue, sent := setup(t)
		send(t, h, ue)
		expired(t, sent)
		send(t, h, ue)
		expired(t, sent)
	})
	t.Run("error indication", func(t *testing.T) {
		h, ue, sent := setup(t)
		h.srv.ueModGuardOverride = time.Minute
		send(t, h, ue)
		amfID, ran := int64(1), int64(101)
		pdu, err := BuildErrorIndication(ErrorIndicationParams{AMFUENGAPID: &amfID, RANUENGAPID: &ran,
			CausePresent: ngapType.CausePresentMisc, CauseValue: 5})
		if err != nil {
			t.Fatal(err)
		}
		h.dispatch(pdu)
		if sent() {
			t.Fatal("ERROR INDICATION not applied")
		}
	})
}

func TestNGResetClearsReleaseAndModification(t *testing.T) {
	h := newEHHarness(t)
	h.srv.AddGNBForTest("10.0.0.1:38412", h.gnb)
	ue, _ := h.srv.mgr.GetByNGAPId(1)
	ue.GNBAddr, ue.RANUENGAPId, ue.State = "10.0.0.1:38412", 101, amfctx.GMMRegistered
	h.gnb.UEs = map[int64]*amfctx.UEContext{101: ue}
	if err := h.srv.SendUEContextModificationRequest(ue); err != nil {
		t.Fatal(err)
	}
	ue.MarkN2Release("10.0.0.1:38412", 101)
	reset, err := BuildNGResetForTest(NGResetParams{ResetAll: true})
	if err != nil {
		t.Fatal(err)
	}
	h.srv.DispatchNGAPForTest(context.Background(), h.gnb, reset)
	h.srv.ueModMu.Lock()
	mods := len(h.srv.ueMods)
	h.srv.ueModMu.Unlock()
	if mods != 0 || ue.N2ReleaseOutstandingFor("10.0.0.1:38412", 101) {
		t.Fatalf("mods=%d, release still recorded=%v", mods, ue.N2ReleaseOutstandingFor("10.0.0.1:38412", 101))
	}
}
