package ngap

// Feature off: NG Setup and the unknown 5G-S-TMSI reject keep their bytes.
// Ref: docs/procedures/OverloadControl.md §9 T1.

import (
	"context"
	"encoding/hex"
	"log/slog"
	"slices"
	"testing"

	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
)

func TestOverloadOffBytesUnchanged(t *testing.T) {
	mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01", AMFRegionID: 1, AMFID: 1}, nil, nil, nil)
	s := NewServer("127.0.0.1:0", mgr, nil, AMFConfig{Name: "amf", MCC: "001", MNC: "01", RegionID: 1, SetID: 1, AMFID: 1,
		SNSSAIs: []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}}, slog.New(slog.DiscardHandler))
	gnb := &GNBContext{UEs: map[int64]*amfctx.UEContext{}, IdleUEs: map[int64]*amfctx.UEContext{}}
	var sent []string
	gnb.SetTransportForTest("10.0.0.1:1", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		sent = append(sent, hex.EncodeToString(b))
		return len(b), nil
	})
	s.AddGNBForTest("10.0.0.1:1", gnb)
	s.handleNGSetup(context.Background(), gnb, &Message{Value: &NGSetupRequest{
		RANNode:         GlobalRANNode{Type: RANNodeTypeGNB, MCC: "001", MNC: "01", GNBID: 1, GNBIDBitLen: 32},
		SupportedTAList: []SupportedTA{plmnTA(1, "001", "01")},
	}})
	tmsi := uint32(0xdeadbeef)
	// Integrity protected mobility registration update (5GS registration type 2).
	pdu, _ := hex.DecodeString("7e0100000000007e004172000bf200f110010041deadbeef")
	s.handleInitialUEMessage(context.Background(), gnb, &Message{Value: &InitialUEMessage{
		RANUENGAPId: 7, NASPdu: pdu, FiveGSTMSI: &tmsi}})
	want := []string{ // captured before AMF overload control existed
		"2015002c000004000100050100616d6600600008000000f11001004100564001640050000b0000f11000001008000001",
		"00044018000003000a0002000100550002000700260005047e00440a",
		"002900100000020072000400010007000f400140",
	}
	if !slices.Equal(sent, want) {
		t.Fatalf("PDUs = %v, want %v", sent, want)
	}
}
