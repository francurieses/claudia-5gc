package ngap

// NG Setup served Tracking Area enforcement (AMF-046).
// Ref: TS 38.413 §8.7.1.2, §8.7.1.3, §8.7.1.4, §9.2.6.3, §9.3.1.2, §9.3.1.56.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

func plmnTA(tac uint32, mcc, mnc string) SupportedTA {
	return SupportedTA{TAC: tac, BroadcastPLMNs: []PLMNSlice{{MCC: mcc, MNC: mnc}}}
}

func TestFilterServedTAs(t *testing.T) {
	cfg := AMFConfig{MCC: "001", MNC: "01", ServedTACs: []uint32{1}}
	mixed := SupportedTA{TAC: 1, BroadcastPLMNs: []PLMNSlice{{MCC: "999", MNC: "99"}, {MCC: "001", MNC: "01"}}}
	for _, tc := range []struct {
		name string
		cfg  AMFConfig
		in   []SupportedTA
		want []uint32
	}{
		{"full match", cfg, []SupportedTA{plmnTA(1, "001", "01")}, []uint32{1}},
		{"partial match keeps served only", cfg, []SupportedTA{plmnTA(1, "001", "01"), plmnTA(99, "001", "01")}, []uint32{1}},
		{"no TAC match", cfg, []SupportedTA{plmnTA(99, "001", "01")}, nil},
		{"unserved PLMN", cfg, []SupportedTA{plmnTA(1, "999", "99")}, nil},
		{"served TAC, MNC length differs", cfg, []SupportedTA{plmnTA(1, "001", "001")}, nil},
		{"mixed broadcast PLMNs", cfg, []SupportedTA{mixed}, []uint32{1}},
		{"empty served TACs = PLMN check only", AMFConfig{MCC: "001", MNC: "01"}, []SupportedTA{plmnTA(99, "001", "01")}, []uint32{99}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []uint32
			for _, ta := range filterServedTAs(tc.in, tc.cfg) {
				got = append(got, ta.TAC)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("served TACs = %v, want %v", got, tc.want)
			}
		})
	}
	// Within a kept TA only the served PLMN entry remains.
	out := filterServedTAs([]SupportedTA{mixed}, cfg)
	if len(out) != 1 || len(out[0].BroadcastPLMNs) != 1 || out[0].BroadcastPLMNs[0].MCC != "001" {
		t.Errorf("broadcast PLMNs after filter = %+v", out)
	}
}

// ngSetupHarness runs handleNGSetup for a gNB broadcasting tas and captures the
// PDUs the AMF writes.
func ngSetupHarness(t *testing.T, cfg AMFConfig, tas []SupportedTA) (*GNBContext, [][]byte) {
	t.Helper()
	s := newRegistryServer(&fakeClock{t: time.Unix(1000, 0)})
	s.cfg = cfg
	gnb := &GNBContext{
		RemoteAddrs: []string{"10.0.0.1"},
		State:       GNBStateSCTPUp,
		UEs:         map[int64]*amfctx.UEContext{},
		IdleUEs:     map[int64]*amfctx.UEContext{},
	}
	var sent [][]byte
	gnb.SetTransportForTest("10.0.0.1:1", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		sent = append(sent, append([]byte(nil), b...))
		return len(b), nil
	})
	req := &NGSetupRequest{
		GlobalRANNodeID: []byte{0x00, 0xF1, 0x10, 0, 0, 0, 1},
		RANNode:         GlobalRANNode{Type: RANNodeTypeGNB, MCC: "001", MNC: "01", GNBID: 1, GNBIDBitLen: 32},
		RANNodeName:     "gnb-a",
		SupportedTAList: tas,
	}
	s.handleNGSetup(context.Background(), gnb, &Message{Value: req})
	return gnb, sent
}

func TestHandleNGSetup_ServedTAEnforcement(t *testing.T) {
	cfg := AMFConfig{Name: "amf", MCC: "001", MNC: "01", ServedTACs: []uint32{1}}
	t.Run("full match -> RESPONSE, NG_READY", func(t *testing.T) {
		gnb, sent := ngSetupHarness(t, cfg, []SupportedTA{plmnTA(1, "001", "01")})
		if len(sent) != 1 || !isSuccessfulNGSetup(t, sent[0]) {
			t.Fatalf("want one NG SETUP RESPONSE, got %d PDUs", len(sent))
		}
		if gnb.State != GNBStateNGReady {
			t.Errorf("gNB state = %v, want NG_READY", gnb.State)
		}
		if len(gnb.SupportedTAs) != 1 {
			t.Errorf("stored TAs = %+v, want exactly the one served TA", gnb.SupportedTAs)
		}
	})
	t.Run("partial match -> RESPONSE, only served TA kept", func(t *testing.T) {
		gnb, sent := ngSetupHarness(t, cfg, []SupportedTA{plmnTA(1, "001", "01"), plmnTA(99, "001", "01")})
		if len(sent) != 1 || !isSuccessfulNGSetup(t, sent[0]) {
			t.Fatalf("want one NG SETUP RESPONSE, got %d PDUs", len(sent))
		}
		if gnb.State != GNBStateNGReady {
			t.Errorf("gNB state = %v, want NG_READY", gnb.State)
		}
		if len(gnb.SupportedTAs) != 1 {
			t.Fatalf("stored TAs = %+v, want only the served TAC 1", gnb.SupportedTAs)
		}
		if gnb.SupportedTAs[0].TAC != 1 {
			t.Errorf("stored TAC = %d, want 1 (TAC 99 must be dropped)", gnb.SupportedTAs[0].TAC)
		}
	})
	for name, tas := range map[string][]SupportedTA{
		"no TAC match":  {plmnTA(99, "001", "01")},
		"unserved PLMN": {plmnTA(1, "999", "99")},
	} {
		t.Run(name+" -> FAILURE, stays SCTP_UP", func(t *testing.T) {
			gnb, sent := ngSetupHarness(t, cfg, tas)
			if len(sent) != 1 {
				t.Fatalf("want one PDU, got %d", len(sent))
			}
			pdu, err := libngap.Decoder(sent[0])
			if err != nil || pdu.UnsuccessfulOutcome == nil || pdu.UnsuccessfulOutcome.Value.NGSetupFailure == nil {
				t.Fatalf("not an NG SETUP FAILURE: %v", err)
			}
			var cause *ngapType.Cause
			var ttw *ngapType.TimeToWait
			for _, ie := range pdu.UnsuccessfulOutcome.Value.NGSetupFailure.ProtocolIEs.List {
				cause, ttw = pickFailureIE(ie, cause, ttw)
			}
			if cause == nil || cause.Present != ngapType.CausePresentMisc ||
				cause.Misc.Value != ngapType.CauseMiscPresentUnknownPLMNOrSNPN {
				t.Errorf("cause = %+v, want misc unknown-PLMN-or-SNPN", cause)
			}
			if ttw == nil || ttw.Value != ngapType.TimeToWaitPresentV10s {
				t.Errorf("time to wait = %+v, want v10s", ttw)
			}
			if gnb.State != GNBStateSCTPUp {
				t.Errorf("gNB state = %v, want SCTP_UP after NG SETUP FAILURE", gnb.State)
			}
			if len(gnb.SupportedTAs) != 0 {
				t.Errorf("stored TAs = %+v, want none after NG SETUP FAILURE", gnb.SupportedTAs)
			}
		})
	}
}

func pickFailureIE(ie ngapType.NGSetupFailureIEs, c *ngapType.Cause, w *ngapType.TimeToWait) (*ngapType.Cause, *ngapType.TimeToWait) {
	switch ie.Value.Present {
	case ngapType.NGSetupFailureIEsPresentCause:
		c = ie.Value.Cause
	case ngapType.NGSetupFailureIEsPresentTimeToWait:
		w = ie.Value.TimeToWait
	}
	return c, w
}

func isSuccessfulNGSetup(t *testing.T, b []byte) bool {
	t.Helper()
	pdu, err := libngap.Decoder(b)
	return err == nil && pdu.SuccessfulOutcome != nil && pdu.SuccessfulOutcome.Value.NGSetupResponse != nil
}

// checkGolden compares got with testdata/ngsetup/<name>.hex (UPDATE_GOLDEN=1 writes it).
func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "ngsetup", name+".hex")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(hex.EncodeToString(got)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if want := strings.TrimSpace(string(raw)); hex.EncodeToString(got) != want {
		t.Errorf("%s: got %x, want %s", name, got, want)
	}
}

// TestNGSetupFailureGolden freezes the NG SETUP FAILURE bytes: Cause misc
// unknown-PLMN-or-SNPN + Time to Wait v10s (hand-computed in
// docs/procedures/NgSetup.md §4.1) and the legacy Cause-only builder.
func TestNGSetupFailureGolden(t *testing.T) {
	ttw := ngapType.TimeToWait{Value: ngSetupUnservedTimeToWait}
	misc := int64(ngapType.CauseMiscPresentUnknownPLMNOrSNPN)
	cd := &ngapType.CriticalityDiagnostics{}
	checkGolden(t, "failure-misc-unknown-plmn-ttw-v10s",
		BuildNGSetupFailureWithTimeToWait(ngapType.CausePresentMisc, misc, &ttw, nil))
	checkGolden(t, "failure-misc-unknown-plmn-ttw-v10s-cd",
		BuildNGSetupFailureWithTimeToWait(ngapType.CausePresentMisc, misc, &ttw, cd))
	checkGolden(t, "failure-cause-only-legacy",
		BuildNGSetupFailure(ngapType.CausePresentProtocol, int64(ngapType.CauseProtocolPresentSemanticError)))
	// The legacy builders must equal the new one with Time to Wait omitted.
	if string(BuildNGSetupFailureWithDiagnostics(ngapType.CausePresentMisc, misc, cd)) !=
		string(BuildNGSetupFailureWithTimeToWait(ngapType.CausePresentMisc, misc, nil, cd)) {
		t.Error("BuildNGSetupFailureWithDiagnostics diverges from the Time-to-Wait-less new builder")
	}
}

// TestNGSetupResponseServedGNBGolden proves the NG SETUP RESPONSE for a served
// TAC-1 gNB (full match) is byte-stable.
func TestNGSetupResponseServedGNBGolden(t *testing.T) {
	cfg := AMFConfig{Name: "5GC-AMF", MCC: "001", MNC: "01", RegionID: 2, SetID: 1, AMFID: 1,
		ServedTACs: []uint32{1}, SNSSAIs: []amfctx.SNSSAISubscribed{{SST: 1, SD: "000001"}}}
	_, sent := ngSetupHarness(t, cfg, []SupportedTA{plmnTA(1, "001", "01")})
	if len(sent) != 1 {
		t.Fatalf("want one PDU, got %d", len(sent))
	}
	checkGolden(t, "response-served-tac1", sent[0])
	if want := BuildNGSetupResponseWithDiagnostics(cfg.Name, cfg.MCC, cfg.MNC, cfg.RegionID, cfg.SetID, cfg.AMFID, cfg.SNSSAIs, nil); string(want) != string(sent[0]) {
		t.Error("served-gNB response differs from the unchanged builder output")
	}
}

// A repeat NG Setup that fails erases the previous configuration: the gNB leaves
// NG_READY and keeps no Supported TAs. Ref: TS 38.413 §8.7.1.2, §8.7.1.3
func TestHandleNGSetup_RepeatFailureClearsReadyGNB(t *testing.T) {
	cfg := AMFConfig{Name: "amf", MCC: "001", MNC: "01", ServedTACs: []uint32{1}}
	gnb, _ := ngSetupHarness(t, cfg, []SupportedTA{plmnTA(1, "001", "01")})
	if gnb.State != GNBStateNGReady || len(gnb.SupportedTAs) != 1 {
		t.Fatalf("precondition: state %v, TAs %+v; want NG_READY with 1 TA", gnb.State, gnb.SupportedTAs)
	}
	s := newRegistryServer(&fakeClock{t: time.Unix(1000, 0)})
	s.cfg = cfg
	var sent [][]byte
	gnb.SetTransportForTest("10.0.0.1:1", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		sent = append(sent, append([]byte(nil), b...))
		return len(b), nil
	})
	req := &NGSetupRequest{
		GlobalRANNodeID: []byte{0x00, 0xF1, 0x10, 0, 0, 0, 1},
		RANNode:         GlobalRANNode{Type: RANNodeTypeGNB, MCC: "001", MNC: "01", GNBID: 1, GNBIDBitLen: 32},
		RANNodeName:     "gnb-a",
		SupportedTAList: []SupportedTA{plmnTA(99, "001", "01")},
	}
	s.handleNGSetup(context.Background(), gnb, &Message{Value: req})
	if len(sent) != 1 || isSuccessfulNGSetup(t, sent[0]) {
		t.Fatalf("want one NG SETUP FAILURE, got %d PDUs", len(sent))
	}
	if gnb.State == GNBStateNGReady {
		t.Errorf("gNB state = %v, want not NG_READY after failed repeat NG Setup", gnb.State)
	}
	if len(gnb.SupportedTAs) != 0 {
		t.Errorf("stored TAs = %+v, want empty after failed repeat NG Setup", gnb.SupportedTAs)
	}
}

// jsonDupKeys returns the top-level keys that occur more than once in one JSON
// object line (a raw token walk, since map decoding would hide duplicates).
func jsonDupKeys(t *testing.T, line []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not a JSON object: %s", line)
	}
	seen := map[string]int{}
	var dups []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatalf("token: %v in %s", err, line)
		}
		key := k.(string)
		if seen[key]++; seen[key] == 2 {
			dups = append(dups, key)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("value: %v in %s", err, line)
		}
	}
	return dups
}

// Every log line emitted by handleNGSetup carries each JSON key once.
func TestHandleNGSetup_LogLinesHaveNoDuplicateKeys(t *testing.T) {
	cfg := AMFConfig{Name: "amf", MCC: "001", MNC: "01", ServedTACs: []uint32{1}}
	cases := map[string][]SupportedTA{
		"no match": {plmnTA(99, "001", "01")},
		"partial":  {plmnTA(1, "001", "01"), plmnTA(99, "001", "01")},
		"full":     {plmnTA(1, "001", "01")},
	}
	for name, tas := range cases {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			s := newRegistryServer(&fakeClock{t: time.Unix(1000, 0)})
			s.cfg = cfg
			s.logger = slog.New(slog.NewJSONHandler(&buf, nil)).With("component", "ngap")
			gnb := &GNBContext{
				RemoteAddrs: []string{"10.0.0.1"},
				State:       GNBStateSCTPUp,
				UEs:         map[int64]*amfctx.UEContext{},
				IdleUEs:     map[int64]*amfctx.UEContext{},
			}
			gnb.SetTransportForTest("10.0.0.1:1", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
				return len(b), nil
			})
			req := &NGSetupRequest{
				GlobalRANNodeID: []byte{0x00, 0xF1, 0x10, 0, 0, 0, 1},
				RANNode:         GlobalRANNode{Type: RANNodeTypeGNB, MCC: "001", MNC: "01", GNBID: 1, GNBIDBitLen: 32},
				RANNodeName:     "gnb-a",
				SupportedTAList: tas,
			}
			s.handleNGSetup(context.Background(), gnb, &Message{Value: req})
			lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
			if len(lines) < 3 {
				t.Fatalf("expected several log lines, got %d", len(lines))
			}
			for _, l := range lines {
				if d := jsonDupKeys(t, l); len(d) > 0 {
					t.Errorf("duplicate keys %v in %s", d, l)
				}
			}
		})
	}
}
