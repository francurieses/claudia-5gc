package ngap

// AMF overload control: OVERLOAD START / STOP, NG Setup interaction, RRC
// Establishment Cause and the unknown 5G-S-TMSI reject.
// Ref: TS 38.413 §8.7.1.1, §8.7.7, §8.7.8; TS 24.501 §5.3.9;
// docs/procedures/OverloadControl.md §9 (T1-T6, T13).

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/free5gc/aper"
	"github.com/ishidawataru/sctp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

const (
	wantStart    = "00164008000001000200 0110"
	wantStartPct = "0016400d00000200020001100009400162"
	wantStop     = "00170003000000"
)

func nospace(s string) string { return strings.ReplaceAll(s, " ", "") }

// T3: golden bytes of design §5.2 and decode back, IE order 2 then 9.
func TestOverloadStartStopEncoding(t *testing.T) {
	for _, tc := range []struct {
		name string
		pct  int
		want string
		ids  []int64
	}{
		{"default action", 0, wantStart, []int64{2}},
		{"with traffic load reduction", 50, wantStartPct, []int64{2, 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := BuildOverloadStart(overload.ActionRejectRRCCRSignalling, tc.pct)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(b); got != nospace(tc.want) {
				t.Errorf("bytes = %s, want %s", got, nospace(tc.want))
			}
			pdu, err := libngap.Decoder(b)
			if err != nil {
				t.Fatal(err)
			}
			im := pdu.InitiatingMessage
			if im.ProcedureCode.Value != 22 || im.Criticality.Value != ngapType.CriticalityPresentIgnore {
				t.Errorf("procedure %d criticality %d", im.ProcedureCode.Value, im.Criticality.Value)
			}
			var ids []int64
			for _, ie := range im.Value.OverloadStart.ProtocolIEs.List {
				ids = append(ids, ie.Id.Value)
			}
			if !slices.Equal(ids, tc.ids) {
				t.Errorf("IE ids = %v, want %v", ids, tc.ids)
			}
		})
	}
	for name, v := range map[string]aper.Enumerated{
		overload.ActionRejectNonEmergencyMoDt: 0, overload.ActionRejectRRCCRSignalling: 1,
		overload.ActionPermitEmergencyAndMT: 2, overload.ActionPermitHighPriorityAndMT: 3,
	} {
		b, err := BuildOverloadStart(name, 0)
		if err != nil {
			t.Fatal(err)
		}
		pdu, err := libngap.Decoder(b)
		if err != nil {
			t.Fatal(err)
		}
		got := pdu.InitiatingMessage.Value.OverloadStart.ProtocolIEs.List[0].Value.AMFOverloadResponse.OverloadAction.Value
		if got != v {
			t.Errorf("%s = %d, want %d", name, got, v)
		}
	}
	if _, err := BuildOverloadStart("bogus", 0); err == nil {
		t.Error("unknown action accepted")
	}
	b, err := BuildOverloadStop()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(b); got != wantStop {
		t.Errorf("STOP = %s, want %s", got, wantStop)
	}
	pdu, err := libngap.Decoder(b)
	if err != nil {
		t.Fatal(err)
	}
	im := pdu.InitiatingMessage
	if im.ProcedureCode.Value != 23 || im.Criticality.Value != ngapType.CriticalityPresentReject ||
		len(im.Value.OverloadStop.ProtocolIEs.List) != 0 {
		t.Errorf("STOP decoded = %+v", im)
	}
}

type ovlGNB struct {
	g    *GNBContext
	mu   sync.Mutex
	sent []string
	fail bool
}

func (o *ovlGNB) count(hexPDU string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, p := range o.sent {
		if p == nospace(hexPDU) {
			n++
		}
	}
	return n
}

func (o *ovlGNB) pdus() []string { o.mu.Lock(); defer o.mu.Unlock(); return slices.Clone(o.sent) }

func (o *ovlGNB) setFail(v bool) { o.mu.Lock(); o.fail = v; o.mu.Unlock() }

type captureNAS struct {
	mu    sync.Mutex
	marks []*amfctx.InitialUEMessageInfo
	ues   []*amfctx.UEContext
}

func (c *captureNAS) HandleNASMessage(_ context.Context, ue *amfctx.UEContext, _ []byte) error {
	ue.Lock()
	m := ue.NASInitialUEMessage
	ue.Unlock()
	c.mu.Lock()
	c.marks, c.ues = append(c.marks, m), append(c.ues, ue)
	c.mu.Unlock()
	return nil
}

type ovlEnv struct {
	s   *Server
	mgr *amfctx.Manager
	clk *fakeClock
	nas *captureNAS
}

func newOvlEnv(t *testing.T, on bool) *ovlEnv {
	t.Helper()
	e := &ovlEnv{clk: &fakeClock{t: time.Unix(1_000_000, 0)}, nas: &captureNAS{}}
	e.mgr = amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01", AMFRegionID: 1, AMFID: 1}, nil, nil, nil)
	e.s = NewServer("127.0.0.1:0", e.mgr, e.nas, AMFConfig{Name: "amf", MCC: "001", MNC: "01", RegionID: 1, SetID: 1, AMFID: 1},
		slog.New(slog.DiscardHandler))
	cfg := overload.Config{}
	if on {
		cfg = overload.Config{StartThreshold: 10, StopThreshold: 4}
	}
	c, err := overload.New(cfg, overload.WithClock(e.clk.now))
	if err != nil {
		t.Fatal(err)
	}
	e.s.WithOverloadControl(c)
	return e
}

func (e *ovlEnv) gnb(name string, id uint32, ready bool) *ovlGNB {
	o := &ovlGNB{g: newTestGNB(e.clk, name, id)}
	o.g.SetTransportForTest(name, func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.fail {
			return 0, errors.New("write failed")
		}
		o.sent = append(o.sent, hex.EncodeToString(b))
		return len(b), nil
	})
	e.s.AddGNBForTest(name, o.g)
	if ready {
		e.s.CompleteNGSetupForTest(o.g)
	}
	return o
}

// load delivers n INITIAL UE MESSAGEs (SUCI registration) on o.
func (e *ovlEnv) load(o *ovlGNB, n int) {
	for i := range n {
		e.s.handleInitialUEMessage(context.Background(), o.g, &Message{Value: &InitialUEMessage{
			RANUENGAPId: int64(1000 + i), NASPdu: []byte{0x7e, 0x00, 0x41, 0x01}}})
	}
}

func (e *ovlEnv) pass(secs int) {
	for range secs {
		e.clk.advance(time.Second)
		e.s.TickOverloadForTest(context.Background())
	}
}

func (e *ovlEnv) reconcile() { e.s.ReconcileOverloadForTest(context.Background()) }

func (e *ovlEnv) ngSetup(o *ovlGNB, tac uint32) {
	e.s.cfg.ServedTACs = []uint32{1}
	e.s.handleNGSetup(context.Background(), o.g, &Message{Value: &NGSetupRequest{
		RANNode: o.g.RANNode, SupportedTAList: []SupportedTA{plmnTA(tac, "001", "01")}}})
}

// T1: feature off, a message storm sends nothing.
func TestOverloadOffSendsNothing(t *testing.T) {
	e := newOvlEnv(t, false)
	a := e.gnb("a", 1, true)
	e.load(a, 200)
	e.reconcile()
	e.pass(30)
	if len(a.pdus()) != 0 {
		t.Fatalf("PDUs = %v", a.pdus())
	}
}

// T2 and T4.
func TestOverloadStartStopToReadyGNBs(t *testing.T) {
	e := newOvlEnv(t, true)
	a, b, c := e.gnb("a", 1, true), e.gnb("b", 2, true), e.gnb("c", 3, false)
	e.load(a, 9)
	e.reconcile()
	if len(a.pdus()) != 0 {
		t.Fatalf("below threshold: %v", a.pdus())
	}
	e.load(a, 1)
	e.reconcile()
	if v := testutil.ToFloat64(metrics.AMFOverloadActive); v != 1 {
		t.Fatalf("overload gauge = %v, want 1", v)
	}
	e.load(a, 20)
	e.reconcile()
	e.reconcile()
	if a.count(wantStart) != 1 || b.count(wantStart) != 1 || len(c.pdus()) != 0 {
		t.Fatalf("a=%v b=%v c=%v", a.pdus(), b.pdus(), c.pdus())
	}
	e.pass(19)
	if a.count(wantStop) != 0 {
		t.Fatal("STOP before the hold elapsed")
	}
	e.pass(5)
	if a.count(wantStop) != 1 || b.count(wantStop) != 1 || len(c.pdus()) != 0 {
		t.Fatalf("a=%v b=%v c=%v", a.pdus(), b.pdus(), c.pdus())
	}
	if v := testutil.ToFloat64(metrics.AMFOverloadActive); v != 0 {
		t.Fatalf("overload gauge = %v, want 0", v)
	}
	// A new crossing is a new episode.
	e.load(a, 10)
	e.reconcile()
	if a.count(wantStart) != 2 {
		t.Fatalf("second episode: %v", a.pdus())
	}
}

// T5: NG Setup during overload: new, repeated, rejected, failed response write.
func TestOverloadNGSetup(t *testing.T) {
	e := newOvlEnv(t, true)
	a := e.gnb("a", 1, true)
	e.load(a, 10)
	e.reconcile()

	n := e.gnb("n", 2, false)
	e.ngSetup(n, 1)
	e.reconcile()
	p := n.pdus()
	if len(p) != 2 || !strings.HasPrefix(p[0], "2015") || p[1] != nospace(wantStart) {
		t.Fatalf("new gNB: %v, want NG SETUP RESPONSE then START", p)
	}

	e.ngSetup(n, 1) // repeated
	e.reconcile()
	p = n.pdus()
	if len(p) != 4 || !strings.HasPrefix(p[2], "2015") || p[3] != nospace(wantStart) {
		t.Fatalf("repeated setup: %v", p)
	}

	e.ngSetup(n, 99) // rejected
	e.reconcile()
	p = n.pdus()
	if len(p) != 5 || !strings.HasPrefix(p[4], "4015") {
		t.Fatalf("rejected setup: %v, want NG SETUP FAILURE and no START", p)
	}
	e.pass(30)
	if n.count(wantStop) != 0 {
		t.Fatal("STOP to a gNB whose START flag was cleared")
	}

	// Failed response write: no START until a setup is answered.
	e.load(a, 10)
	n.setFail(true)
	e.ngSetup(n, 1)
	n.setFail(false)
	e.reconcile()
	if len(n.pdus()) != 5 {
		t.Fatalf("START after a failed NG SETUP RESPONSE write: %v", n.pdus())
	}
	e.ngSetup(n, 1)
	e.reconcile()
	if p = n.pdus(); len(p) != 7 || p[6] != nospace(wantStart) {
		t.Fatalf("after a successful setup: %v", p)
	}
}

// T5: START must not precede the NG SETUP RESPONSE of a setup in progress.
func TestOverloadNoStartWhileSetupInProgress(t *testing.T) {
	e := newOvlEnv(t, true)
	a := e.gnb("a", 1, true)
	var seen []string
	a.g.SetTransportForTest("a", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		if b[0] == 0x20 { // NG SETUP RESPONSE: a reconcile runs concurrently here
			e.load(e.gnb("x", 9, false), 10)
			e.reconcile()
		}
		seen = append(seen, hex.EncodeToString(b[:2]))
		return len(b), nil
	})
	e.ngSetup(a, 1)
	e.reconcile()
	if want := []string{"2015", "0016"}; !slices.Equal(seen, want) {
		t.Fatalf("order = %v, want %v", seen, want)
	}
}

// T6: failed writes are retried by the ticker; a removed gNB is left alone.
func TestOverloadWriteFailureRetried(t *testing.T) {
	e := newOvlEnv(t, true)
	a := e.gnb("a", 1, true)
	a.setFail(true)
	e.load(a, 10)
	e.reconcile()
	a.setFail(false)
	e.pass(1)
	if a.count(wantStart) != 1 {
		t.Fatalf("START not retried: %v", a.pdus())
	}
	a.setFail(true)
	e.pass(30)
	a.setFail(false)
	e.pass(1)
	if a.count(wantStop) != 1 {
		t.Fatalf("STOP not retried: %v", a.pdus())
	}
	e.pass(3)
	if a.count(wantStop) != 1 {
		t.Fatal("STOP repeated")
	}
	e.load(a, 10)
	e.s.DisconnectGNBForTest("a", GNBDisconnectSCTPClosed)
	e.reconcile()
	if a.count(wantStart) != 1 {
		t.Fatal("START to a disconnected gNB")
	}
}

func TestOverloadConcurrent(t *testing.T) {
	e := newOvlEnv(t, true)
	e.gnb("a", 1, true)
	b := e.gnb("b", 2, true)
	c := e.s.overload
	var wg sync.WaitGroup
	for _, f := range []func(){
		c.Observe,
		c.Tick,
		func() { c.Active() },
		e.reconcile,
		func() { e.ngSetup(b, 1) },
		func() { e.s.GNBSnapshots() },
		func() { e.clk.advance(100 * time.Millisecond) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				f()
			}
		}()
	}
	wg.Wait()
}

// The run loop sends START on the state change and ends with the context.
func TestOverloadRunLoop(t *testing.T) {
	e := newOvlEnv(t, true)
	a := e.gnb("a", 1, true)
	got := make(chan string, 8)
	a.g.SetTransportForTest("a", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		got <- hex.EncodeToString(b)
		return len(b), nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.s.runOverloadControl(ctx); close(done) }()
	for range 10 {
		e.s.overload.Observe()
	}
	select {
	case p := <-got:
		if p != nospace(wantStart) {
			t.Fatalf("PDU = %s", p)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no START from the run loop")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("run loop did not end with the context")
	}
}

// The RRC Establishment Cause is decoded, extension values included.
func TestInitialUEMessageRRCCause(t *testing.T) {
	for v := -1; v <= 11; v++ {
		msg := &ngapType.InitialUEMessage{}
		add := func(id int64, val ngapType.InitialUEMessageIEsValue) {
			msg.ProtocolIEs.List = append(msg.ProtocolIEs.List, ngapType.InitialUEMessageIEs{
				Id: ngapType.ProtocolIEID{Value: id}, Value: val})
		}
		add(ngapType.ProtocolIEIDRANUENGAPID, ngapType.InitialUEMessageIEsValue{
			Present: ngapType.InitialUEMessageIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: 1}})
		if v >= 0 {
			add(ngapType.ProtocolIEIDRRCEstablishmentCause, ngapType.InitialUEMessageIEsValue{
				Present:               ngapType.InitialUEMessageIEsPresentRRCEstablishmentCause,
				RRCEstablishmentCause: &ngapType.RRCEstablishmentCause{Value: aper.Enumerated(v)}})
		}
		b, err := libngap.Encoder(ngapType.NGAPPDU{
			Present: ngapType.NGAPPDUPresentInitiatingMessage,
			InitiatingMessage: &ngapType.InitiatingMessage{
				ProcedureCode: ngapType.ProcedureCode{Value: ngapType.ProcedureCodeInitialUEMessage},
				Criticality:   ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
				Value: ngapType.InitiatingMessageValue{
					Present: ngapType.InitiatingMessagePresentInitialUEMessage, InitialUEMessage: msg},
			}})
		if err != nil {
			t.Fatalf("cause %d: encode: %v", v, err)
		}
		m, _, err := decodeNGAPPDUWithRaw(b)
		if err != nil {
			t.Fatalf("cause %d: decode: %v", v, err)
		}
		got := m.Value.(*InitialUEMessage).RRCEstablishmentCause
		switch {
		case v < 0 && got != nil:
			t.Errorf("absent cause decoded as %d", *got)
		case v >= 0 && (got == nil || *got != int64(v)):
			t.Errorf("cause %d decoded as %v", v, got)
		}
	}
}

// The INITIAL UE MESSAGE marker is set on both paths and cleared afterwards.
func TestInitialUEMessageMarker(t *testing.T) {
	e := newOvlEnv(t, false)
	a := e.gnb("a", 1, true)
	cause := int64(3)
	e.s.handleInitialUEMessage(context.Background(), a.g, &Message{Value: &InitialUEMessage{
		RANUENGAPId: 1, NASPdu: []byte{0x7e, 0x00, 0x41, 0x01}, RRCEstablishmentCause: &cause}})
	fresh := e.fresh(t)
	e.mgr.AssignGUTI(context.Background(), fresh)
	ue := fresh
	e.s.handleInitialUEMessage(context.Background(), a.g, &Message{Value: ownTMSIMessage(e, ue, 2)})
	e.s.WaitUESerialForTest(ue.AMFUENGAPId)
	e.nas.mu.Lock()
	defer e.nas.mu.Unlock()
	if len(e.nas.marks) != 2 || e.nas.marks[0] == nil || e.nas.marks[1] == nil {
		t.Fatalf("marks = %v", e.nas.marks)
	}
	if c := e.nas.marks[0].RRCCause; c == nil || *c != 3 {
		t.Errorf("fresh path cause = %v", c)
	}
	if e.nas.marks[1].RRCCause != nil || e.nas.ues[1] != ue {
		t.Error("returning path: want absent cause on the stored context")
	}
	ue.Lock()
	defer ue.Unlock()
	if ue.NASInitialUEMessage != nil {
		t.Error("marker not cleared")
	}
}

// fresh returns the context of the first NAS dispatch, after its serial task.
func (e *ovlEnv) fresh(t *testing.T) *amfctx.UEContext {
	t.Helper()
	ue, ok := e.mgr.GetByNGAPId(1)
	if !ok {
		t.Fatal("no context")
	}
	e.s.WaitUESerialForTest(ue.AMFUENGAPId)
	return ue
}

// T13: unknown 5G-S-TMSI update: #22 + T3346 while overloaded, else #10.
func TestOverloadUnknownTMSI(t *testing.T) {
	const tail = "004172000bf200f110010041deadbeef" // REGISTRATION REQUEST body
	for _, tc := range []struct {
		name    string
		on      bool
		regType string
		cause   *int64
		wantNAS string
	}{
		{"mobility overloaded", true, "72", nil, "7e0044165f01"},
		{"periodic overloaded", true, "73", i64(3), "7e0044165f01"},
		{"exempt cause", true, "72", i64(1), "7e00440a"},
		{"not overloaded", false, "72", nil, "7e00440a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newOvlEnv(t, true)
			a := e.gnb("a", 1, true)
			if tc.on {
				for range 10 {
					e.s.overload.Observe()
				}
			}
			tmsi := uint32(0xdeadbeef)
			pdu, _ := hex.DecodeString("7e0100000000007e0041" + tc.regType + tail[6:])
			procedure := "MobilityRegistrationUpdate"
			if tc.regType == "73" {
				procedure = "PeriodicRegistrationUpdate"
			}
			rejects := metrics.AMFOverloadRejectsTotal.WithLabelValues(procedure)
			before := testutil.ToFloat64(rejects)
			e.s.handleInitialUEMessage(context.Background(), a.g, &Message{Value: &InitialUEMessage{
				RANUENGAPId: 7, NASPdu: pdu, FiveGSTMSI: &tmsi, RRCEstablishmentCause: tc.cause}})
			p := a.pdus()
			if len(p) != 2 || !strings.Contains(p[0], tc.wantNAS) || !strings.HasPrefix(p[1], "0029") {
				t.Fatalf("PDUs = %v, want NAS %s then UE CONTEXT RELEASE COMMAND", p, tc.wantNAS)
			}
			want := 0.0
			if strings.HasSuffix(tc.wantNAS, "165f01") { // #22 + T3346
				want = 1
			}
			if got := testutil.ToFloat64(rejects) - before; got != want {
				t.Fatalf("congestion rejects = %v, want %v", got, want)
			}
		})
	}
}

// ownTMSIMessage builds a returning-UE INITIAL UE MESSAGE (SERVICE REQUEST
// header, integrity protected) carrying this AMF's 5G-S-TMSI for ue.
func ownTMSIMessage(e *ovlEnv, ue *amfctx.UEContext, ran int64) *InitialUEMessage {
	tmsi := ue.GUTI.TMSI
	return &InitialUEMessage{RANUENGAPId: ran, NASPdu: []byte{0x7e, 0x01, 0, 0, 0, 0, 0, 0x7e, 0x00, 0x4c},
		FiveGSTMSI:      &tmsi,
		FiveGSTMSISetID: e.mgr.AMFID.AMFSetID, FiveGSTMSIPointer: e.mgr.AMFID.AMFID}
}

// T8: the next CM-IDLE mobile reachable period lasts at least the T3346 sent; a
// disabled timer stays disabled. Ref: TS 24.501 §5.3.7
func TestOverloadMobileReachableAtLeastT3346(t *testing.T) {
	for _, tc := range []struct {
		normal, hint, want time.Duration
	}{
		{3 * time.Minute, 15 * time.Minute, 15 * time.Minute},
		{time.Hour, 15 * time.Minute, time.Hour},
		{3 * time.Minute, 0, 3 * time.Minute},
		{0, 15 * time.Minute, 0},
	} {
		e := newOvlEnv(t, true)
		e.s.WithTimerConfig(TimerConfig{MobileReachable: tc.normal})
		ue := e.mgr.AllocateUEContext(1)
		ue.OverloadBackoff = tc.hint
		e.s.StartMobileReachableTimer(ue)
		if got := ue.MobileReachableDur; got != tc.want {
			t.Errorf("normal %s hint %s: armed %s, want %s", tc.normal, tc.hint, got, tc.want)
		}
		e.s.StopUETimers(ue)
	}
}

type ovlLine map[string]any

// logLines captures the server's log and returns the lines with message msg.
func (e *ovlEnv) captureLog() func(msg string) []ovlLine {
	buf := &syncBuffer{}
	e.s.logger = slog.New(slog.NewJSONHandler(buf, nil))
	return func(msg string) []ovlLine {
		var out []ovlLine
		for _, raw := range strings.Split(buf.String(), "\n") {
			var l ovlLine
			if json.Unmarshal([]byte(raw), &l) == nil && l["msg"] == msg {
				out = append(out, l)
			}
		}
		return out
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func wait[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for " + what)
		panic("unreachable")
	}
}

// One blocked SCTP write must not delay START or STOP of the other gNBs, and the
// blocked gNB catches up with the latest state once its write returns.
func TestOverloadBlockedWriteDoesNotStallOtherGNBs(t *testing.T) {
	e := newOvlEnv(t, true)
	a, b := e.gnb("a", 1, true), e.gnb("b", 2, true)
	aGot, bGot := make(chan string, 16), make(chan string, 16)
	entered, release := make(chan struct{}, 16), make(chan struct{})
	a.g.SetTransportForTest("a", func(p []byte, _ *sctp.SndRcvInfo) (int, error) {
		entered <- struct{}{}
		<-release
		aGot <- hex.EncodeToString(p)
		return len(p), nil
	})
	b.g.SetTransportForTest("b", func(p []byte, _ *sctp.SndRcvInfo) (int, error) {
		bGot <- hex.EncodeToString(p)
		return len(p), nil
	})
	e.load(b, 10)
	first := make(chan struct{})
	go func() { e.reconcile(); close(first) }()
	wait(t, entered, "the blocked write")
	if p := wait(t, bGot, "START on b"); p != nospace(wantStart) {
		t.Fatalf("b got %s", p)
	}
	stopped := make(chan struct{})
	go func() { e.pass(30); close(stopped) }()
	if p := wait(t, bGot, "STOP on b"); p != nospace(wantStop) {
		t.Fatalf("b got %s", p)
	}
	wait(t, stopped, "the ticks")
	if len(entered) != 0 {
		t.Fatal("second concurrent write to the blocked gNB")
	}
	close(release)
	wait(t, first, "the first reconcile")
	if s, p := wait(t, aGot, "START on a"), wait(t, aGot, "STOP on a"); s != nospace(wantStart) || p != nospace(wantStop) {
		t.Fatalf("a got %s, %s", s, p)
	}
}

// A send failure is logged once per episode start / end.
func TestOverloadSendFailureLoggedPerEpisode(t *testing.T) {
	e := newOvlEnv(t, true)
	lines := e.captureLog()
	a := e.gnb("a", 1, true)
	a.setFail(true)
	const msg = "send overload message failed - retried"
	for episode := 1; episode <= 2; episode++ {
		e.load(a, 10)
		e.reconcile()
		e.reconcile()
		if got := len(lines(msg)); got != episode {
			t.Fatalf("episode %d: %d failure lines", episode, got)
		}
		e.pass(30)
	}
}

// One line per episode start and end, also when the change signal is coalesced.
func TestOverloadEpisodeLog(t *testing.T) {
	e := newOvlEnv(t, true)
	lines := e.captureLog()
	a := e.gnb("a", 1, true)
	e.load(a, 10)
	if len(lines("overload started")) != 0 {
		t.Fatal("logged on the read loop")
	}
	// Recovery and a second episode before anything consumes the signal.
	for range 30 {
		e.clk.advance(time.Second)
		e.s.overload.Tick()
	}
	e.load(a, 10)
	e.reconcile()
	e.reconcile()
	e.pass(30)
	for msg, want := range map[string][]float64{"overload started": {1, 2}, "overload ended": {1, 2}} {
		got := lines(msg)
		if len(got) != len(want) {
			t.Fatalf("%s: %v", msg, got)
		}
		for i, l := range got {
			if l["episode"] != want[i] || l["correlation_id"] != fmt.Sprintf("overload-%d", i+1) {
				t.Errorf("%s: %v", msg, l)
			}
			for _, f := range []string{"nf", "procedure", "interface", "direction", "spec_ref", "count",
				"start_threshold", "stop_threshold"} {
				if _, ok := l[f]; !ok {
					t.Errorf("%s: no %s", msg, f)
				}
			}
			if _, ok := l["duration_ms"]; ok != (msg == "overload ended") {
				t.Errorf("%s: duration_ms presence %v", msg, ok)
			}
		}
	}
}

func TestOverloadUnknownTMSILogHasCorrelationID(t *testing.T) {
	e := newOvlEnv(t, true)
	lines := e.captureLog()
	a := e.gnb("a", 1, true)
	for range 10 {
		e.s.overload.Observe()
	}
	pdu, _ := hex.DecodeString("7e0100000000007e004172000bf200f110010041deadbeef")
	if !e.s.rejectUnknownTMSIForOverload(context.Background(), a.g, &InitialUEMessage{RANUENGAPId: 7, NASPdu: pdu}) {
		t.Fatal("not rejected")
	}
	got := lines("congestion: registration update with unknown 5G-S-TMSI rejected")
	if len(got) != 1 || got[0]["correlation_id"] != "init-reg-7" {
		t.Fatalf("log = %v", got)
	}
}

// The real run loop from the crossing to STOP; it ends with the context and
// leaves no goroutine behind.
func TestOverloadRunLoopStartToStop(t *testing.T) {
	e := newOvlEnv(t, true)
	zero := 0
	c, err := overload.New(overload.Config{StartThreshold: 10, StopThreshold: 4, StopHoldSecs: &zero},
		overload.WithClock(e.clk.now))
	if err != nil {
		t.Fatal(err)
	}
	e.s.WithOverloadControl(c)
	e.s.overloadTick = time.Millisecond
	a := e.gnb("a", 1, true)
	got := make(chan string, 8)
	a.g.SetTransportForTest("a", func(b []byte, _ *sctp.SndRcvInfo) (int, error) {
		got <- hex.EncodeToString(b)
		return len(b), nil
	})
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.s.runOverloadControl(ctx); close(done) }()
	for range 10 {
		c.Observe()
	}
	if p := wait(t, got, "START"); p != nospace(wantStart) {
		t.Fatalf("PDU = %s", p)
	}
	e.clk.advance(30 * time.Second)
	if p := wait(t, got, "STOP"); p != nospace(wantStop) {
		t.Fatalf("PDU = %s", p)
	}
	cancel()
	wait(t, done, "the run loop to end")
	for deadline := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > before; runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines: %d, before %d", runtime.NumGoroutine(), before)
		}
	}
}
