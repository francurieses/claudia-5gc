package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

// dataFrame wraps one NGAP PDU as Ethernet / IPv4 / SCTP DATA in a pcap record.
func dataFrame(ts float64, src, dst [4]byte, sport, dport uint16, tsn uint32, pdu []byte) []byte {
	c := make([]byte, 16, 16+len(pdu)+3)
	c[1] = 0x03
	binary.BigEndian.PutUint16(c[2:], uint16(16+len(pdu)))
	binary.BigEndian.PutUint32(c[4:], tsn)
	binary.BigEndian.PutUint32(c[12:], ngapPPID)
	c = append(c, pdu...)
	for len(c)%4 != 0 {
		c = append(c, 0)
	}
	sctp := make([]byte, 12)
	binary.BigEndian.PutUint16(sctp, sport)
	binary.BigEndian.PutUint16(sctp[2:], dport)
	ip := make([]byte, 20)
	ip[0], ip[9] = 0x45, ipProtoSCTP
	binary.BigEndian.PutUint16(ip[2:], uint16(32+len(c)))
	copy(ip[12:], src[:])
	copy(ip[16:], dst[:])
	eth := make([]byte, 14)
	eth[12] = 0x08
	b := append(append(append(eth, ip...), sctp...), c...)
	rec := make([]byte, 16)
	binary.LittleEndian.PutUint32(rec, uint32(ts))
	binary.LittleEndian.PutUint32(rec[4:], uint32(math.Round((ts-math.Floor(ts))*1e6)))
	binary.LittleEndian.PutUint32(rec[8:], uint32(len(b)))
	binary.LittleEndian.PutUint32(rec[12:], uint32(len(b)))
	return append(rec, b...)
}

func pcapHeader() []byte {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(h[20:], dlinkEN10MB)
	return h
}

func TestReadPcapDropsRetransmissionsAndKeepsTime(t *testing.T) {
	gnb, amf := [4]byte{172, 30, 1, 20}, [4]byte{172, 30, 1, 2}
	b := pcapHeader()
	b = append(b, dataFrame(10.25, gnb, amf, 9487, amfN2Port, 7, []byte{1, 2, 3})...)
	b = append(b, dataFrame(10.50, gnb, amf, 9487, amfN2Port, 7, []byte{1, 2, 3})...) // retransmission
	b = append(b, dataFrame(10.75, amf, gnb, amfN2Port, 9487, 7, []byte{4})...)
	b = append(b, 1, 2, 3) // cut record at the end
	var st captureStats
	var got []chunk
	if err := readPcap(bytes.NewReader(b), &st, func(c chunk) { got = append(got, c) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || st.Duplicates != 1 {
		t.Fatalf("got %d chunks, %d duplicates", len(got), st.Duplicates)
	}
	if !got[0].fromGNB || got[1].fromGNB || got[0].gnb != "172.30.1.20" || got[1].gnb != "172.30.1.20" {
		t.Errorf("direction or gNB wrong: %+v", got)
	}
	if math.Abs(got[0].ts-10.25) > 1e-6 {
		t.Errorf("first transmission time lost: %v", got[0].ts)
	}
	if err := readPcap(strings.NewReader("not a pcap file, at all..."), &st, nil); err == nil {
		t.Error("a file that is not a pcap was accepted")
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseNAS(t *testing.T) {
	for _, c := range []struct {
		name, in string
		want     nasInfo
	}{
		{"plain registration request", "7e0041 79", nasInfo{mm: mmRegRequest, ok: true}},
		{"null-ciphered registration accept", "7e02 aabbccdd 01 7e0042 0101", nasInfo{mm: mmRegAccept, ok: true}},
		{"registration reject cause", "7e0044 16", nasInfo{mm: mmRegReject, cause: 0x16, ok: true}},
		{"UL transport with establishment request", "7e02 aabbccdd 01 7e0067 01 0004 2e0101c1", nasInfo{mm: mmULTransport, sm: smEstRequest, ok: true}},
		{"DL transport with reject cause 26", "7e02 aabbccdd 01 7e0068 01 0005 2e0101c31a", nasInfo{mm: mmDLTransport, sm: smEstReject, cause: 26, ok: true}},
		{"UE policy container is not 5GSM", "7e02 aabbccdd 01 7e0068 05 0004 2e0101c1", nasInfo{mm: mmDLTransport, ok: true}},
		{"ciphered", "7e02 aabbccdd 01 93fe21 00", nasInfo{}},
		{"short", "7e", nasInfo{}},
	} {
		if got := parseNAS(unhex(t, c.in)); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestTrackerPairsAndExpires(t *testing.T) {
	tr := newTracker(&captureStats{})
	up, dn := chunk{fromGNB: true}, chunk{}
	at := func(c chunk, ts float64) chunk { c.ts = ts; return c }
	u := &ueTrack{}
	tr.ue[ueKey{"g", 1}] = u
	tr.nas(at(up, 1), nasInfo{mm: mmRegRequest}, u)
	tr.nas(at(up, 1.01), nasInfo{mm: mmRegRequest}, u) // repeated inside SECURITY MODE COMPLETE or retransmitted
	tr.nas(at(dn, 1.05), nasInfo{mm: mmRegAccept}, u)
	tr.nas(at(up, 2), nasInfo{mm: mmULTransport, sm: smEstRequest}, u)
	tr.nas(at(dn, 2.02), nasInfo{mm: mmDLTransport, sm: smEstReject, cause: 26}, u)
	tr.nas(at(up, 3), nasInfo{mm: mmServiceReq}, u)
	tr.finish()
	if tr.Reg.Started != 1 || tr.Reg.Completed != 1 || math.Abs(tr.Reg.lat[0]-50) > 1e-6 {
		t.Errorf("registration: %+v", tr.Reg)
	}
	if tr.PDU.Failures["5GSM cause #26"] != 1 || tr.PDU.Completed != 0 {
		t.Errorf("PDU session: %+v", tr.PDU)
	}
	if tr.SR.Failures["no answer"] != 1 {
		t.Errorf("unanswered service request not counted: %+v", tr.SR)
	}
}

func TestIEsFindsIDAndNAS(t *testing.T) {
	msg := &ngapType.InitialUEMessage{}
	ie := func(v ngapType.InitialUEMessageIEsValue) {
		msg.ProtocolIEs.List = append(msg.ProtocolIEs.List, ngapType.InitialUEMessageIEs{Value: v})
	}
	ie(ngapType.InitialUEMessageIEsValue{RANUENGAPID: &ngapType.RANUENGAPID{Value: 77}})
	ie(ngapType.InitialUEMessageIEsValue{NASPDU: &ngapType.NASPDU{Value: []byte{0x7e, 0, 0x41}}})
	ran, nas := int64(-1), [][]byte(nil)
	ies(reflect.ValueOf(msg), &ran, &nas)
	if ran != 77 || len(nas) != 1 {
		t.Fatalf("ran=%d nas=%x", ran, nas)
	}
}

func TestPercentile(t *testing.T) {
	v := make([]float64, 100)
	for i := range v {
		v[i] = float64(100 - i)
	}
	if percentile(v, 50) != 50 || percentile(v, 95) != 95 || percentile(v, 99) != 99 || percentile(v, 100) != 100 {
		t.Error("nearest-rank percentiles are wrong")
	}
	if !math.IsNaN(percentile(nil, 95)) {
		t.Error("no data must be NaN, not a number that can pass a target")
	}
}

func TestGrowthTrend(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) // #nosec G404 -- test data
	mk := func(f func(i int) float64) ([]float64, []float64) {
		var ts, v []float64
		for i := 0; i < 480; i++ {
			ts, v = append(ts, float64(i*5)), append(v, f(i))
		}
		return ts, v
	}
	sawtooth := func(i int) float64 { return 100 + float64(i%13) + 4*rng.Float64() }
	for _, c := range []struct {
		name   string
		f      func(int) float64
		growth bool
	}{
		{"flat", func(int) float64 { return 30 }, false},
		{"noisy sawtooth", sawtooth, false},
		{"leak under the sawtooth", func(i int) float64 { return sawtooth(i) + 0.08*float64(i) }, true},
		{"falling", func(i int) float64 { return 200 - 0.1*float64(i) }, false},
		{"significant but below 5 goroutines", func(i int) float64 { return 20 + float64(i)*0.006 }, false},
	} {
		ts, v := mk(c.f)
		if got := growthTrend(ts, v, 0, 2400, 5); got.Growth != c.growth || got.Unknown {
			t.Errorf("%s: %+v, want growth %v", c.name, got, c.growth)
		}
	}
	ts, v := mk(func(int) float64 { return 30 })
	if got := growthTrend(ts, v, 0, 600, 5); !got.Unknown {
		t.Errorf("windows shorter than a soak cycle gave a trend: %+v", got)
	}
	if got := growthTrend([]float64{0, 5}, []float64{1, 2}, 0, 2400, 5); !got.Unknown {
		t.Errorf("two samples gave a trend: %+v", got)
	}
}

func TestParseMetrics(t *testing.T) {
	m, err := parseMetrics(strings.NewReader("# HELP x\nfivegc_pdu_sessions_active{dnn=\"a\",nf=\"SMF\"} 2\n"+
		"fivegc_pdu_sessions_active{dnn=\"b\",nf=\"SMF\"} 3\nfivegc_pdu_sessions_active{dnn=\"b\",nf=\"AMF\"} 9\ngo_goroutines 7\n"), "SMF")
	if err != nil || m["fivegc_pdu_sessions_active"] != 5 || m["go_goroutines"] != 7 {
		t.Fatalf("%v %v", m, err)
	}
	if _, ok := m["process_cpu_seconds_total"]; ok {
		t.Error("absent metric must stay absent")
	}
}

const ledgerLog = `{"msg":"AMF registered at UDM","supi":"imsi-001010009000001"}
{"msg":"SDM subscription created","supi":"imsi-001010009000001","subscription_id":"S1"}
{"msg":"SDM subscription created","supi":"imsi-001010000000001","subscription_id":"LAB"}
{"msg":"AM policy association created","supi":"imsi-001010009000001","pol_asso_id":"A1"}
{"msg":"SmPolicyControl_Create responded","smPolicyId":"P1","result":"OK"}
`

const ledgerLogEnd = `{"msg":"SmPolicyControl_Delete","smPolicyId":"P1"}
{"msg":"AM policy association deleted","pol_asso_id":"A1"}
{"msg":"SDM subscription deleted","supi":"imsi-001010009000001","subscription_id":"S1"}
{"msg":"AMF deregistered at UDM","supi":"imsi-001010009000001"}
{"msg":"AMF deregistered at UDM","supi":"imsi-001010009000001"}
`

func TestLedger(t *testing.T) {
	l, err := readLedger(strings.NewReader(ledgerLog), "imsi-00101000900")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range ledgerKinds {
		if len(l.open[k]) != 1 || l.created[k] != 1 {
			t.Errorf("%s: open %d created %d, want 1 and 1 (lab UE ignored)", k, len(l.open[k]), l.created[k])
		}
	}
	if l, err = readLedger(strings.NewReader(ledgerLog+ledgerLogEnd), "imsi-00101000900"); err != nil {
		t.Fatal(err)
	}
	for _, k := range ledgerKinds {
		if len(l.open[k]) != 0 {
			t.Errorf("%s: %d left after deletion", k, len(l.open[k]))
		}
	}
}

// goodRun is a run of one UE in which everything worked.
func goodRun(t *testing.T) (params, *tracker, captureStats, []sample, *ledger) {
	t.Helper()
	p := params{Mode: "load", UEs: 1, Rate: 20, RegP95MS: 500, Start: 100, Stop: 130, End: 161, Cycles: 1, MaxGap: 60}
	st := captureStats{NGAPPDUs: 20}
	tr := newTracker(&st)
	for _, s := range []*series{&tr.Reg, &tr.PDU} {
		*s = series{Started: 1, Completed: 1, lat: []float64{20}}
	}
	var sm []sample
	for ts := 90.0; ts <= 160; ts += 5 {
		s := sample{TS: ts, NF: map[string]map[string]float64{}, State: map[string]float64{}, Host: map[string]float64{"db_conns": 6, "mem_available": 4 << 30}}
		for nf := range nfPorts {
			s.NF[nf] = map[string]float64{"goroutines": 20, "heap": 8 << 20, "rss": 30 << 20, "cpu": ts / 100}
		}
		for _, g := range stateGauges {
			s.State[g.Key] = 5
			if ts >= 100 && ts < 140 {
				s.State[g.Key] = 6
			}
		}
		sm = append(sm, s)
	}
	l, err := readLedger(strings.NewReader(ledgerLog+ledgerLogEnd), "imsi-00101000900")
	if err != nil {
		t.Fatal(err)
	}
	return p, tr, st, sm, l
}

// TestVerdictCanFail changes one thing at a time in a good run.
func TestVerdictCanFail(t *testing.T) {
	p, tr, st, sm, l := goodRun(t)
	if r := build(p, tr, st, sm, l); r.Verdict != "PASS" {
		t.Fatalf("good run: %s", r.markdown())
	}
	for _, c := range []struct {
		name, check string
		breakIt     func(*params, *tracker, *captureStats, *[]sample, *ledger)
	}{
		{"one failed registration", "registration", func(_ *params, tr *tracker, _ *captureStats, _ *[]sample, _ *ledger) {
			tr.Reg.Started++
			tr.Reg.fail("5GMM cause #3")
		}},
		{"fewer UEs than requested", "registration", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) { p.UEs = 2 }},
		{"slow registration", "registration p95", func(_ *params, tr *tracker, _ *captureStats, _ *[]sample, _ *ledger) { tr.Reg.lat[0] = 501 }},
		{"empty capture", "capture usable", func(_ *params, tr *tracker, st *captureStats, _ *[]sample, _ *ledger) {
			*st, *tr = captureStats{}, *newTracker(st)
		}},
		{"ciphered NAS", "capture usable", func(_ *params, _ *tracker, st *captureStats, _ *[]sample, _ *ledger) { st.Ciphered = 1 }},
		{"capture lost packets", "capture usable", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) { p.Drops = 1 }},
		{"no samples", "samples usable", func(_ *params, _ *tracker, _ *captureStats, sm *[]sample, _ *ledger) { *sm = nil }},
		{"NF not scraped", "samples usable", func(_ *params, _ *tracker, _ *captureStats, sm *[]sample, _ *ledger) {
			for _, s := range *sm {
				delete(s.NF, "PCF")
			}
		}},
		{"host slept", "samples usable", func(p *params, _ *tracker, _ *captureStats, sm *[]sample, _ *ledger) { p.MaxGap = 4 }},
		{"sampler died at the end of the hold", "samples usable", func(p *params, _ *tracker, _ *captureStats, sm *[]sample, _ *ledger) {
			p.MaxGap = 10
			*sm = (*sm)[:len(*sm)-4]
		}},
		{"UEs stopped cycling", "registration", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) { p.Cycles = 2 }},
		{"stuck AMF context", "contexts released amf_registered", func(_ *params, _ *tracker, _ *captureStats, sm *[]sample, _ *ledger) {
			(*sm)[len(*sm)-1].State["amf_registered"] = 6
		}},
		{"gauge not readable", "contexts bsf_bindings", func(_ *params, _ *tracker, _ *captureStats, sm *[]sample, _ *ledger) {
			delete((*sm)[len(*sm)-1].State, "bsf_bindings")
		}},
		{"stuck PCF policy", "contexts released pcf_sm_policy", func(_ *params, _ *tracker, _ *captureStats, _ *[]sample, l *ledger) {
			l.open["pcf_sm_policy"]["X"] = ""
		}},
		{"ledger empty", "contexts released udm_sdm_subscription", func(_ *params, _ *tracker, _ *captureStats, _ *[]sample, l *ledger) {
			l.created = map[string]int{}
		}},
		{"consistency check unavailable", "core_consistency_check", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) { p.Mismatches = -1 }},
		{"generator died", "generator stayed up", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) { p.GenRestarts = 1 }},
		{"no handover seen", "Xn handover (path switch)", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) { p.WantHO = true }},
		{"soak too short for a trend", "no growth trend: goroutines", func(p *params, _ *tracker, _ *captureStats, _ *[]sample, _ *ledger) {
			p.Mode = "soak"
		}},
	} {
		p, tr, st, sm, l := goodRun(t)
		c.breakIt(&p, tr, &st, &sm, l)
		r := build(p, tr, st, sm, l)
		failed := false
		for _, k := range r.Checks {
			if k.Name == c.check && !k.OK {
				failed = true
			}
		}
		if r.Verdict != "FAIL" || !failed {
			t.Errorf("%s: verdict %s, check %q failed=%v\n%s", c.name, r.Verdict, c.check, failed, r.markdown())
		}
	}
}

// TestSoakVerdict: a flat soak passes, a leaking NF fails.
func TestSoakVerdict(t *testing.T) {
	for _, leak := range []float64{0, 1} {
		p, tr, st, sm, l := goodRun(t)
		p.Mode, p.WantIdle, p.WantHO = "soak", true, true
		tr.SR, tr.XN, tr.N2 = tr.Reg, tr.Reg, tr.Reg
		p.Stop, p.End = 1300, 1331
		tail := append([]sample(nil), sm[len(sm)-4:]...)
		loaded := sm[2]
		sm = sm[:2]
		for ts := 100.0; ts <= 1300; ts += 5 {
			s := loaded
			s.TS, s.NF = ts, map[string]map[string]float64{}
			for nf := range nfPorts {
				s.NF[nf] = map[string]float64{"goroutines": 20, "heap": 8 << 20, "rss": 30 << 20, "cpu": ts / 100}
			}
			s.NF["SMF"]["goroutines"] += leak * math.Floor((ts-100)/60)
			sm = append(sm, s)
		}
		for i, s := range tail {
			s.TS = 1310 + float64(i)*5
			sm = append(sm, s)
		}
		r := build(p, tr, st, sm, l)
		if want := map[float64]string{0: "PASS", 1: "FAIL"}[leak]; r.Verdict != want || r.Trends["SMF"]["goroutines"].Growth != (leak > 0) {
			t.Errorf("leak %v: verdict %s, want %s\n%s", leak, r.Verdict, want, r.markdown())
		}
	}
}

// TestCoreShare: only the time between an uplink message and the next downlink one is the core's.
func TestCoreShare(t *testing.T) {
	var st captureStats
	tr := newTracker(&st)
	nasPDU := func(b ...byte) *ngapType.NASPDU { return &ngapType.NASPDU{Value: append([]byte{0x7e, 0}, b...)} }
	send := func(ts float64, up bool, pdu ngapType.NGAPPDU) {
		b, err := ngap.Encoder(pdu)
		if err != nil {
			t.Fatal(err)
		}
		tr.add(chunk{ts: ts, gnb: "g", fromGNB: up, pdu: b})
	}
	ul := func(n *ngapType.NASPDU) ngapType.NGAPPDU {
		m := &ngapType.UplinkNASTransport{}
		m.ProtocolIEs.List = []ngapType.UplinkNASTransportIEs{
			{Id: ngapType.ProtocolIEID{Value: 10}, Value: ngapType.UplinkNASTransportIEsValue{Present: ngapType.UplinkNASTransportIEsPresentAMFUENGAPID, AMFUENGAPID: &ngapType.AMFUENGAPID{Value: 1}}},
			{Id: ngapType.ProtocolIEID{Value: 85}, Value: ngapType.UplinkNASTransportIEsValue{Present: ngapType.UplinkNASTransportIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: 1}}},
			{Id: ngapType.ProtocolIEID{Value: 38}, Value: ngapType.UplinkNASTransportIEsValue{Present: ngapType.UplinkNASTransportIEsPresentNASPDU, NASPDU: n}},
		}
		return ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage, InitiatingMessage: &ngapType.InitiatingMessage{ProcedureCode: ngapType.ProcedureCode{Value: 46},
			Value: ngapType.InitiatingMessageValue{Present: ngapType.InitiatingMessagePresentUplinkNASTransport, UplinkNASTransport: m}}}
	}
	dl := func(n *ngapType.NASPDU) ngapType.NGAPPDU {
		m := &ngapType.DownlinkNASTransport{}
		m.ProtocolIEs.List = []ngapType.DownlinkNASTransportIEs{
			{Id: ngapType.ProtocolIEID{Value: 10}, Value: ngapType.DownlinkNASTransportIEsValue{Present: ngapType.DownlinkNASTransportIEsPresentAMFUENGAPID, AMFUENGAPID: &ngapType.AMFUENGAPID{Value: 1}}},
			{Id: ngapType.ProtocolIEID{Value: 85}, Value: ngapType.DownlinkNASTransportIEsValue{Present: ngapType.DownlinkNASTransportIEsPresentRANUENGAPID, RANUENGAPID: &ngapType.RANUENGAPID{Value: 1}}},
			{Id: ngapType.ProtocolIEID{Value: 38}, Value: ngapType.DownlinkNASTransportIEsValue{Present: ngapType.DownlinkNASTransportIEsPresentNASPDU, NASPDU: n}},
		}
		return ngapType.NGAPPDU{Present: ngapType.NGAPPDUPresentInitiatingMessage, InitiatingMessage: &ngapType.InitiatingMessage{ProcedureCode: ngapType.ProcedureCode{Value: 4},
			Value: ngapType.InitiatingMessageValue{Present: ngapType.InitiatingMessagePresentDownlinkNASTransport, DownlinkNASTransport: m}}}
	}
	send(1.000, true, ul(nasPDU(mmRegRequest, 0x79)))
	send(1.010, false, dl(nasPDU(0x56, 0))) // 10 ms in the core
	send(1.210, true, ul(nasPDU(0x57, 0)))  // 200 ms in the generator
	send(1.215, false, dl(nasPDU(mmRegAccept, 1, 1)))
	if st.DecodeErrs != 0 || st.Ciphered != 0 || len(tr.Reg.lat) != 1 {
		t.Fatalf("stats %+v, registration %+v", st, tr.Reg)
	}
	if math.Abs(tr.Reg.lat[0]-215) > 1e-3 || math.Abs(tr.RegCore.lat[0]-15) > 1e-3 {
		t.Errorf("latency %v, core share %v; want 215 and 15 ms", tr.Reg.lat, tr.RegCore.lat)
	}
}
