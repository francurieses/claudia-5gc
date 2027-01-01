package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"

	"github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
)

const (
	amfN2Port    = 38412 // TS 38.412 §7
	ngapPPID     = 60    // TS 38.412 §7
	ipProtoSCTP  = 132
	dlinkEN10MB  = 1
	dlinkSLL     = 113
	dlinkSLL2    = 276
	maxPcapFrame = 1 << 20
)

// chunk is one complete NGAP PDU taken from an SCTP DATA chunk.
type chunk struct {
	ts      float64 // capture time, seconds
	gnb     string  // gNB transport address
	fromGNB bool
	pdu     []byte
}

// captureStats says how much of the capture could be used. A reader must not trust
// percentiles from a capture with undecodable content.
type captureStats struct {
	Packets    int `json:"packets"`
	NGAPPDUs   int `json:"ngap_pdus"`
	Duplicates int `json:"duplicate_chunks"`
	Fragments  int `json:"fragmented_chunks"`
	DecodeErrs int `json:"ngap_decode_errors"`
	Ciphered   int `json:"nas_unreadable"`
}

// readPcap streams the NGAP PDUs of a classic pcap file (Ethernet, SLL or SLL2) to fn.
func readPcap(r io.Reader, st *captureStats, fn func(chunk)) error {
	br := bufio.NewReaderSize(r, 1<<20)
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return fmt.Errorf("cp-load: pcap header: %w", err)
	}
	var bo binary.ByteOrder = binary.LittleEndian
	frac := 1e-6
	switch binary.LittleEndian.Uint32(hdr) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		frac = 1e-9
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, frac = binary.BigEndian, 1e-9
	default:
		return errors.New("cp-load: not a classic pcap file")
	}
	link := bo.Uint32(hdr[20:]) & 0xffff
	seen := map[string]map[uint32]struct{}{}
	rec := make([]byte, 16)
	for {
		if _, err := io.ReadFull(br, rec); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil // a capture stopped mid-record keeps everything before it
			}
			return fmt.Errorf("cp-load: pcap record: %w", err)
		}
		n := bo.Uint32(rec[8:])
		if n > maxPcapFrame {
			return fmt.Errorf("cp-load: pcap record of %d octets", n)
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("cp-load: pcap record: %w", err)
		}
		st.Packets++
		ts := float64(bo.Uint32(rec)) + float64(bo.Uint32(rec[4:]))*frac
		parseFrame(b, link, ts, seen, st, fn)
	}
}

func parseFrame(b []byte, link uint32, ts float64, seen map[string]map[uint32]struct{}, st *captureStats, fn func(chunk)) {
	off, proto := 0, uint16(0)
	switch link {
	case dlinkEN10MB:
		off = 14
		if len(b) >= off {
			proto = binary.BigEndian.Uint16(b[12:])
		}
	case dlinkSLL:
		off = 16
		if len(b) >= off {
			proto = binary.BigEndian.Uint16(b[14:])
		}
	case dlinkSLL2:
		off = 20
		if len(b) >= off {
			proto = binary.BigEndian.Uint16(b)
		}
	}
	if proto != 0x0800 || len(b) < off+20 {
		return
	}
	ip := b[off:]
	ihl, total := int(ip[0]&0x0f)*4, int(binary.BigEndian.Uint16(ip[2:]))
	if ip[9] != ipProtoSCTP || ihl < 20 || total > len(ip) || total < ihl+12 {
		return
	}
	src := fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
	dst := fmt.Sprintf("%d.%d.%d.%d", ip[16], ip[17], ip[18], ip[19])
	sctp := ip[ihl:total]
	fromGNB := binary.BigEndian.Uint16(sctp[2:]) == amfN2Port
	gnb := dst
	if fromGNB {
		gnb = src
	}
	for c := sctp[12:]; len(c) >= 4; {
		l := int(binary.BigEndian.Uint16(c[2:]))
		if l < 4 || l > len(c) {
			return
		}
		if c[0] == 1 || c[0] == 2 { // INIT / INIT ACK: new association, TSNs restart
			delete(seen, src)
		}
		if c[0] == 0 && l > 16 && binary.BigEndian.Uint32(c[12:]) == ngapPPID {
			tsn := binary.BigEndian.Uint32(c[4:])
			if seen[src] == nil {
				seen[src] = map[uint32]struct{}{}
			}
			_, dup := seen[src][tsn]
			seen[src][tsn] = struct{}{}
			delete(seen[src], tsn-20000) // bounded window for long captures
			switch {
			case dup:
				st.Duplicates++
			case c[1]&0x03 != 0x03:
				st.Fragments++
			default:
				st.NGAPPDUs++
				fn(chunk{ts: ts, gnb: gnb, fromGNB: fromGNB, pdu: append([]byte(nil), c[16:l]...)})
			}
		}
		if l = (l + 3) &^ 3; l > len(c) {
			return
		}
		c = c[l:]
	}
}

// 5GMM / 5GSM message types, TS 24.501 §9.7.
const (
	mmRegRequest    = 0x41
	mmRegAccept     = 0x42
	mmRegComplete   = 0x43
	mmRegReject     = 0x44
	mmDeregRequest  = 0x45
	mmServiceReq    = 0x4c
	mmServiceReject = 0x4d
	mmServiceAccept = 0x4e
	mmAuthReject    = 0x58
	mmULTransport   = 0x67
	mmDLTransport   = 0x68
	smEstRequest    = 0xc1
	smEstAccept     = 0xc2
	smEstReject     = 0xc3
)

// nasInfo is the plain-text outline of one NAS message.
type nasInfo struct {
	mm    byte
	sm    byte
	cause byte
	ok    bool
}

// parseNAS reads the message types of a 5GMM PDU. Only null-ciphered NAS is readable
// (TS 24.501 §9.1.1): ok is false for anything else.
func parseNAS(b []byte) nasInfo {
	if len(b) >= 7 && b[0] == 0x7e && b[1]&0x0f != 0 {
		b = b[7:]
	}
	if len(b) < 3 || b[0] != 0x7e || b[1] != 0 {
		return nasInfo{}
	}
	n := nasInfo{mm: b[2], ok: b[2] >= 0x41 && b[2] <= 0x68}
	switch n.mm {
	case mmRegReject, mmServiceReject:
		if len(b) > 3 {
			n.cause = b[3]
		}
	case mmULTransport, mmDLTransport:
		// payload container type, LV-E container, then optional IEs (TS 24.501 §8.2.10, §8.2.11)
		if len(b) < 6 || b[3]&0x0f != 1 {
			break
		}
		l := int(binary.BigEndian.Uint16(b[4:]))
		if len(b) < 6+l || l < 4 {
			break
		}
		sm := b[6 : 6+l]
		n.sm = sm[3]
		if n.sm == smEstReject && l > 4 {
			n.cause = sm[4]
		}
	}
	return n
}

// series is one measured procedure.
type series struct {
	Started   int            `json:"started"`
	Completed int            `json:"completed"`
	Failures  map[string]int `json:"failures,omitempty"`
	lat       []float64
}

func (s *series) fail(cause string) {
	if s.Failures == nil {
		s.Failures = map[string]int{}
	}
	s.Failures[cause]++
}

func (s *series) failed() int {
	n := 0
	for _, v := range s.Failures {
		n += v
	}
	return n
}

// ueKey identifies one UE-associated logical connection at a gNB.
type ueKey struct {
	gnb string
	ran int64
}

// ueTrack holds the start times of the procedures open on one connection.
type ueTrack struct {
	reg, pdu, sr, path, n2ho float64
	lastUL                   float64 // uplink message the core has not answered yet
	core                     float64 // core share of the open registration, seconds
}

// tracker pairs requests and answers seen on N2.
type tracker struct {
	st                   *captureStats
	ue                   map[ueKey]*ueTrack
	Reg, PDU, SR, XN, N2 series
	RegCore              series // registration time spent on the core side of N2
	Dereg                int
	regStarts            []float64
}

func newTracker(st *captureStats) *tracker {
	return &tracker{st: st, ue: map[ueKey]*ueTrack{}}
}

// ies walks the ProtocolIEs of any NGAP message for the RAN UE NGAP ID and the NAS PDUs.
// It stops at octet strings, so nested transfer containers are not opened.
func ies(v reflect.Value, ran *int64, nas *[][]byte) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return
		}
		switch x := v.Interface().(type) {
		case *ngapType.RANUENGAPID:
			if *ran < 0 {
				*ran = x.Value
			}
			return
		case *ngapType.NASPDU:
			*nas = append(*nas, x.Value)
			return
		}
		ies(v.Elem(), ran, nas)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			ies(v.Field(i), ran, nas)
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return
		}
		for i := 0; i < v.Len(); i++ {
			ies(v.Index(i), ran, nas)
		}
	}
}

func (t *tracker) add(c chunk) {
	pdu, err := ngap.Decoder(c.pdu)
	if err != nil {
		t.st.DecodeErrs++
		return
	}
	ran, nas := int64(-1), [][]byte(nil)
	ies(reflect.ValueOf(pdu), &ran, &nas)
	if ran < 0 {
		return
	}
	k := ueKey{c.gnb, ran}
	if im := pdu.InitiatingMessage; im != nil && im.Value.InitialUEMessage != nil {
		t.expire(k)
		t.ue[k] = &ueTrack{}
	}
	u := t.ue[k]
	if u == nil {
		u = &ueTrack{}
		t.ue[k] = u
	}
	// Core share: from the last uplink message to the next downlink one. What remains of the
	// registration latency is the generator and its SCTP sender (Nagle against 200 ms delayed SACKs).
	switch {
	case c.fromGNB:
		u.lastUL = c.ts
	case u.lastUL > 0:
		if u.reg > 0 {
			u.core += c.ts - u.lastUL
		}
		u.lastUL = 0
	}
	t.ngap(c, pdu, u)
	for _, b := range nas {
		n := parseNAS(b)
		if !n.ok {
			t.st.Ciphered++
			continue
		}
		t.nas(c, n, u)
	}
	if so := pdu.SuccessfulOutcome; so != nil && so.Value.UEContextReleaseComplete != nil {
		t.expire(k)
	}
}

func (t *tracker) ngap(c chunk, pdu *ngapType.NGAPPDU, u *ueTrack) {
	switch {
	case pdu.InitiatingMessage != nil:
		v := pdu.InitiatingMessage.Value
		switch {
		case v.PathSwitchRequest != nil:
			t.XN.Started++
			u.path = c.ts
		case v.HandoverRequired != nil:
			t.N2.Started++
			u.n2ho = c.ts
		}
	case pdu.SuccessfulOutcome != nil:
		v := pdu.SuccessfulOutcome.Value
		switch {
		case v.PathSwitchRequestAcknowledge != nil:
			t.XN.done(&u.path, c.ts)
		case v.HandoverCommand != nil:
			t.N2.done(&u.n2ho, c.ts)
		}
	case pdu.UnsuccessfulOutcome != nil:
		v := pdu.UnsuccessfulOutcome.Value
		switch {
		case v.PathSwitchRequestFailure != nil:
			t.XN.abort(&u.path, "PathSwitchRequestFailure")
		case v.HandoverPreparationFailure != nil:
			t.N2.abort(&u.n2ho, "HandoverPreparationFailure")
		case v.InitialContextSetupFailure != nil:
			t.Reg.abort(&u.reg, "InitialContextSetupFailure")
		}
	}
}

func (t *tracker) nas(c chunk, n nasInfo, u *ueTrack) {
	if c.fromGNB {
		switch {
		case n.mm == mmRegRequest && u.reg == 0:
			t.Reg.Started++
			t.regStarts = append(t.regStarts, c.ts)
			u.reg, u.core = c.ts, 0
		case n.mm == mmServiceReq:
			t.SR.Started++
			u.sr = c.ts
		case n.mm == mmDeregRequest:
			t.Dereg++
		case n.sm == smEstRequest:
			t.PDU.Started++
			u.pdu = c.ts
		}
		return
	}
	switch {
	case n.mm == mmRegAccept:
		if u.reg > 0 {
			t.RegCore.Started++
			t.RegCore.Completed++
			t.RegCore.lat = append(t.RegCore.lat, u.core*1000)
		}
		t.Reg.done(&u.reg, c.ts)
	case n.mm == mmRegReject:
		t.Reg.abort(&u.reg, fmt.Sprintf("5GMM cause #%d", n.cause))
	case n.mm == mmAuthReject:
		t.Reg.abort(&u.reg, "AUTHENTICATION REJECT")
	case n.mm == mmServiceAccept:
		t.SR.done(&u.sr, c.ts)
	case n.mm == mmServiceReject:
		t.SR.abort(&u.sr, fmt.Sprintf("5GMM cause #%d", n.cause))
	case n.sm == smEstAccept:
		t.PDU.done(&u.pdu, c.ts)
	case n.sm == smEstReject:
		t.PDU.abort(&u.pdu, fmt.Sprintf("5GSM cause #%d", n.cause))
	}
}

// done closes an open procedure; an answer without a request seen is ignored.
func (s *series) done(start *float64, now float64) {
	if *start == 0 {
		return
	}
	s.Completed++
	s.lat = append(s.lat, (now-*start)*1000)
	*start = 0
}

func (s *series) abort(start *float64, cause string) {
	if *start == 0 {
		return
	}
	s.fail(cause)
	*start = 0
}

// expire counts the procedures still open on a connection as unanswered.
func (t *tracker) expire(k ueKey) {
	u := t.ue[k]
	if u == nil {
		return
	}
	t.Reg.abort(&u.reg, "no answer")
	t.PDU.abort(&u.pdu, "no answer")
	t.SR.abort(&u.sr, "no answer")
	t.XN.abort(&u.path, "no answer")
	t.N2.abort(&u.n2ho, "no answer")
	delete(t.ue, k)
}

func (t *tracker) finish() {
	for k := range t.ue {
		t.expire(k)
	}
}

// regRate is the offered registration rate per second: the 5th to 95th percentile of the starts,
// so that the first and last UE do not dominate.
func (t *tracker) regRate() float64 {
	if len(t.regStarts) < 2 {
		return 0
	}
	s := append([]float64(nil), t.regStarts...)
	sort.Float64s(s)
	lo, hi := len(s)*5/100, len(s)-1-len(s)*5/100
	if s[hi] <= s[lo] {
		return 0
	}
	return float64(hi-lo) / (s[hi] - s[lo])
}

func analyseCapture(path string) (*tracker, captureStats, error) {
	var st captureStats
	f, err := os.Open(path) // #nosec G304 -- operator-supplied capture
	if err != nil {
		return nil, st, fmt.Errorf("cp-load: open capture: %w", err)
	}
	defer func() { _ = f.Close() }()
	t := newTracker(&st)
	if err := readPcap(f, &st, t.add); err != nil {
		return nil, st, err
	}
	t.finish()
	return t, st, nil
}
