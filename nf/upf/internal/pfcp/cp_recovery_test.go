package pfcp

// cp_recovery_test.go — UPF deletes the sessions of a CP function that sets up
// its association again (any Recovery Time Stamp) or whose Heartbeat carries a
// later one. Ref: TS 29.244 §6.2.6.2.2, §6.4, TS 23.007 §19A.

import (
	"net"
	"testing"
	"time"

	pfcpie "github.com/wmnsk/go-pfcp/ie"
	pfcpmsg "github.com/wmnsk/go-pfcp/message"
)

func TestCPRestartDeletesSessions(t *testing.T) {
	_, table, addr, stop := startTestUPF(t)
	defer stop()
	rts1 := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)

	assoc := func(seq uint32, rts time.Time) {
		r := sendAndRecv(t, addr, pfcpmsg.NewAssociationSetupRequest(seq,
			pfcpie.NewNodeID("", "", "smf"), pfcpie.NewRecoveryTimeStamp(rts)))
		if _, ok := r.(*pfcpmsg.AssociationSetupResponse); !ok {
			t.Fatalf("expected AssociationSetupResponse, got %T", r)
		}
	}
	est := func(seid uint64, teid uint32, ip string) {
		if _, ok := establishIPv6Session(t, addr, seid, uint32(seid), teid, 0x02, ip, "", "internet").(*pfcpmsg.SessionEstablishmentResponse); !ok {
			t.Fatal("expected SessionEstablishmentResponse")
		}
	}
	count := func() int { return len(table.Snapshot()) }

	assoc(1, rts1)
	est(10, 0x100, "10.60.0.1")
	est(11, 0x101, "10.60.0.2")
	if count() != 2 {
		t.Fatalf("sessions = %d, want 2", count())
	}

	// A repeated Association Setup deletes the sessions whatever the RTS
	// (equal, later, older): TS 29.244 §6.2.6.2.2.
	assoc(2, rts1)
	if count() != 0 {
		t.Fatalf("same RTS: sessions = %d, want 0", count())
	}
	if table.GetByULTEID(0x100) != nil {
		t.Error("indexes not cleaned")
	}
	est(12, 0x102, "10.60.0.3")
	assoc(3, rts1.Add(time.Minute))
	if count() != 0 {
		t.Fatalf("later RTS: sessions = %d, want 0", count())
	}
	est(13, 0x103, "10.60.0.4")
	assoc(4, rts1)
	if count() != 0 {
		t.Fatalf("older RTS: sessions = %d, want 0", count())
	}

	// The stored RTS followed the last request (rts1): a Heartbeat with an
	// equal or older RTS keeps the sessions, a later one deletes them.
	est(14, 0x104, "10.60.0.5")
	heartbeat := func(seq uint32, rts time.Time) {
		sendAndRecv(t, addr, pfcpmsg.NewHeartbeatRequest(seq, pfcpie.NewRecoveryTimeStamp(rts), nil))
	}
	heartbeat(5, rts1)
	if count() != 1 {
		t.Fatalf("heartbeat same RTS: sessions = %d, want 1", count())
	}
	heartbeat(6, rts1.Add(-time.Minute))
	if count() != 1 {
		t.Fatalf("heartbeat older RTS: sessions = %d, want 1", count())
	}
	heartbeat(7, rts1.Add(30*time.Second))
	if count() != 0 {
		t.Fatalf("heartbeat later RTS: sessions = %d, want 0", count())
	}
}

// A retransmitted Association Setup Request (same source port, sequence number
// and content) is answered again without deleting the sessions established
// since the original one. Ref: TS 29.244 §6.4.
func TestAssociationSetupRetransmissionKeepsSessions(t *testing.T) {
	_, table, addr, stop := startTestUPF(t)
	defer stop()
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	rts := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	send := func(seq uint32) {
		t.Helper()
		req := pfcpmsg.NewAssociationSetupRequest(seq,
			pfcpie.NewNodeID("", "", "smf"), pfcpie.NewRecoveryTimeStamp(rts))
		b := make([]byte, req.MarshalLen())
		if err := req.MarshalTo(b); err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := conn.Write(b); err != nil {
			t.Fatalf("send: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no response: %v", err)
		}
		resp, err := pfcpmsg.Parse(buf[:n])
		if err != nil {
			t.Fatalf("parse response: %v", err)
		}
		if _, ok := resp.(*pfcpmsg.AssociationSetupResponse); !ok || resp.Sequence() != seq {
			t.Fatalf("got %T seq %d, want AssociationSetupResponse seq %d", resp, resp.Sequence(), seq)
		}
	}

	send(1)
	establishIPv6Session(t, addr, 30, 30, 0x300, 0x02, "10.60.0.7", "", "internet")
	send(1)
	if n := len(table.Snapshot()); n != 1 {
		t.Fatalf("retransmission: sessions = %d, want 1", n)
	}
	send(2) // a new request from the same endpoint is not a retransmission
	if n := len(table.Snapshot()); n != 0 {
		t.Fatalf("new request: sessions = %d, want 0", n)
	}
}

// Session retention is not supported: the IE is ignored, the sessions are
// deleted and PSREI is not set. Ref: TS 29.244 §6.2.6.2.2.
func TestAssociationSetupRetentionInformationIgnored(t *testing.T) {
	_, table, addr, stop := startTestUPF(t)
	defer stop()
	rts := pfcpie.NewRecoveryTimeStamp(time.Now().Add(-time.Hour))
	sendAndRecv(t, addr, pfcpmsg.NewAssociationSetupRequest(1, pfcpie.NewNodeID("", "", "smf"), rts))
	establishIPv6Session(t, addr, 31, 31, 0x301, 0x02, "10.60.0.8", "", "internet")
	r := sendAndRecv(t, addr, pfcpmsg.NewAssociationSetupRequest(2, pfcpie.NewNodeID("", "", "smf"), rts,
		pfcpie.NewPFCPSessionRetentionInformation(pfcpie.NewCPPFCPEntityIPAddress(net.ParseIP("127.0.0.1"), nil))))
	resp, ok := r.(*pfcpmsg.AssociationSetupResponse)
	if !ok {
		t.Fatalf("expected AssociationSetupResponse, got %T", r)
	}
	if resp.PFCPASRspFlags != nil && resp.PFCPASRspFlags.HasPSREI() {
		t.Error("PSREI must not be set")
	}
	if n := len(table.Snapshot()); n != 0 {
		t.Fatalf("sessions = %d, want 0", n)
	}
}

func TestCPRestartOnlyAffectsThatPeer(t *testing.T) {
	_, table, addr, stop := startTestUPF(t)
	defer stop()
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	sendAndRecv(t, addr, pfcpmsg.NewAssociationSetupRequest(1, pfcpie.NewNodeID("", "", "smf"), pfcpie.NewRecoveryTimeStamp(base)))
	establishIPv6Session(t, addr, 20, 20, 0x200, 0x02, "10.60.0.9", "", "internet")
	// A different CP node restarting must not touch the smf's session.
	sendAndRecv(t, addr, pfcpmsg.NewAssociationSetupRequest(2, pfcpie.NewNodeID("", "", "other"), pfcpie.NewRecoveryTimeStamp(base)))
	sendAndRecv(t, addr, pfcpmsg.NewAssociationSetupRequest(3, pfcpie.NewNodeID("", "", "other"), pfcpie.NewRecoveryTimeStamp(base.Add(time.Minute))))
	if n := len(table.Snapshot()); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
}
