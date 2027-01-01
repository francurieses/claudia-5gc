package pfcp

// cp_recovery.go — UPF-side handling of the sessions of a CP function (SMF)
// that re-establishes its PFCP association or restarts.
//
// Association Setup: a request for a Node ID that already has an association
// overwrites it and deletes the sessions of the existing association,
// regardless of the Recovery Time Stamp (RTS). PFCP session retention is not
// supported. Ref: TS 29.244 §6.2.6.2.2.
//
// Heartbeat: an RTS later than the stored one means the CP function restarted,
// so its sessions are deleted; an equal RTS keeps them; an older RTS is a
// stale/reordered message and is ignored. Ref: TS 29.244 §6.2.2,
// TS 23.007 §19A.

import (
	"bytes"
	"context"
	"net"
	"time"

	pfcpie "github.com/wmnsk/go-pfcp/ie"
	pfcpmsg "github.com/wmnsk/go-pfcp/message"

	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/pfcpx"
)

const (
	specCPRestart = "TS 29.244 §6.2.2; TS 23.007 §19A"
	specCPReassoc = "TS 29.244 §6.2.6.2.2"
)

// assocRetransmissionWindow is how long an accepted Association Setup Request
// is remembered to recognise its retransmissions. T1 and N1 are implementation
// specific (TS 29.244 §6.4); this covers the SMF default of T1=3 s, N1=3 with
// margin.
const assocRetransmissionWindow = 30 * time.Second

// assocTxn identifies an Association Setup Request transaction: requests are
// matched on sequence number, IP address and UDP port (TS 29.244 §6.4).
type assocTxn struct {
	addr string
	seq  uint32
}

// assocSeen is the content and expiry of an accepted Association Setup Request.
type assocSeen struct {
	msg     []byte
	expires time.Time
}

// assocRetransmission reports whether req is a retransmission of an already
// accepted Association Setup Request (same source, sequence number and
// content, TS 29.244 §6.4), and remembers it otherwise. A retransmission must
// only be answered again: acting on it would delete sessions established after
// the original request.
func (s *Server) assocRetransmission(raddr *net.UDPAddr, req *pfcpmsg.AssociationSetupRequest) bool {
	msg := make([]byte, req.MarshalLen())
	if err := req.MarshalTo(msg); err != nil {
		return false
	}
	key := assocTxn{addr: raddr.String(), seq: req.Sequence()}
	now := time.Now()

	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	for k, v := range s.cpAssocSeen {
		if now.After(v.expires) {
			delete(s.cpAssocSeen, k)
		}
	}
	if prev, ok := s.cpAssocSeen[key]; ok && bytes.Equal(prev.msg, msg) {
		return true
	}
	s.cpAssocSeen[key] = assocSeen{msg: msg, expires: now.Add(assocRetransmissionWindow)}
	return false
}

// establishCPAssociation records the association of a CP peer. When one
// already exists for the Node ID it is overwritten and every session of that
// peer is deleted, whatever the RTS; the stored RTS follows the new request.
// It returns the number of sessions deleted and must complete before the
// Association Setup Response is sent. Ref: TS 29.244 §6.2.6.2.2.
func (s *Server) establishCPAssociation(peer string, rtsIE, retentionIE *pfcpie.IE) int {
	if peer == "" {
		return 0
	}
	if retentionIE != nil {
		s.logger.Warn("PFCP Session Retention Information ignored: retention not supported, PSREI not set",
			"procedure", "PfcpNodeRecovery", "interface", "N4", "direction", "IN",
			"peer", peer, "spec_ref", specCPReassoc)
	}
	var rts time.Time
	if rtsIE != nil {
		if v, err := rtsIE.RecoveryTimeStamp(); err == nil {
			rts = v.UTC().Truncate(time.Second)
		}
	}

	s.cpMu.Lock()
	_, existing := s.cpAssoc[peer]
	s.cpAssoc[peer] = struct{}{}
	old := s.cpPeerRTS[peer]
	if rts.IsZero() {
		delete(s.cpPeerRTS, peer)
	} else {
		s.cpPeerRTS[peer] = rts
	}
	s.cpMu.Unlock()

	if !existing {
		s.logger.Info("PFCP CP association established", "peer", peer,
			"rts", rts.Format(time.RFC3339), "spec_ref", specCPReassoc)
		return 0
	}
	n := s.purgeCPSessions(peer)
	s.logger.Warn("PFCP CP association overwritten, sessions deleted",
		"procedure", "PfcpNodeRecovery", "interface", "N4", "direction", "IN",
		"peer", peer, "old_rts", old.Format(time.RFC3339), "new_rts", rts.Format(time.RFC3339),
		"sessions_deleted", n, "result", "OK", "spec_ref", specCPReassoc)
	return n
}

// cpPeerKey identifies a CP function: its Node ID when known, else the
// source IP of the PFCP message.
func cpPeerKey(nodeID *pfcpie.IE, raddr *net.UDPAddr) string {
	if nodeID != nil {
		if v, err := nodeID.NodeID(); err == nil && v != "" {
			return v
		}
	}
	if raddr != nil {
		return raddr.IP.String()
	}
	return ""
}

// observeCPPeerRTS records the RTS advertised in a Heartbeat Request and, when
// it is later than the stored one, deletes every session owned by that peer. It
// returns the number of sessions purged.
func (s *Server) observeCPPeerRTS(peer string, rtsIE *pfcpie.IE) int {
	if peer == "" || rtsIE == nil {
		return 0
	}
	rts, err := rtsIE.RecoveryTimeStamp()
	if err != nil {
		return 0
	}
	rts = rts.UTC().Truncate(time.Second)

	s.cpMu.Lock()
	old, known := s.cpPeerRTS[peer]
	if !known || rts.After(old) {
		s.cpPeerRTS[peer] = rts
	}
	s.cpMu.Unlock()

	switch {
	case !known:
		s.logger.Info("PFCP CP peer RTS baseline", "peer", peer, "rts", rts.Format(time.RFC3339),
			"spec_ref", specCPRestart)
		return 0
	case rts.After(old):
		n := s.purgeCPSessions(peer)
		s.logger.Warn("PFCP CP peer restart detected, sessions deleted",
			"procedure", "PfcpNodeRecovery", "interface", "N4", "direction", "IN",
			"peer", peer, "old_rts", old.Format(time.RFC3339), "new_rts", rts.Format(time.RFC3339),
			"sessions_deleted", n, "source", "heartbeat_request", "result", "OK", "spec_ref", specCPRestart)
		return n
	case rts.Before(old):
		s.logger.Warn("PFCP CP peer sent older RTS, ignored", "peer", peer,
			"old_rts", old.Format(time.RFC3339), "rts", rts.Format(time.RFC3339),
			"source", "heartbeat_request", "spec_ref", specCPRestart)
	}
	return 0
}

// purgeCPSessions deletes every session owned by the CP peer.
func (s *Server) purgeCPSessions(peer string) int {
	s.sessions.mu.RLock()
	var seids []uint64
	for id, sess := range s.sessions.bySEID {
		if sess.CPNodeID == peer {
			seids = append(seids, id)
		}
	}
	s.sessions.mu.RUnlock()

	n := 0
	for _, id := range seids {
		s.sessions.mu.Lock()
		sess, ok := s.sessions.bySEID[id]
		if ok && sess.raCancel != nil {
			sess.raCancel()
		}
		s.sessions.mu.Unlock()
		if !ok {
			continue
		}
		sess.qos.Store(nil)
		s.discardDLBuffer(context.Background(), sess, DLDropSessionDeleted)
		s.sessions.delete(id)
		metrics.UPFPFCPSessionsActive.Dec()
		n++
	}
	return n
}

// learnCPAddr remembers which CP peer a source IP belongs to, so Heartbeat
// Requests (which carry no Node ID) can be attributed to it.
func (s *Server) learnCPAddr(raddr *net.UDPAddr, peer string) {
	if raddr == nil || peer == "" {
		return
	}
	s.cpMu.Lock()
	s.cpAddrPeer[raddr.IP.String()] = peer
	s.cpMu.Unlock()
}

// cpPeerForAddr returns the CP peer key for a source address.
func (s *Server) cpPeerForAddr(raddr *net.UDPAddr) string {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if p, ok := s.cpAddrPeer[raddr.IP.String()]; ok {
		return p
	}
	return raddr.IP.String()
}

// cpPeerFeatures is the CP Function Features a CP peer announced in its last
// Association Setup Request. Raw keeps every octet, including those beyond the
// bit table known to shared/pfcpx (extended octets); Names are the decoded
// known bits. Ref: TS 29.244 §8.2.58, §6.2.6.
type cpPeerFeatures struct {
	Raw   []byte
	Names []string
}

// recordCPFeatures stores (replacing any previous value) the CP Function
// Features of peer. A nil IE (conditional IE absent) clears the stored value.
// The payload is copied: go-pfcp IEs alias the reused receive buffer.
func (s *Server) recordCPFeatures(peer string, i *pfcpie.IE) cpPeerFeatures {
	var f cpPeerFeatures
	if i != nil {
		f.Raw = make([]byte, len(i.Payload))
		copy(f.Raw, i.Payload)
		f.Names = pfcpx.SetCPFeatures(i)
	}
	if peer != "" {
		s.cpMu.Lock()
		s.cpFeatures[peer] = f
		s.cpMu.Unlock()
	}
	return f
}

// cpPeerFeaturesFor returns the stored CP Function Features of peer.
func (s *Server) cpPeerFeaturesFor(peer string) cpPeerFeatures {
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	return s.cpFeatures[peer]
}
