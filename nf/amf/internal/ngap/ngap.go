// Package ngap implements the AMF side of the NGAP protocol (3GPP TS 38.413).
//
// NGAP runs over SCTP (TS 38.412). Each connected gNB establishes one
// SCTP association with the AMF; the AMF accepts connections on port 38412.
//
// This package handles:
//   - NG Setup (§8.7.1) — establishes the gNB ↔ AMF association
//   - Uplink NAS Transport (§8.6.3) — delivers NAS PDUs from UE to AMF
//   - Downlink NAS Transport (§8.6.2) — sends NAS PDUs from AMF to UE
//   - Initial UE Message (§8.6.1) — first UE message on a new connection
//   - Initial Context Setup (§8.3.1) — establishes radio context + NAS security
//   - UE Context Release (§8.3.4) — releases resources
//
// ASN.1 PER aligned encoding/decoding uses the free5GC aper library
// (Apache-2.0) via github.com/free5gc/ngap.
//
// Ref: 3GPP TS 38.413 v17.x.x
package ngap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/timercfg"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

// NGAP Cause values for releasing the logical NGAP connection after the AMF
// rejects an initial NAS message it cannot associate with a UE context.
// Ref: TS 38.413 §9.3.1.2 (Cause), Table 9.3.1.2-1.
const (
	ngapCausePresentNas             = 3 // ngapType.CausePresentNas
	ngapCauseNasNormalRelease int64 = 0 // ngapType.CauseNasPresentNormalRelease
)

// rejectForUnknownTMSI picks the NAS reject for an initial NAS message whose
// 5G-GUTI the AMF has no context for (typically: the AMF restarted and purged
// its contexts). It returns the plain NAS PDU, plus a name and spec reference
// for logging.
//
// The reject must match the procedure the UE actually started. A UE in
// 5GMM-REGISTERED-INITIATED discards a SERVICE REJECT as "message not
// compatible with protocol state" and retries on T3512 forever, so answering
// every unknown TMSI with a Service Reject deadlocks any UE doing a mobility or
// periodic registration update.
//
// Ref: TS 24.501 §5.5.1.3.5, §5.6.1.5.2, §9.11.3.2.
func rejectForUnknownTMSI(msgType nas.MessageType, typeKnown bool) (pdu []byte, name, specRef string) {
	if typeKnown && msgType == nas.MsgTypeRegistrationRequest {
		// Mobility/periodic registration update with a 5G-GUTI the AMF has no
		// context for. 5GMM cause #10 states exactly what happened — the network
		// implicitly de-registered the UE — and per TS 24.501 §5.5.1.3.5 the UE
		// then enters 5GMM-DEREGISTERED.NORMAL-SERVICE and performs a fresh
		// initial registration with its SUCI, which the AMF can resolve.
		// Plain NAS: EPD | SHT=0x00 | MT=0x44 (RegistrationReject) | cause
		return []byte{nas.PDMobilityManagement, 0x00,
				byte(nas.MsgTypeRegistrationReject), byte(nas.CauseImplicitlyDeregistered)},
			"RegistrationReject", "TS 24.501 §5.5.1.3.5"
	}
	// Service Request / Control Plane Service Request, or a type that could not
	// be read (ciphered inner header). 5GMM cause #9 "UE identity cannot be
	// derived by the network" makes the UE clear its stale GUTI and re-register.
	// Plain NAS: EPD | SHT=0x00 | MT=0x4D (ServiceReject) | cause
	return []byte{nas.PDMobilityManagement, 0x00,
			byte(nas.MsgTypeServiceReject), byte(nas.CauseUEIdentityNotDerived)},
		"ServiceReject", "TS 24.501 §5.6.1.5.2"
}

// unknownTMSIStartsFreshRegistration reports whether an initial NAS message
// carrying an unknown 5G-GUTI is a REGISTRATION REQUEST of type initial or
// emergency registration, read from the cleartext header of an integrity
// protected (not ciphered) message. Periodic/mobility updates and unreadable
// types keep the existing reject (#10 per TS 24.501 §5.5.1.3.8).
// Ref: TS 24.501 §4.4.5, §9.11.3.7; TS 23.502 §4.2.2.2.2 step 6.
func unknownTMSIStartsFreshRegistration(pdu []byte) bool {
	rt, ok := peekRegistrationType(pdu)
	return ok && (rt == nas.RegistrationTypeInitial || rt == nas.RegistrationTypeEmergency)
}

// peekRegistrationType reads the 5GS registration type from the cleartext part
// of an initial REGISTRATION REQUEST; false for anything else or unreadable.
// Ref: TS 24.501 §4.4.5, §9.11.3.7
func peekRegistrationType(pdu []byte) (nas.RegistrationType, bool) {
	// A ciphered message (SHT 2/4) has no readable inner header; never infer
	// the registration type from it (TS 24.501 §4.4.5).
	if len(pdu) < 2 {
		return 0, false
	}
	switch nas.SecurityHeaderType(pdu[1] & 0x0F) {
	case nas.SecurityHeaderPlainNAS, nas.SecurityHeaderIntegrityProtected,
		nas.SecurityHeaderIntegrityProtectedWithNewSC:
	default:
		return 0, false
	}
	mt, ok := nas.PeekMessageType(pdu)
	if !ok || mt != nas.MsgTypeRegistrationRequest {
		return 0, false
	}
	off := 3 // plain: EPD | SHT | MT | ...
	if nas.SecurityHeaderType(pdu[1]&0x0F) != nas.SecurityHeaderPlainNAS {
		off = 10 // EPD | SHT | MAC(4) | SN | EPD | SHT | MT | ...
	}
	if len(pdu) <= off {
		return 0, false
	}
	return nas.RegistrationType(pdu[off] & 0x07), true
}

// nasMessageTypeName renders a peeked 5GMM message type for logging. Only the
// types that can open an N1 connection with a 5G-GUTI are named; anything else
// is reported by value so an unexpected initial message is still diagnosable.
// Ref: TS 24.501 §9.7.
func nasMessageTypeName(t nas.MessageType, known bool) string {
	if !known {
		return "UNREADABLE" // ciphered or malformed inner header
	}
	switch t {
	case nas.MsgTypeRegistrationRequest:
		return "RegistrationRequest"
	case nas.MsgTypeServiceRequest:
		return "ServiceRequest"
	case nas.MsgTypeControlPlaneServiceRequest:
		return "ControlPlaneServiceRequest"
	case nas.MsgTypeDeregistrationRequestUE:
		return "DeregistrationRequestUE"
	default:
		return fmt.Sprintf("0x%02X", byte(t))
	}
}

// ngapPPID is the SCTP Payload Protocol Identifier for NGAP.
// TS 38.412 §7 / IANA: PPID 60 (0x3C) is assigned to NGAP over SCTP.
// The ishidawataru/sctp library applies htonl internally so we pass 60 in host byte order.
const ngapPPID uint32 = 60

// writeNGAP sends an NGAP PDU over the SCTP connection with PPID=60 set on the DATA chunk.
// Using PPID=0 (plain conn.Write) means the gNB/Wireshark cannot identify the protocol;
// PPID=60 is mandatory per TS 38.412 §7.
// Ref: TS 38.412 §7; IANA "Stream Control Transmission Protocol (SCTP) Parameters".
func writeNGAP(conn *sctp.SCTPConn, pdu []byte) (int, error) {
	return conn.SCTPWrite(pdu, ngapSndRcvInfo())
}

// ngapSndRcvInfo is the per-write SCTP send info for an NGAP PDU (PPID 60).
func ngapSndRcvInfo() *sctp.SndRcvInfo { return &sctp.SndRcvInfo{PPID: ngapPPID} }

// writeNGAP sends an NGAP PDU to this gNB with PPID 60 (TS 38.412 §7). It goes
// through the sctpWrite test seam when one is installed (gnb_registry_seams.go),
// else over Conn.
func (g *GNBContext) writeNGAP(pdu []byte) (int, error) {
	if g.sctpWrite != nil {
		return g.sctpWrite(pdu, ngapSndRcvInfo())
	}
	return writeNGAP(g.Conn, pdu)
}

// remoteAddrString is the remote address key of the gNB association (the s.gnbs key, what
// UEContext.GNBAddr stores), recorded once at connect time (or by the test seam). It does not
// ask the socket again: SCTPConn.RemoteAddr returns a nil net.Addr whenever the kernel cannot
// report the peer addresses (SCTP_GET_PEER_ADDRS fails, e.g. once the association is shut down
// or aborted while its last PDUs are still processed), and calling String on that nil panicked.
func (g *GNBContext) remoteAddrString() string {
	if g.addr != "" || g.Conn == nil {
		return g.addr
	}
	if ra := g.Conn.RemoteAddr(); ra != nil {
		return ra.String()
	}
	return ""
}

// NRPPaResult is the result of an NGAP Downlink/Uplink UE-Associated NRPPa
// Transport exchange. Delivered to the Namf_Location dl-nrppa-info handler via a
// channel keyed by AMF-UE-NGAP-ID in the Server's pendingNRPPa map.
//
// The AMF is a pure relay: it does NOT decode the NRPPa-PDU bytes.
// Ref: TS 38.413 §8.17.3; TS 23.273 §7.2 step C; TS 29.518 §5.2.2.6.
type NRPPaResult struct {
	// NRPPaPDU is the opaque UL NRPPa PDU bytes received from the gNB.
	// The LMF decodes this; the AMF never inspects its content.
	NRPPaPDU []byte
	// RoutingID is the LMF routing identity extracted from the UL transport message.
	// Ref: TS 38.413 §9.3.x (Routing ID IE, id=89).
	RoutingID []byte
	// Err is non-nil on correlation failure, gNB disconnect, or timeout expiry.
	Err error
}

// LocationResult is the result of an NGAP LocationReportingControl/LocationReport
// exchange. Delivered to the Namf_Location handler via a channel keyed by
// AMF-UE-NGAP-ID in the Server's pendingLoc map.
// Ref: TS 38.413 §8.17.1; TS 29.518 §5.2.2.6.
type LocationResult struct {
	// NRCellID is the serving NR cell rendered as a 9-char hex string (36-bit cell id).
	// Ref: TS 38.413 §9.3.1.x, TS 29.572 §6.1.6.2.2.
	NRCellID string
	// TAI is the Tracking Area Identity reported by the gNB.
	TAI *TAI
	// Err is non-nil when the gNB could not provide a location (failure or timeout).
	Err error
}

// ---- NGAP Message Types (subset) (TS 38.413 §9.1) -----------------------

// ProcedureCode identifies the NGAP procedure.
type ProcedureCode uint8

const (
	// Elementary Procedures
	ProcNGSetup                    ProcedureCode = 21
	ProcInitialContextSetup        ProcedureCode = 14
	ProcUEContextRelease           ProcedureCode = 41
	ProcUEContextReleaseRequest    ProcedureCode = 42 // gNB-initiated (TS 38.413 §8.3.4)
	ProcInitialUEMessage           ProcedureCode = 15
	ProcUplinkNASTransport         ProcedureCode = 46
	ProcDownlinkNASTransport       ProcedureCode = 4
	ProcPDUSessionResourceSetup    ProcedureCode = 29
	ProcPDUSessionResourceRelease  ProcedureCode = 28
	ProcPDUSessionResourceModify   ProcedureCode = 26
	ProcPathSwitchRequest          ProcedureCode = 25
	ProcHandoverNotification       ProcedureCode = 11 // HandoverNotify (target gNB → AMF, step 5)
	ProcHandoverPreparation        ProcedureCode = 12 // HandoverRequired (src→AMF) + HandoverCommand (AMF→src)
	ProcHandoverResourceAllocation ProcedureCode = 13 // HandoverRequest (AMF→tgt) + HandoverRequestAck (tgt→AMF)
	ProcUEContextModification      ProcedureCode = 40
	ProcNGReset                    ProcedureCode = 20
	// UE Radio Capability Info Indication (gNB→AMF, InitiatingMessage, class 2).
	// Sent after the UE context is established so the AMF can store the UE's radio
	// capabilities for later use (e.g. HandoverRequest). No response is expected.
	// Ref: TS 38.413 Table 9.1-1, §8.7.6.
	ProcUERadioCapabilityInfoIndication ProcedureCode = 44
	// ProcLocationReportingControl is the procedure code for LocationReportingControl
	// (AMF→gNB, InitiatingMessage). Ref: TS 38.413 Table 9.1-1, §8.17.1.
	ProcLocationReportingControl ProcedureCode = 16
	// ProcLocationReport is the procedure code for LocationReport
	// (gNB→AMF, InitiatingMessage). Ref: TS 38.413 Table 9.1-1, §8.17.1.
	ProcLocationReport ProcedureCode = 18
	// TS 38.413 Table 9.1.1-1: ErrorIndication has procedure code 9.
	ProcErrorIndication ProcedureCode = 9

	// ProcDownlinkNonUEAssociatedNRPPaTransport is the NGAP procedure code for
	// Downlink Non-UE-Associated NRPPa Transport (AMF→gNB, InitiatingMessage).
	// Used for cell-level NRPPa signalling not tied to a specific UE context (e.g.
	// PositioningInformationRequest in some deployments).
	// Integer value 5 confirmed from TS 38.413 Table 9.1-1 and free5gc ngapType.
	// Ref: TS 38.413 §8.17.4.
	ProcDownlinkNonUEAssociatedNRPPaTransport ProcedureCode = 5

	// ProcDownlinkUEAssociatedNRPPaTransport is the NGAP procedure code for
	// Downlink UE-Associated NRPPa Transport (AMF→gNB, InitiatingMessage).
	// Used when the NRPPa exchange is scoped to a specific UE context (E-CID,
	// PositioningInformationRequest tied to a UE).
	// Integer value 8 confirmed from TS 38.413 Table 9.1-1 and free5gc ngapType.
	// Ref: TS 38.413 §8.17.3.
	ProcDownlinkUEAssociatedNRPPaTransport ProcedureCode = 8

	// ProcUplinkNonUEAssociatedNRPPaTransport is the NGAP procedure code for
	// Uplink Non-UE-Associated NRPPa Transport (gNB→AMF, InitiatingMessage).
	// Integer value 47 confirmed from TS 38.413 Table 9.1-1 and free5gc ngapType.
	// Ref: TS 38.413 §8.17.4.
	ProcUplinkNonUEAssociatedNRPPaTransport ProcedureCode = 47

	// ProcUplinkUEAssociatedNRPPaTransport is the NGAP procedure code for
	// Uplink UE-Associated NRPPa Transport (gNB→AMF, InitiatingMessage).
	// Integer value 50 confirmed from TS 38.413 Table 9.1-1 and free5gc ngapType.
	// Ref: TS 38.413 §8.17.3.
	ProcUplinkUEAssociatedNRPPaTransport ProcedureCode = 50

	// ProcWriteReplaceWarning is the NGAP procedure code for Write-Replace
	// Warning (AMF→gNB, Class 1, non-UE-associated PWS broadcast). Correlated
	// by (MessageIdentifier, SerialNumber) only — no UE-NGAP-ID pair.
	// Ref: TS 38.413 §8.9.1, Table 9.1-1.
	ProcWriteReplaceWarning ProcedureCode = 51
	// ProcPWSCancel is the NGAP procedure code for PWS Cancel (AMF→gNB,
	// Class 1, non-UE-associated PWS broadcast stop). Correlated by
	// (MessageIdentifier, SerialNumber) only — no UE-NGAP-ID pair.
	// Ref: TS 38.413 §8.9.2, Table 9.1-1.
	ProcPWSCancel ProcedureCode = 32
)

// Criticality per TS 38.413 §9.1.
type Criticality uint8

const (
	CriticalityReject Criticality = 0
	CriticalityIgnore Criticality = 1
	CriticalityNotify Criticality = 2
)

// Message is a decoded NGAP PDU.
type Message struct {
	// PDU type: 0=InitiatingMessage, 1=SuccessfulOutcome, 2=UnsuccessfulOutcome
	Type          uint8
	ProcedureCode ProcedureCode
	Criticality   Criticality
	// Decoded content — type depends on ProcedureCode
	Value interface{}
}

// ---- GNB Context ---------------------------------------------------------

// GNBContext represents a connected gNB.
type GNBContext struct {
	mu           sync.Mutex
	GlobalGNBID  []byte
	Name         string
	SupportedTAs []SupportedTA
	Conn         *sctp.SCTPConn

	// sctpWrite is a test seam (SetTransportForTest); nil in production.
	sctpWrite func(pdu []byte, info *sctp.SndRcvInfo) (int, error)
	// addr is the association key (remote address string) set by handleGNBConn at connect
	// time, or by SetTransportForTest; read it through remoteAddrString.
	addr string

	// Overload control state, guarded by mu (overload.go).
	ovl gnbOverload

	// Registry fields exposed through GNBSnapshots (see gnb_registry.go).
	// RemoteAddrs/RemotePort are stored as strings at connect time so snapshots
	// never touch Conn (nil in unit tests).
	RANNode       GlobalRANNode
	RemoteAddrs   []string
	RemotePort    int
	ConnectedAt   time.Time
	NGSetupAt     time.Time
	State         GNBState
	LastNGResetAt time.Time
	NGResetCount  int
	// release is the gNB's effective release capability (REL19-4.8), set at NG
	// Setup under mu; read it through PeerRAN(). inferredRelease is what the NG
	// Setup Request evidenced before any ngap.ran_profiles cap; releaseOverride
	// is true when an override entry matched.
	release         capability.Release
	inferredRelease capability.Release
	releaseOverride bool
	// CM-CONNECTED UEs indexed by RAN UE NGAP ID.
	UEs map[int64]*amfctx.UEContext
	// CM-IDLE UEs still logically associated with this gNB (went idle via
	// UEContextRelease but never reconnected or deregistered). When the gNB
	// SCTP association closes, these UEs are also cleaned up so PDU sessions
	// do not linger after a container stop.
	IdleUEs map[int64]*amfctx.UEContext
}

// SupportedTA is a Tracking Area supported by the gNB.
type SupportedTA struct {
	TAC            uint32
	BroadcastPLMNs []PLMNSlice
}

// PLMNSlice is a PLMN + its slices.
type PLMNSlice struct {
	MCC, MNC     string
	SliceSupport []amfctx.SNSSAISubscribed
}

// ---- Handler interface ---------------------------------------------------

// NASHandler is the callback interface for NAS PDUs delivered by NGAP.
// The NGAP package calls this when an NAS message arrives from the UE.
type NASHandler interface {
	HandleNASMessage(ctx context.Context, ue *amfctx.UEContext, nasPDU []byte) error
}

// ---- AMF Config ----------------------------------------------------------

// AMFConfig holds AMF identity fields needed for NGAP message construction.
type AMFConfig struct {
	Name     string
	MCC, MNC string
	RegionID byte
	SetID    uint16
	AMFID    byte
	// SNSSAIs is the list of slices this AMF serves, advertised in NG Setup Response.
	SNSSAIs []amfctx.SNSSAISubscribed
	// ServedTACs is the set of TACs this AMF serves (with MCC/MNC, the served set
	// checked at NG Setup). Empty = no TAC filtering (PLMN check only).
	// Ref: TS 38.413 §8.7.1.3; TS 23.501 §5.3.2.3.
	ServedTACs []uint32
}

// ngSetupUnservedTimeToWait is the Time to Wait sent in an NG SETUP FAILURE for a
// gNB none of whose Supported TAs is served: 10 s caps the retry rate at 6/min
// while recovering quickly after the O&M fix. No 3GPP recommended value exists.
// Ref: TS 38.413 §8.7.1.3, §9.3.1.56.
const ngSetupUnservedTimeToWait = ngapType.TimeToWaitPresentV10s

// filterServedTAs keeps the Supported TA Items whose TAC is in cfg.ServedTACs (any
// TAC when empty) and that broadcast the AMF PLMN; within a kept item only the
// matching Broadcast PLMN entries are retained (an empty cfg.MCC disables the PLMN check). Ref: TS 38.413 §8.7.1.2, §8.7.1.4.
func filterServedTAs(tas []SupportedTA, cfg AMFConfig) []SupportedTA {
	var out []SupportedTA
	for _, ta := range tas {
		if len(cfg.ServedTACs) > 0 {
			found := false
			for _, t := range cfg.ServedTACs {
				if t == ta.TAC {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		var plmns []PLMNSlice
		for _, p := range ta.BroadcastPLMNs {
			if cfg.MCC == "" || (p.MCC == cfg.MCC && p.MNC == cfg.MNC) {
				plmns = append(plmns, p)
			}
		}
		if len(plmns) == 0 {
			continue
		}
		out = append(out, SupportedTA{TAC: ta.TAC, BroadcastPLMNs: plmns})
	}
	return out
}

// ---- Timer Config --------------------------------------------------------

// TimerConfig holds the durations for UE lifecycle timers managed by the NGAP server.
// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1 (Mobile Reachable, Implicit Detach),
//
//	TS 38.413 §8.3.3 (PendingRemoval watchdog).
//
// To change values: edit nf/amf/config/dev.yaml section "timers:" and restart the AMF.
type TimerConfig struct {
	// MobileReachable is the total duration of the Mobile Reachable Timer.
	// = T3512 + guard period. Started when UE goes CM-IDLE or completes registration.
	// Reset on Periodic Registration Update or Service Request.
	MobileReachable time.Duration
	// ImplicitDetach is the duration of the Implicit Detach Timer.
	// Started when MobileReachable expires. On expiry → implicit detach.
	ImplicitDetach time.Duration
	// PendingRemoval is the watchdog timeout after UEContextReleaseCommand.
	// If UEContextReleaseComplete does not arrive within this time → force-remove.
	PendingRemoval time.Duration
}

// ---- Server --------------------------------------------------------------

// Server is the NGAP SCTP server.
type Server struct {
	addr       string // e.g. "0.0.0.0:38412"
	mgr        *amfctx.Manager
	nasHandler NASHandler
	cfg        AMFConfig
	logger     *slog.Logger
	// ranProfiles is the ngap.ran_profiles override (nil = inference only).
	ranProfiles *RANProfiles
	mu          sync.RWMutex
	gnbs        map[string]*GNBContext // key: remote SCTP addr

	// gnbHistory holds recently disconnected gNBs (newest last); guarded by mu.
	gnbHistory []gnbHistoryEntry
	// now is the clock seam for the gNB registry (defaults to time.Now).
	now func() time.Time

	// onPDUSessionSetup is called when gNB confirms PDU session resources.
	// Carries the smContextRef and raw N2SM response transfer bytes.
	onPDUSessionSetup func(ctx context.Context, smContextRef string, n2SmTransfer []byte)

	// onPDUSessionRelease is called when gNB confirms PDU session resource release.
	onPDUSessionRelease func(ctx context.Context, amfUENGAPID int64)

	// onPDUSessionSetupFailure is called for each PDU session the gNB reports in
	// PDUSessionResourceFailedToSetupListSURes so the SM context is released at
	// the SMF (frees the UE IP and the PFCP session).
	// Ref: TS 38.413 §8.4.1, TS 23.502 §4.3.2.2.1 step 16
	onPDUSessionSetupFailure func(ctx context.Context, smContextRef string)

	// onPDUSessionSetupFailRelay relays a PDU Session Resource Setup Unsuccessful
	// Transfer reported by the gNB in an Initial Context Setup Response / Failure
	// to the SMF (Nsmf_PDUSession_UpdateSMContext, n2SmInfoType
	// PDU_RES_SETUP_FAIL). The SMF decides what happens to the session; the AMF
	// keeps it in the UE context.
	// Ref: TS 38.413 §8.3.1.2-3, TS 23.502 §4.2.3.2 steps 12-15
	onPDUSessionSetupFailRelay func(ctx context.Context, smContextRef string, unsuccessfulTransfer []byte)

	// onRegistrationAbort releases the PCF AM / UE policy associations and the
	// UDM registration (UECM, SDM subscription) of a UE whose not-yet-completed
	// initial registration is rolled back after an ICS failure (AMF-034). The
	// SM contexts go through onPDUSessionSetupFailure (awaited first).
	// Ref: TS 23.502 §4.2.2.2.2 step 14, §4.2.2.3.2 step 3
	onRegistrationAbort func(ctx context.Context, ue *amfctx.UEContext, procedure string)

	// onANRelease is called when the UE Context Release Complete is received and the UE
	// transitions to CM-IDLE. The AMF should notify SMF for each PDU session.
	// Ref: TS 23.502 §4.2.6
	onANRelease func(ctx context.Context, ue *amfctx.UEContext)

	// onGNBDisconnect is called for each UE still in CM-CONNECTED state when an SCTP
	// association with a gNB drops unexpectedly (container stop, network failure).
	// The callback must release PDU sessions at SMF, deregister from UDM, and remove
	// the UE context from the manager.
	// Ref: TS 23.502 §4.2.6 (implicit detach on RAN failure)
	onGNBDisconnect func(ctx context.Context, ue *amfctx.UEContext)

	// onImplicitDetach is called when the Implicit Detach Timer fires for a UE.
	// The callback must release PDU sessions at SMF, deregister from UDM, and
	// remove the UE context. Runs in a timer goroutine.
	// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
	onImplicitDetach func(ctx context.Context, ue *amfctx.UEContext)

	// onPathSwitchPDUSession performs Nsmf_PDUSession_UpdateSMContext (n2SmInfoType
	// PATH_SWITCH_REQ, toBeSwitched=true) for each PDU session of a Path Switch Request and
	// returns the decoded SMF response, which the AMF waits for before it answers the
	// target gNB. If nil ("no SMF configured"), every known PDU session counts as
	// switched with an empty PathSwitchRequestAcknowledgeTransfer and a WARN is logged.
	// Ref: TS 23.502 §4.9.1.2.2 steps 2-7
	onPathSwitchPDUSession SMFTransferHook

	// onPathSwitchSetupFail forwards a Failed-to-Setup PDU session of the Path Switch
	// Request to the SMF (n2SmInfoType PATH_SWITCH_SETUP_FAIL, failedToBeSwitched=true).
	// Only logged; nil skips the call. Ref: TS 23.502 §4.9.1.2.2 step 2
	onPathSwitchSetupFail SMFTransferHook

	// onUPDeactivate sets upCnxState=DEACTIVATED at the SMF for UE PDU sessions that are in
	// neither list of an acknowledged Path Switch Request. nil skips the call.
	onUPDeactivate UPDeactivateHook

	// onHandoverReqAck performs Nsmf_PDUSession_UpdateSMContext (hoState=PREPARED,
	// n2SmInfoType HANDOVER_REQ_ACK) per admitted PDU session of a Handover Request
	// Acknowledge; the SMF returns the HandoverCommandTransfer (HANDOVER_CMD). If nil,
	// every admitted PDU session is placed in the HANDOVER COMMAND with an empty
	// HandoverCommandTransfer (no SMF consultation) and a WARN is logged.
	// Ref: TS 23.502 §4.9.1.3.2 steps 10-12
	onHandoverReqAck SMFTransferHook

	// smfHOTimeout overrides smfHOUpdateTimeout when > 0 (tests only).
	smfHOTimeout time.Duration

	// onHandoverRequired performs the PREPARING Nsmf_PDUSession_UpdateSMContext (hoState
	// PREPARING, n2SmInfoType HANDOVER_REQUIRED) per candidate PDU session of a HANDOVER
	// REQUIRED; the SMF returns the PDUSessionResourceSetupRequestTransfer for the HANDOVER
	// REQUEST (PDU_RES_SETUP_REQ). If nil, the cached N2SmTransfer is used and no SMF call is
	// made. Ref: TS 23.502 §4.9.1.3.2 steps 3-6; TS 29.502 §5.2.2.3.4
	onHandoverRequired HandoverRequiredHook

	// onHandoverResAllocFail forwards a PDU session of the Failed to Setup List HOAck of a
	// HANDOVER REQUEST ACKNOWLEDGE to the SMF (hoState PREPARED, n2SmInfoType
	// HANDOVER_RES_ALLOC_FAIL). Outcome only logged; nil skips the call.
	// Ref: TS 23.502 §4.9.1.3.2 steps 10-12; TS 29.502 §5.2.2.3.4
	onHandoverResAllocFail SMFTransferHook

	// onHandoverComplete performs the Handover Complete Nsmf_PDUSession_UpdateSMContext
	// (hoState COMPLETED) per SMF-accepted PDU session after HANDOVER NOTIFY. Outcome only
	// logged; nil skips the call. Ref: TS 23.502 §4.9.1.3.3; TS 29.502 §5.2.2.3.4
	onHandoverComplete HandoverCompleteHook

	// onHandoverCancel sends hoState CANCELLED for one prepared PDU session of an aborted
	// N2 handover; nil skips the call. Ref: TS 29.502 §5.2.2.3.4.4
	onHandoverCancel HandoverCancelHook

	// n2Tombstones keeps the AP IDs of aborted N2 handovers known towards their target
	// (guarded by pendingN2HOMu). Ref: TS 38.413 §10.6
	n2Tombstones map[n2TombKey][]*n2Tombstone
	// failHandover*Build are test seams (handover_abort_seams.go); false in production.
	failHandoverRequestBuild bool
	failHandoverCommandBuild bool

	// pendingN2HO tracks in-progress N2 handovers indexed by AMF UE NGAP ID.
	// Created on HandoverRequired (step 1), consumed on HandoverNotify (step 5) or an abort.
	pendingN2HO map[int64]*n2HandoverState
	// hoCompleteWG tracks the in-flight Handover Complete SMF calls (graceful tests/shutdown).
	hoCompleteWG  sync.WaitGroup
	pendingN2HOMu sync.Mutex

	// ueMods tracks outstanding UE Context Modification requests by AMF UE NGAP
	// ID (ue_context_modification.go); ueModGuardOverride is a test seam.
	ueModMu            sync.Mutex
	ueMods             map[int64]*ueModState
	ueModGuardOverride time.Duration

	// pendingLoc holds one pending LocationResult channel per AMF-UE-NGAP-ID.
	// Inserted by SendLocationReportingControl; resolved (and deleted) by
	// handleLocationReport when the matching LocationReport arrives.
	// Ref: TS 38.413 §8.17.1; TS 29.518 §5.2.2.6.
	pendingLoc sync.Map // map[int64]chan LocationResult

	// pendingNRPPa holds one pending NRPPaResult channel per AMF-UE-NGAP-ID.
	// Inserted by SendDownlinkNRPPa; resolved (and deleted) by handleUplinkNRPPa
	// when the matching UplinkUEAssociatedNRPPaTransport arrives from the gNB.
	// Unmatched UL NRPPa PDUs (no pending entry) are logged as nrppa_orphan and dropped.
	// Ref: TS 38.413 §8.17.3; TS 29.518 §5.2.2.6; TS 23.273 §7.2 step C.
	pendingNRPPa sync.Map // map[int64]chan NRPPaResult

	// setNoDelay is a test seam for enableNoDelay (nodelay.go); nil in production.
	setNoDelay func(*sctp.SCTPConn) error

	// timerCfg holds the timer durations for UE lifecycle management.
	timerCfg TimerConfig
	// timers, when set, supplies the Mobile Reachable / Implicit Detach
	// durations at arm time (runtime-changeable); otherwise timerCfg is used.
	timers *timercfg.Store

	// pws holds active/completed Public Warning System broadcasts keyed by
	// (MessageIdentifier, SerialNumber) — the only correlation available for
	// these non-UE-associated Class 1 procedures. Guarded by pwsMu, not the
	// general s.mu (avoids contending with the gNB registry lock on every
	// Write-Replace Warning Response/PWS Cancel Response).
	// Ref: TS 38.413 §8.9; TS 23.041 §9.3.2.
	pwsMu sync.Mutex
	pws   map[PWSKey]*PWSBroadcast

	// overload is nil when AMF overload control is off (overload.go).
	overload     *overload.Controller
	overloadWake chan struct{}
	overloadTick time.Duration // overloadTickInterval, shortened by tests
}

// NewServer constructs the NGAP SCTP server. NASHandler can be nil and set later
// via SetNASHandler to break the circular dependency AMF→NGAP→NAS→procedures.
func NewServer(addr string, mgr *amfctx.Manager, nas NASHandler, cfg AMFConfig, logger *slog.Logger) *Server {
	s := &Server{
		addr:        addr,
		mgr:         mgr,
		nasHandler:  nas,
		cfg:         cfg,
		logger:      logger.With("component", "ngap"),
		gnbs:        make(map[string]*GNBContext),
		now:         time.Now,
		pendingN2HO: make(map[int64]*n2HandoverState),
		ueMods:      make(map[int64]*ueModState),
		pws:         make(map[PWSKey]*PWSBroadcast),

		overloadWake: make(chan struct{}, 1),
		overloadTick: overloadTickInterval,
	}
	if mgr != nil {
		// A removed UE takes its N2 handover and pending modification with it.
		mgr.SetRemoveHook(func(ue *amfctx.UEContext) {
			s.dropUEContextModification(ue)
			s.abortN2OnUERemoved(ue)
		})
	}
	return s
}

// WithRANProfiles installs the validated ngap.ran_profiles override table
// (REL19-4.8). Call before Serve; nil means "inference only".
func (s *Server) WithRANProfiles(p *RANProfiles) *Server {
	s.ranProfiles = p
	return s
}

// SetNASHandler wires the NAS handler after the server is built.
// This breaks the circular dependency: NGAP → NAS → NGAP.
func (s *Server) SetNASHandler(h NASHandler) {
	s.nasHandler = h
}

// SetPDUSessionResponseHandler registers a callback invoked when the gNB confirms
// PDU session resource setup. The callback receives the SMF smContextRef and the
// raw N2SM response transfer bytes so the SMF can update the PFCP session with the
// gNB's DL tunnel parameters.
func (s *Server) SetPDUSessionResponseHandler(fn func(ctx context.Context, smContextRef string, n2SmTransfer []byte)) {
	s.onPDUSessionSetup = fn
}

// SetPDUSessionReleaseHandler registers a callback invoked when the gNB confirms
// PDU session resource release.
func (s *Server) SetPDUSessionReleaseHandler(fn func(ctx context.Context, amfUENGAPID int64)) {
	s.onPDUSessionRelease = fn
}

// SetPDUSessionSetupFailureHandler registers a callback invoked per PDU session
// the gNB failed to set up (FailedToSetupListSURes). Wire it to the SMF
// ReleaseSMContext client so the session's resources are freed.
// Ref: TS 38.413 §8.4.1, TS 23.502 §4.3.2.2.1 step 16
func (s *Server) SetPDUSessionSetupFailureHandler(fn func(ctx context.Context, smContextRef string)) {
	s.onPDUSessionSetupFailure = fn
}

// SetPDUSessionSetupFailRelayHandler registers the callback that relays a PDU
// Session Resource Setup Unsuccessful Transfer to the SMF (UpdateSMContext,
// PDU_RES_SETUP_FAIL). Ref: TS 38.413 §8.3.1.3, TS 23.502 §4.2.3.2 steps 12-15
func (s *Server) SetPDUSessionSetupFailRelayHandler(fn func(ctx context.Context, smContextRef string, unsuccessfulTransfer []byte)) {
	s.onPDUSessionSetupFailRelay = fn
}

// SetRegistrationAbortHandler registers the callback that cleans the PCF / UDM
// state of a UE removed after a failed initial-registration ICS (AMF-034).
func (s *Server) SetRegistrationAbortHandler(fn func(ctx context.Context, ue *amfctx.UEContext, procedure string)) {
	s.onRegistrationAbort = fn
}

// SetANReleaseHandler registers a callback invoked when the UE context is fully
// released by the gNB (UEContextReleaseComplete received). The UE is already
// transitioned to CM-IDLE when the callback fires.
// Ref: TS 23.502 §4.2.6
func (s *Server) SetANReleaseHandler(fn func(ctx context.Context, ue *amfctx.UEContext)) {
	s.onANRelease = fn
}

// SetGNBDisconnectHandler registers a callback invoked for each UE that was in
// CM-CONNECTED state when an SCTP association with a gNB drops abruptly. The
// callback is responsible for releasing SMF sessions, deregistering from UDM,
// and removing the UE context from the manager.
func (s *Server) SetGNBDisconnectHandler(fn func(ctx context.Context, ue *amfctx.UEContext)) {
	s.onGNBDisconnect = fn
}

// SetImplicitDetachHandler registers the callback invoked when the Implicit Detach
// Timer fires for a CM-IDLE UE that has not been reachable since its Mobile Reachable
// Timer expired. The callback must release SMF sessions, deregister from UDM, and
// remove the UE context.
// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
func (s *Server) SetImplicitDetachHandler(fn func(ctx context.Context, ue *amfctx.UEContext)) {
	s.onImplicitDetach = fn
}

// SetPathSwitchHandler registers the SMF hook invoked for each PDU session of an Xn
// Path Switch Request (Nsmf_PDUSession_UpdateSMContext, PATH_SWITCH_REQ). It receives
// the SM context reference and the raw PathSwitchRequestTransfer and returns the decoded
// SMF response; the AMF waits for it (bounded) before answering the target gNB.
// Ref: TS 23.502 §4.9.1.2.2 steps 2-7
func (s *Server) SetPathSwitchHandler(fn func(ctx context.Context, smContextRef string, pathSwitchTransfer []byte) SMFUpdateResult) {
	s.onPathSwitchPDUSession = fn
}

// SetPathSwitchSetupFailHandler registers the SMF hook for each known PDU session of the
// Path Switch Request's Failed to Setup List (PATH_SWITCH_SETUP_FAIL); the transfer is the
// raw PathSwitchRequestSetupFailedTransfer. The outcome is only logged.
// Ref: TS 23.502 §4.9.1.2.2 step 2
func (s *Server) SetPathSwitchSetupFailHandler(fn func(ctx context.Context, smContextRef string, setupFailedTransfer []byte) SMFUpdateResult) {
	s.onPathSwitchSetupFail = fn
}

// SetUPDeactivateHandler registers the hook that sets upCnxState=DEACTIVATED at the SMF
// for UE PDU sessions absent from both lists of an acknowledged Path Switch Request.
// Ref: docs/procedures/XnHandover.md §7.4.4
func (s *Server) SetUPDeactivateHandler(fn func(ctx context.Context, smContextRef string) error) {
	s.onUPDeactivate = fn
}

// SetHandoverRequestAckHandler registers the SMF hook invoked per admitted PDU session
// of an N2 Handover Request Acknowledge (hoState=PREPARED, HANDOVER_REQ_ACK); the
// transfer is the raw HandoverRequestAcknowledgeTransfer and the SMF's HANDOVER_CMD
// n2SmInfo becomes the HandoverCommandTransfer. Ref: TS 23.502 §4.9.1.3.2 steps 10-12
func (s *Server) SetHandoverRequestAckHandler(fn func(ctx context.Context, smContextRef string, hoAckTransfer []byte) SMFUpdateResult) {
	s.onHandoverReqAck = fn
}

// SetHandoverRequiredHandler registers the SMF hook invoked per candidate PDU session of an
// N2 HANDOVER REQUIRED (hoState PREPARING, HANDOVER_REQUIRED); it receives the SM context
// reference, the raw HandoverRequiredTransfer (nil when the source sent none) and the
// decoded Target ID, and returns the SMF response whose PDU_RES_SETUP_REQ n2SmInfo goes
// into the HANDOVER REQUEST. Ref: TS 23.502 §4.9.1.3.2 steps 3-6
func (s *Server) SetHandoverRequiredHandler(fn func(ctx context.Context, smContextRef string, hoRequiredTransfer []byte, target HOTargetID) SMFUpdateResult) {
	s.onHandoverRequired = fn
}

// SetHandoverResAllocFailHandler registers the SMF hook for each known PDU session of the
// Failed to Setup List HOAck of an N2 HANDOVER REQUEST ACKNOWLEDGE; the transfer is the raw
// HandoverResourceAllocationUnsuccessfulTransfer. The outcome is only logged.
// Ref: TS 23.502 §4.9.1.3.2 steps 10-12
func (s *Server) SetHandoverResAllocFailHandler(fn func(ctx context.Context, smContextRef string, unsuccessfulTransfer []byte) SMFUpdateResult) {
	s.onHandoverResAllocFail = fn
}

// SetHandoverCompleteHandler registers the SMF hook invoked per SMF-accepted PDU session
// after HANDOVER NOTIFY (hoState COMPLETED). The outcome is only logged.
// Ref: TS 23.502 §4.9.1.3.3
func (s *Server) SetHandoverCompleteHandler(fn func(ctx context.Context, smContextRef string) SMFUpdateResult) {
	s.onHandoverComplete = fn
}

// WithTimerConfig sets the UE lifecycle timer durations.
// Call this before Start().
func (s *Server) WithTimerConfig(cfg TimerConfig) {
	s.timerCfg = cfg
}

// WithTimerStore shares the runtime timer store. When set, Mobile Reachable
// (T3512 + guard) and Implicit Detach durations are read from it at arm time;
// PendingRemoval stays startup-only (WithTimerConfig). Call before Start().
func (s *Server) WithTimerStore(st *timercfg.Store) {
	s.timers = st
}

// TimerConfigSnapshot returns the durations a timer armed now would use.
func (s *Server) TimerConfigSnapshot() TimerConfig {
	cfg := s.timerCfg
	if s.timers != nil {
		v := s.timers.Effective()
		cfg.MobileReachable = v.MobileReachable()
		cfg.ImplicitDetach = v.ImplicitDetach()
	}
	return cfg
}

// mobileReachableDuration is the Mobile Reachable duration for ue, loaded at
// arm time: max(T3512 sent to the UE, effective T3512) + effective guard, so an
// O&M lowering of T3512 never makes it shorter than the T3512 the UE holds.
// Ref: TS 24.501 §5.3.7.
func (s *Server) mobileReachableDuration(ue *amfctx.UEContext) time.Duration {
	if s.timers == nil {
		return atLeastOverloadBackoff(s.timerCfg.MobileReachable, ue)
	}
	v := s.timers.Effective()
	t3512 := v.T3512Secs
	if sent := ue.T3512SentSecs; sent > t3512 { // caller holds ue.mu
		t3512 = sent
	}
	return atLeastOverloadBackoff(time.Duration(t3512+v.GuardSecs)*time.Second, ue)
}

// atLeastOverloadBackoff lengthens the mobile reachable time to the T3346 value
// sent to the UE; a disabled (zero) timer stays disabled. The caller holds ue.mu.
// Ref: TS 24.501 §5.3.7; TS 23.501 §5.19.7.2
func atLeastOverloadBackoff(d time.Duration, ue *amfctx.UEContext) time.Duration {
	if d > 0 && ue.OverloadBackoff > d {
		return ue.OverloadBackoff
	}
	return d
}

// implicitDetachDuration is the Implicit Detach duration, loaded at arm time.
func (s *Server) implicitDetachDuration() time.Duration {
	if s.timers == nil {
		return s.timerCfg.ImplicitDetach
	}
	return s.timers.Effective().ImplicitDetach()
}

// ---- UE lifecycle timer helpers -------------------------------------------
// These run from timer goroutines (time.AfterFunc) and must not hold ue.mu
// when making external calls.

// StartMobileReachableTimer arms (or resets) the Mobile Reachable Timer for ue.
// When it fires it starts the Implicit Detach Timer.
// The timer only runs while the UE is CM-IDLE: a CM-CONNECTED UE has a NAS
// signalling connection and is reachable by definition (T3512 periodic
// registration only runs at the UE in 5GMM-IDLE, TS 24.501 §5.3.7). Call this
// on AN Release; call StopUETimers when the UE enters CM-CONNECTED.
// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
func (s *Server) StartMobileReachableTimer(ue *amfctx.UEContext) {
	ue.Lock()
	mrDur := s.mobileReachableDuration(ue)
	if mrDur == 0 {
		ue.Unlock()
		return
	}
	if ue.MobileReachableTimer != nil {
		ue.MobileReachableTimer.Stop()
	}
	ue.MobileReachableDur = mrDur
	ue.MobileReachableTimer = time.AfterFunc(mrDur, func() {
		ue.Lock()
		connected := ue.CMState == amfctx.CMConnected
		ue.Unlock()
		if connected {
			// The UE returned to CM-CONNECTED after this timer was armed (the
			// stop raced the firing). A reachable UE must not be detached.
			return
		}
		s.logger.Info("Mobile Reachable Timer expired — starting Implicit Detach Timer",
			"procedure", "ImplicitDetach",
			"supi", ue.SUPI,
			"mobile_reachable_dur", mrDur,
			"spec_ref", "TS 24.501 §5.3.7; TS 23.501 §5.4.1.1",
		)
		s.startImplicitDetachTimer(ue)
	})
	ue.Unlock()
}

// StopUETimers cancels the Mobile Reachable and Implicit Detach timers.
// Call whenever the UE enters CM-CONNECTED (registration complete, service
// request, registration update): a UE with a NAS signalling connection is
// reachable, so the CM-IDLE watchdogs must not run.
// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
func (s *Server) StopUETimers(ue *amfctx.UEContext) {
	ue.Lock()
	if ue.MobileReachableTimer != nil {
		ue.MobileReachableTimer.Stop()
	}
	if ue.ImplicitDetachTimer != nil {
		ue.ImplicitDetachTimer.Stop()
	}
	ue.Unlock()
}

// startImplicitDetachTimer arms (or resets) the Implicit Detach Timer for ue.
// When it fires it calls onImplicitDetach (releases PDU sessions, deregisters UDM,
// removes context). Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
func (s *Server) startImplicitDetachTimer(ue *amfctx.UEContext) {
	idDur := s.implicitDetachDuration()
	if idDur == 0 {
		return
	}
	ue.Lock()
	if ue.ImplicitDetachTimer != nil {
		ue.ImplicitDetachTimer.Stop()
	}
	ue.ImplicitDetachDur = idDur
	ue.ImplicitDetachTimer = time.AfterFunc(idDur, func() {
		ue.Lock()
		connected := ue.CMState == amfctx.CMConnected
		ue.Unlock()
		if connected {
			// UE made contact before the implicit detach window closed.
			// Ref: TS 24.501 §5.3.7 — abort implicit detach on UE contact.
			return
		}
		s.logger.Info("Implicit Detach Timer expired — performing implicit detach",
			"procedure", "ImplicitDetach",
			"supi", ue.SUPI,
			"implicit_detach_dur", idDur,
			"result", "OK",
			"spec_ref", "TS 24.501 §5.3.7; TS 23.501 §5.4.1.1",
		)
		s.removeUEFromIdleUEs(ue)
		if s.onImplicitDetach != nil {
			s.onImplicitDetach(context.Background(), ue)
		}
	})
	ue.Unlock()
}

// startPendingRemovalTimer arms the PendingRemoval watchdog for ue after a
// UEContextReleaseCommand has been sent. If UEContextReleaseComplete does not
// arrive within the configured timeout the context is force-removed.
// Ref: TS 38.413 §8.3.3
func (s *Server) startPendingRemovalTimer(ue *amfctx.UEContext) {
	if s.timerCfg.PendingRemoval == 0 {
		return
	}
	ue.Lock()
	if ue.PendingRemovalTimer != nil {
		ue.PendingRemovalTimer.Stop()
	}
	ue.PendingRemovalTimer = time.AfterFunc(s.timerCfg.PendingRemoval, func() {
		s.logger.Warn("PendingRemoval watchdog fired — force-removing stuck UE context",
			"procedure", "Deregistration",
			"supi", ue.SUPI,
			"watchdog_dur", s.timerCfg.PendingRemoval,
			"spec_ref", "TS 38.413 §8.3.3",
		)
		s.removeUEFromIdleUEs(ue)
		s.mgr.Remove(context.Background(), ue)
	})
	ue.Unlock()
}

// removeUEFromIdleUEs removes ue from the IdleUEs map of whichever gNB holds it.
// Called by timer callbacks before mgr.Remove to keep gNB maps consistent.
func (s *Server) removeUEFromIdleUEs(ue *amfctx.UEContext) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, gnb := range s.gnbs {
		gnb.mu.Lock()
		for ranID, idle := range gnb.IdleUEs {
			if idle == ue {
				delete(gnb.IdleUEs, ranID)
				break
			}
		}
		gnb.mu.Unlock()
	}
}

// Start begins accepting SCTP connections.
func (s *Server) Start(ctx context.Context) error {
	sctpAddr, err := sctp.ResolveSCTPAddr("sctp", s.addr)
	if err != nil {
		return fmt.Errorf("ngap: resolve %s: %w", s.addr, err)
	}
	l, err := sctp.ListenSCTP("sctp", sctpAddr)
	if err != nil {
		return fmt.Errorf("ngap: listen %s: %w", s.addr, err)
	}
	s.logger.Info("NGAP server listening",
		"addr", s.addr,
		"protocol", "SCTP",
		"spec_ref", "TS 38.412 §5",
	)

	go func() {
		<-ctx.Done()
		l.Close()
	}()
	if s.overload != nil {
		go s.runOverloadControl(ctx)
	}

	for {
		conn, err := l.AcceptSCTP()
		if err != nil {
			if ctx.Err() != nil {
				return nil // normal shutdown
			}
			s.logger.Error("NGAP accept error", "error", err)
			continue
		}
		go s.handleGNBConn(ctx, conn)
	}
}

// releaseGNBUEs cleans up the UEs of an ended gNB association and returns their number.
// The N2 handovers of the gNB are aborted before its UEs are collected: a UE being handed
// over to it is still served by the source and keeps its sessions and context.
func (s *Server) releaseGNBUEs(gnb *GNBContext) int {
	s.abortN2OnGNBLoss(gnb)

	// Collect all UEs still associated with this gNB:
	// - CM-CONNECTED UEs (abrupt disconnect, never got UEContextRelease)
	// - CM-IDLE UEs (went idle via UEContextRelease but gNB is now closing)
	// Both sets need their PDU sessions released and UE contexts removed.
	gnb.mu.Lock()
	ues := make([]*amfctx.UEContext, 0, len(gnb.UEs)+len(gnb.IdleUEs))
	for _, ue := range gnb.UEs {
		ues = append(ues, ue)
	}
	for _, ue := range gnb.IdleUEs {
		ues = append(ues, ue)
	}
	gnb.mu.Unlock()

	// Release PDU sessions and remove context for all UEs.
	// Use a fresh background context: the server ctx may already be cancelled.
	if s.onGNBDisconnect != nil {
		cleanCtx := context.Background()
		for _, ue := range ues {
			s.onGNBDisconnect(cleanCtx, ue)
		}
	}
	return len(ues)
}

// handleGNBConn reads NGAP PDUs from a gNB connection.
func (s *Server) handleGNBConn(ctx context.Context, conn *sctp.SCTPConn) {
	// conn.RemoteAddr() returns a nil net.Addr (not a typed nil — the
	// ishidawataru/sctp implementation does `return nil` on error) when the
	// kernel can no longer report peer addresses for this association, e.g.
	// a bare SCTP association that was opened and closed again before any
	// NGAP data was exchanged (a liveness/preflight probe, or a connection
	// reset mid-handshake). Calling .String() on that nil interface panics
	// with a nil pointer dereference. Treat it as "nothing to clean up" and
	// bail out before registering a GNBContext.
	ra := conn.RemoteAddr()
	if ra == nil {
		s.logger.Info("gNB connection closed before remote address could be resolved — treating as bare probe, no NGAP data exchanged",
			"interface", "N2",
		)
		conn.Close()
		return
	}
	remoteAddr := ra.String()
	log := s.logger.With("gnb_addr", remoteAddr)
	log.Info("gNB connected", "direction", "IN", "interface", "N2")

	addrs, port := remoteAddrParts(ra)
	// Before the gNB is registered, so before anything can write to it.
	s.enableNoDelay(ctx, log, conn)

	gnb := &GNBContext{
		Conn:        conn,
		addr:        remoteAddr,
		UEs:         make(map[int64]*amfctx.UEContext),
		IdleUEs:     make(map[int64]*amfctx.UEContext),
		RemoteAddrs: addrs,
		RemotePort:  port,
		ConnectedAt: s.clock(),
		State:       GNBStateSCTPUp,
	}
	s.mu.Lock()
	s.gnbs[remoteAddr] = gnb
	s.mu.Unlock()

	// closeReason classifies why the association ended, for the gNB registry
	// history and the TNLAssociationRelease log.
	closeReason := GNBDisconnectReadError

	defer func() {
		cleaned := s.releaseGNBUEs(gnb)

		// Mark any in-flight PWS broadcast/cancel entries for this gNB as
		// failed so a dropped SCTP association doesn't leave them "pending"
		// forever. Ref: TS 38.412 §7.
		s.markPWSGNBFailed(remoteAddr)

		conn.Close()
		s.mu.Lock()
		delete(s.gnbs, remoteAddr)
		s.recordGNBDisconnectLocked(gnb, remoteAddr, closeReason)
		s.mu.Unlock()
		log.Info("gNB disconnected",
			"procedure", "TNLAssociationRelease",
			"interface", "N2",
			"spec_ref", "TS 38.412 §7",
			"cause", closeReason,
			"ues_cleaned_up", cleaned,
		)
	}()

	for {
		buf := make([]byte, 65536)
		n, err := conn.Read(buf)
		if err != nil {
			switch {
			case ctx.Err() != nil:
				closeReason = GNBDisconnectAMFShutdown
			case errors.Is(err, io.EOF):
				closeReason = GNBDisconnectSCTPClosed
			}
			if !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
				log.Error("NGAP read error", "error", err)
			}
			return
		}
		// Decode and route NGAP messages in SCTP arrival order. Handlers that
		// can block on SBI calls (NAS procedures → AUSF/UDM/SMF) enqueue the
		// blocking work on the target UE's serial queue (UEContext.EnqueueSerial)
		// so one slow SBI call cannot delay other UEs' NGAP messages, while
		// per-UE NAS ordering (notably SecurityCtx.UplinkCount) is preserved.
		// A bare goroutine-per-message would race on that per-UE state when the
		// UE sends back-to-back messages such as RegistrationComplete + UL NAS
		// Transport — do not replace the queue with `go s.dispatch`.
		// A panic while handling one PDU is contained (logged, counted) so the
		// association and the AMF keep running (AUD-registration-21).
		func() {
			defer amfctx.RecoverPanic(ctx, s.logger, "N2", nil)
			s.dispatch(ctx, gnb, buf[:n])
		}()
	}
}

// dispatch decodes and routes a raw NGAP PDU to the appropriate handler.
func (s *Server) dispatch(ctx context.Context, gnb *GNBContext, data []byte) {
	msg, pdu, err := decodeNGAPPDUWithRaw(data)
	if err != nil {
		// Transfer syntax error: TS 38.413 §10.2 (ERROR INDICATION unless the PDU is one).
		s.handleTransferSyntaxError(ctx, gnb, data, err)
		return
	}
	// Abstract syntax errors (not comprehended / missing IEs): TS 38.413 §10.3.4.2, §10.3.5.
	process, post := s.checkAbstractSyntax(ctx, gnb, msg, pdu)
	if !process {
		return
	}
	if post != nil {
		// The notify ERROR INDICATION of a UE-associated message runs on the UE's serial
		// queue behind the handler work enqueued below (TS 38.413 §10.3.4.2: "continue with
		// the procedure ..., then report"). Without a known UE it runs right after the handler.
		defer s.runPost(ctx, post)
	}
	log := s.logger.With("procedure_code", msg.ProcedureCode)
	switch msg.ProcedureCode {
	case ProcNGSetup:
		s.handleNGSetup(ctx, gnb, msg)
	case ProcNGReset:
		if msg.Type == 0 {
			s.handleNGReset(ctx, gnb, msg)
		}
	case ProcInitialUEMessage:
		s.handleInitialUEMessage(ctx, gnb, msg)
	case ProcUplinkNASTransport:
		s.handleUplinkNASTransport(ctx, gnb, msg)
	case ProcPDUSessionResourceSetup:
		if msg.Type == 1 { // SuccessfulOutcome
			s.handlePDUSessionResourceSetupResponse(ctx, gnb, msg)
		}
	case ProcInitialContextSetup:
		switch msg.Type {
		case 1: // SuccessfulOutcome: ICS Response from gNB
			s.handleInitialContextSetupResponse(ctx, gnb, msg)
		case 2: // UnsuccessfulOutcome: ICS Failure from gNB
			s.handleInitialContextSetupFailure(ctx, gnb, msg)
		}
	case ProcPDUSessionResourceRelease:
		if msg.Type == 1 { // SuccessfulOutcome
			s.handlePDUSessionResourceReleaseResponse(ctx, gnb, msg)
		}
	case ProcPDUSessionResourceModify:
		if msg.Type == 1 { // SuccessfulOutcome
			s.handlePDUSessionResourceModifyResponse(ctx, gnb, msg)
		}
	case ProcUEContextModification:
		if msg.Type == 1 || msg.Type == 2 { // RESPONSE / FAILURE
			s.handleUEContextModificationAnswer(ctx, gnb, msg, msg.Type == 2)
		}
	case ProcUEContextReleaseRequest:
		if msg.Type == 0 { // InitiatingMessage from gNB
			s.handleUEContextReleaseRequest(ctx, gnb, msg)
		}
	case ProcUEContextRelease:
		if msg.Type == 1 { // SuccessfulOutcome (Release Complete from gNB)
			s.handleUEContextReleaseComplete(ctx, gnb, msg)
		}
	case ProcErrorIndication:
		// gNB signals a protocol error (e.g. DL NAS Transport on an already-released UE).
		// Log and continue — no recovery action needed at this layer.
		// Ref: TS 38.413 §8.1
		errInd, _ := msg.Value.(*ErrorIndicationMsg)
		errIndFields := []any{
			"procedure", "ErrorIndication",
			"interface", "N2",
			"direction", "IN",
			"gnb_addr", gnb.remoteAddrString(), // nil Conn under the fake-transport test seam
			"spec_ref", "TS 38.413 §8.7.5.2",
		}
		if errInd != nil {
			if errInd.AMFUENGAPId != 0 {
				errIndFields = append(errIndFields, "amf_ue_ngap_id", errInd.AMFUENGAPId)
			}
			if errInd.RANUENGAPId != 0 {
				errIndFields = append(errIndFields, "ran_ue_ngap_id", errInd.RANUENGAPId)
			}
			if errInd.CausePresent != 0 {
				errIndFields = append(errIndFields, "cause_present", errInd.CausePresent, "cause_value", errInd.CauseValue)
			}
		}
		log.Warn("Error Indication received from gNB", errIndFields...)
		// ERROR INDICATION from the pending target fails the N2 handover preparation.
		if errInd != nil && errInd.AMFUENGAPId != 0 {
			s.abortN2OnErrorIndication(gnb, errInd.AMFUENGAPId)
			s.failUEContextModificationOnErrorIndication(gnb, errInd.AMFUENGAPId,
				errInd.CausePresent, errInd.CauseValue)
		}
	case ProcPathSwitchRequest:
		if msg.Type == 0 { // InitiatingMessage from target gNB
			s.handlePathSwitchRequest(ctx, gnb, msg)
		}
	case ProcHandoverPreparation:
		if msg.Type == 0 { // InitiatingMessage: HandoverRequired from source gNB
			s.handleHandoverRequired(ctx, gnb, msg)
		}
	case ProcHandoverResourceAllocation:
		switch msg.Type {
		case 1: // SuccessfulOutcome: HandoverRequestAcknowledge from target gNB
			s.handleHandoverRequestAcknowledge(ctx, gnb, msg)
		case 2: // UnsuccessfulOutcome: HandoverFailure from target gNB
			s.handleHandoverFailure(ctx, gnb, msg)
		}
	case ProcHandoverNotification:
		if msg.Type == 0 { // InitiatingMessage: HandoverNotify from target gNB
			s.handleHandoverNotify(ctx, gnb, msg)
		}
	case ProcLocationReport:
		if msg.Type == 0 { // InitiatingMessage: LocationReport from gNB
			// Ref: TS 38.413 §8.17.1 (Location Report)
			s.handleLocationReport(ctx, gnb, msg)
		}
	case ProcUplinkUEAssociatedNRPPaTransport:
		if msg.Type == 0 { // InitiatingMessage from gNB
			// Ref: TS 38.413 §8.17.3 (Uplink UE Associated NRPPa Transport)
			s.handleUplinkUEAssociatedNRPPa(ctx, gnb, msg)
		}
	case ProcUplinkNonUEAssociatedNRPPaTransport:
		if msg.Type == 0 { // InitiatingMessage from gNB
			// Ref: TS 38.413 §8.17.4 (Uplink Non UE Associated NRPPa Transport)
			s.handleUplinkNonUEAssociatedNRPPa(ctx, gnb, msg)
		}
	case ProcUERadioCapabilityInfoIndication:
		if msg.Type == 0 { // InitiatingMessage from gNB
			// Ref: TS 38.413 §8.7.6 (UE Radio Capability Info Indication)
			s.handleUERadioCapabilityInfoIndication(ctx, gnb, msg)
		}
	case ProcWriteReplaceWarning:
		if msg.Type == 1 { // SuccessfulOutcome: Write-Replace Warning Response from gNB
			s.handleWriteReplaceWarningResponse(ctx, gnb, msg)
		}
	case ProcPWSCancel:
		if msg.Type == 1 { // SuccessfulOutcome: PWS Cancel Response from gNB
			s.handlePWSCancelResponse(ctx, gnb, msg)
		}
	default:
		log.Warn("unhandled NGAP procedure", "proc", msg.ProcedureCode)
	}
}

// handlePDUSessionResourceSetupResponse processes the gNB's confirmation that
// PDU session resources have been set up. Extracts the gNB's GTP-U tunnel info
// and notifies the SMF so it can update PFCP with the DL TEID. Sessions in the
// FailedToSetupListSURes are released at the SMF and removed from the UE
// context — leaving them would strand the UE IP / PFCP session and permanently
// block the PSI. Ref: TS 38.413 §8.4.1, TS 23.502 §4.3.2.2.1 step 16.
func (s *Server) handlePDUSessionResourceSetupResponse(ctx context.Context, gnb *GNBContext, msg *Message) {
	resp, ok := msg.Value.(*PDUSessionResourceSetupResponseMsg)
	if !ok {
		return
	}

	ue, ok := s.mgr.GetByNGAPId(resp.AMFUENGAPId)
	if !ok {
		s.logger.Error("PDUSessionResourceSetupResponse: UE not found",
			"amf_ue_ngap_id", resp.AMFUENGAPId)
		return
	}

	s.releaseFailedPDUSessions(ctx, ue, resp.AMFUENGAPId, resp.FailedPSIs,
		"PDUSessionEstablishment", "PDUSessionResourceSetupResponse",
		"TS 38.413 §8.4.1, TS 23.502 §4.3.2.2.1 step 16", nil)

	if s.onPDUSessionSetup == nil {
		return
	}

	for _, setup := range resp.Setups {
		ue.Lock()
		pduSess, hasSess := ue.PDUSessions[setup.PDUSessionID]
		var smContextRef string
		if hasSess {
			smContextRef = pduSess.SMFInstanceID
		}
		ue.Unlock()

		if smContextRef == "" {
			s.logger.Warn("PDUSessionResourceSetupResponse: no smContextRef",
				"pdu_session_id", setup.PDUSessionID)
			continue
		}

		s.logger.Info("PDU session resources confirmed by gNB, notifying SMF",
			"procedure", "PDUSessionEstablishment",
			"interface", "N2",
			"direction", "IN",
			"spec_ref", "TS 38.413 §8.4.1",
			"pdu_session_id", setup.PDUSessionID,
			"smContextRef", smContextRef,
		)
		go s.onPDUSessionSetup(ctx, smContextRef, setup.N2SMTransferBytes)
	}
}

// smfFailureLegTimeout bounds one SMF leg (SM context release or PDU_RES_SETUP_FAIL
// relay) started after a gNB-reported PDU session setup failure. Implementation
// bound, not a 3GPP timer: the legs run detached from the NGAP dispatch context.
const smfFailureLegTimeout = 5 * time.Second

// runSMFLeg runs fn on a goroutine detached from ctx's cancellation and bounded
// by smfFailureLegTimeout; wg (optional) lets the caller wait for completion.
func runSMFLeg(ctx context.Context, wg *sync.WaitGroup, fn func(ctx context.Context)) {
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), smfFailureLegTimeout)
		defer cancel()
		fn(lctx)
	}()
}

// releaseFailedPDUSessions releases every listed PDU session at the SMF
// (onPDUSessionSetupFailure, SM context release) and drops it from the UE
// context, so the SMF never keeps a session with stale N3 state. Used where the
// UE context itself goes away or the setup is a standalone PDU session setup. A
// non-nil wg lets the caller wait for the SMF releases (bounded by
// smfFailureLegTimeout each).
// Ref: TS 38.413 §8.2.1.2, §8.3.1.3, TS 23.502 §4.3.2.2.1 step 16
func (s *Server) releaseFailedPDUSessions(ctx context.Context, ue *amfctx.UEContext,
	amfUENGAPID int64, psis []uint8, procedure, msgType, specRef string, wg *sync.WaitGroup) {
	for _, psi := range psis {
		ue.Lock()
		pduSess, hasSess := ue.PDUSessions[psi]
		var smContextRef string
		if hasSess {
			smContextRef = pduSess.SMFInstanceID
			delete(ue.PDUSessions, psi)
		}
		supi := ue.SUPI
		ue.Unlock()

		s.logger.Warn("PDU Session Resource Setup failed at gNB — releasing session",
			"nf", "AMF",
			"procedure", procedure,
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "IN",
			"message_type", msgType,
			"amf_ue_ngap_id", amfUENGAPID,
			"pdu_session_id", psi,
			"smContextRef", smContextRef,
			"supi", supi,
			"result", "FAILURE",
			"spec_ref", specRef,
		)
		if smContextRef != "" && s.onPDUSessionSetupFailure != nil {
			runSMFLeg(ctx, wg, func(lctx context.Context) { s.onPDUSessionSetupFailure(lctx, smContextRef) })
		}
	}
}

// relayFailedPDUSessions transfers each PDU Session Resource Setup Unsuccessful
// Transfer the gNB reported (transfers[i] belongs to psis[i]) to the SMF through
// Nsmf_PDUSession_UpdateSMContext (n2SmInfoType PDU_RES_SETUP_FAIL). The SMF
// decides the session's fate; the PDU session stays in the UE context.
// Ref: TS 38.413 §8.3.1.2-3, TS 23.502 §4.2.3.2 steps 12-15
func (s *Server) relayFailedPDUSessions(ctx context.Context, ue *amfctx.UEContext,
	amfUENGAPID int64, psis []uint8, transfers [][]byte, procedure, msgType, specRef string) {
	for i, psi := range psis {
		ue.Lock()
		var smContextRef string
		if pduSess, ok := ue.PDUSessions[psi]; ok {
			smContextRef = pduSess.SMFInstanceID
		}
		supi := ue.SUPI
		ue.Unlock()

		s.logger.Warn("PDU Session Resource Setup failed at gNB — relaying unsuccessful transfer to SMF",
			"nf", "AMF",
			"procedure", procedure,
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "IN",
			"message_type", msgType,
			"amf_ue_ngap_id", amfUENGAPID,
			"pdu_session_id", psi,
			"smContextRef", smContextRef,
			"supi", supi,
			"result", "FAILURE",
			"spec_ref", specRef,
		)
		if smContextRef == "" || s.onPDUSessionSetupFailRelay == nil {
			continue
		}
		var transfer []byte
		if i < len(transfers) {
			transfer = transfers[i]
		}
		runSMFLeg(ctx, nil, func(lctx context.Context) { s.onPDUSessionSetupFailRelay(lctx, smContextRef, transfer) })
	}
}

// handleInitialContextSetupResponse processes the gNB's Initial Context Setup
// Response. When the ICS Request carried PDUSessionResourceSetupListCxtReq
// (Service Request UP re-activation), the response's CxtRes list holds the
// gNB's DL GTP-U tunnel info per session — forward each transfer to the SMF so
// it re-activates DL forwarding at the UPF (same path as the standalone PDU
// Session Resource Setup Response). A response without a session list
// (Initial Registration) needs no action.
// Ref: TS 38.413 §8.3.1, TS 23.502 §4.2.3.2 step 12
func (s *Server) handleInitialContextSetupResponse(ctx context.Context, gnb *GNBContext, msg *Message) {
	resp, ok := msg.Value.(*InitialContextSetupResponseMsg)
	if !ok {
		return
	}

	icsProc := "InitialContextSetup" // procedure that sent the ICS Request, for logs
	if ue, found := s.mgr.GetByNGAPId(resp.AMFUENGAPId); found {
		if k := ue.TakePendingICS(); k != amfctx.ICSNone { // the ICS Request is answered
			icsProc = k.String()
		}
	}
	// TS 38.413 §8.3.1.2: each PDU Session Resource Setup Unsuccessful Transfer
	// of the response is transferred to the SMF (same leg as a failed PDU
	// Session Resource Setup).
	if len(resp.FailedPSIs) > 0 {
		if ue, found := s.mgr.GetByNGAPId(resp.AMFUENGAPId); found {
			s.relayFailedPDUSessions(ctx, ue, resp.AMFUENGAPId, resp.FailedPSIs, resp.FailedTransfers,
				icsProc, "InitialContextSetupResponse", "TS 38.413 §8.3.1.2")
		}
	}
	if len(resp.Setups) == 0 {
		// Initial Registration: the ICS Request carried no PDU sessions, so the
		// response confirms only that the UE context (and the NAS-PDU Registration
		// Accept it carried) was delivered. Log it for traceability, then wait for
		// the UE's Registration Complete over Uplink NAS Transport.
		// Ref: TS 38.413 §8.3.1, TS 23.502 §4.2.2.2.2 step 22.
		s.logger.Info("Initial Context Setup Response received (registration)",
			"procedure", icsProc,
			"interface", "N2",
			"direction", "IN",
			"message_type", "InitialContextSetupResponse",
			"amf_ue_ngap_id", resp.AMFUENGAPId,
			"spec_ref", "TS 38.413 §8.3.1",
		)
		return
	}
	if s.onPDUSessionSetup == nil {
		return
	}

	ue, found := s.mgr.GetByNGAPId(resp.AMFUENGAPId)
	if !found {
		s.logger.Error("InitialContextSetupResponse: UE not found",
			"amf_ue_ngap_id", resp.AMFUENGAPId)
		return
	}

	for _, setup := range resp.Setups {
		ue.Lock()
		pduSess, hasSess := ue.PDUSessions[setup.PDUSessionID]
		var smContextRef string
		if hasSess {
			smContextRef = pduSess.SMFInstanceID
		}
		ue.Unlock()

		if smContextRef == "" {
			s.logger.Warn("InitialContextSetupResponse: no smContextRef",
				"pdu_session_id", setup.PDUSessionID)
			continue
		}

		s.logger.Info("PDU session re-activated by gNB (ICS Response), notifying SMF",
			"procedure", "ServiceRequest",
			"interface", "N2",
			"direction", "IN",
			"message_type", "InitialContextSetupResponse",
			"amf_ue_ngap_id", resp.AMFUENGAPId,
			"pdu_session_id", setup.PDUSessionID,
			"smContextRef", smContextRef,
			"supi", ue.SUPI,
			"spec_ref", "TS 23.502 §4.2.3.2 step 12",
		)
		go s.onPDUSessionSetup(ctx, smContextRef, setup.N2SMTransferBytes)
	}
}

// handleUERadioCapabilityInfoIndication stores the UE radio capabilities the gNB
// reports after the UE context is established. This is a class-2 procedure: no
// response is sent. The capability blob is opaque to the AMF and kept for later
// N2 use (e.g. included in a HandoverRequest to a target gNB). Its arrival also
// confirms the Initial Context Setup succeeded and the UE received the NAS-PDU
// (Registration Accept) carried in the ICS Request.
// Ref: TS 38.413 §8.7.6.
func (s *Server) handleUERadioCapabilityInfoIndication(_ context.Context, gnb *GNBContext, msg *Message) {
	ind, ok := msg.Value.(*UERadioCapabilityInfoIndicationMsg)
	if !ok {
		return
	}
	ue, found := s.mgr.GetByNGAPId(ind.AMFUENGAPId)
	if !found {
		s.logger.Warn("UERadioCapabilityInfoIndication: UE not found",
			"procedure", "InitialRegistration",
			"interface", "N2",
			"direction", "IN",
			"message_type", "UERadioCapabilityInfoIndication",
			"amf_ue_ngap_id", ind.AMFUENGAPId,
			"ran_ue_ngap_id", ind.RANUENGAPId,
			"spec_ref", "TS 38.413 §8.7.6",
		)
		return
	}
	ue.Lock()
	ue.UERadioCapability = ind.UERadioCapability
	supi := ue.SUPI
	ue.Unlock()
	s.logger.Info("UE Radio Capability stored",
		"procedure", "InitialRegistration",
		"interface", "N2",
		"direction", "IN",
		"message_type", "UERadioCapabilityInfoIndication",
		"amf_ue_ngap_id", ind.AMFUENGAPId,
		"ran_ue_ngap_id", ind.RANUENGAPId,
		"supi", supi,
		"radio_cap_bytes", len(ind.UERadioCapability),
		"spec_ref", "TS 38.413 §8.7.6",
	)
}

// ngapCauseReleaseDueTo5gcGeneratedReason is used to release the N2 signalling
// connection after the AMF itself aborts a procedure (e.g. a failed Initial
// Context Setup), as opposed to a radio-side or NAS-side reason.
// Ref: TS 38.413 §9.3.1.2, ngapType.CauseRadioNetworkPresentReleaseDueTo5gcGeneratedReason.
const ngapCauseReleaseDueTo5gcGeneratedReason int64 = 4

// specRefICSFailure is the spec reference of the ICS failure handling.
const specRefICSFailure = "TS 38.413 §8.3.1.3, TS 24.501 §5.5.1.3.8 a)"

// ICS failure outcomes (log field "outcome", AMF-034).
const (
	icsFailureKeepRegistration     = "keep_registration_release_n2"
	icsFailureRollbackRegistration = "rollback_registration_remove_context"
)

// handleInitialContextSetupFailure processes the gNB's rejection of an
// Initial Context Setup Request. The outcome depends on the procedure that sent
// the request (UEContext.PendingICS, AMF-034):
//
//   - Initial registration not yet completed (ICSInitialRegistration): the
//     REGISTRATION ACCEPT riding in the request's NAS-PDU never reached the UE, so
//     the premature registration is rolled back — 5GMM-DEREGISTERED,
//     PendingRemoval, N2 release. Deliberate design choice: TS 24.501 §5.5.1.2.8
//     a) (REGISTRATION ACCEPT sent, procedure failed on the lower layers) would
//     keep the registration, but the Accept never reached the UE and a real Nokia
//     gNB rejecting the ICS otherwise leaves a stale context so the UE's retry
//     fails with #71 "ngKSI already in use". Removal is leak-free: every held PDU
//     session is released at the SMF and the PCF / UDM registrations are cleaned
//     (onRegistrationAbort), both completed (bounded) before the context goes.
//   - Already registered UE (Service Request, mobility / periodic update): the
//     5GMM-REGISTERED context and both 5G-GUTIs are kept, T3550 is stopped, the
//     PDU Session Resource Setup Unsuccessful Transfers of the Failed to Setup
//     List are relayed to the SMF (UpdateSMContext PDU_RES_SETUP_FAIL; the SMF
//     decides, the PDU sessions stay in the UE context) and the N2 connection is released without PendingRemoval, so the normal
//     AN-release path moves the UE to CM-IDLE and deactivates the user plane at
//     the SMF (TS 23.502 §4.2.6).
//
// Ref: TS 38.413 §8.3.1.3, §8.3.3; TS 24.501 §5.5.1.2.8, §5.5.1.3.8 a);
// TS 23.502 §4.2.2.2.2
func (s *Server) handleInitialContextSetupFailure(ctx context.Context, gnb *GNBContext, msg *Message) {
	fail, ok := msg.Value.(*InitialContextSetupFailureMsg)
	if !ok {
		return
	}

	ue, found := s.mgr.GetByNGAPId(fail.AMFUENGAPId)
	if !found {
		s.logger.Error("InitialContextSetupFailure: UE not found",
			"nf", "AMF",
			"procedure", "InitialRegistration",
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "IN",
			"message_type", "InitialContextSetupFailure",
			"amf_ue_ngap_id", fail.AMFUENGAPId,
			"ran_ue_ngap_id", fail.RANUENGAPId,
			"cause_present", fail.CausePresent,
			"cause_value", fail.CauseValue,
			"result", "FAILURE",
			"spec_ref", specRefICSFailure,
		)
		return
	}

	// Run on the UE's serial queue (behind any NAS work still in flight for the
	// UE) and write the shared state under the UE lock: this handler is called
	// from the SCTP dispatch goroutine (AUD-registration-24).
	ue.EnqueueSerial(func() {
		kind := ue.TakePendingICS()
		rollback := kind == amfctx.ICSInitialRegistration ||
			(kind == amfctx.ICSNone && ue.RegistrationNeverCompleted())
		procedure := "InitialRegistration"
		if !rollback && kind != amfctx.ICSNone {
			procedure = kind.String()
		}
		outcome := icsFailureKeepRegistration
		if rollback {
			outcome = icsFailureRollbackRegistration
		}
		ue.Lock()
		supi := ue.SUPI
		ue.Unlock()
		if kind == amfctx.ICSNone && rollback {
			s.logger.Warn("InitialContextSetupFailure with no recorded ICS kind - UE never completed registration, rolling back",
				"nf", "AMF",
				"procedure", procedure,
				"correlation_id", logging.CorrelationID(ctx),
				"interface", "N2",
				"direction", "IN",
				"amf_ue_ngap_id", fail.AMFUENGAPId,
				"supi", supi,
				"outcome", outcome,
				"spec_ref", specRefICSFailure,
			)
		}
		s.logger.Error("InitialContextSetupFailure — gNB rejected Initial Context Setup Request",
			"nf", "AMF",
			"procedure", procedure,
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "IN",
			"message_type", "InitialContextSetupFailure",
			"amf_ue_ngap_id", fail.AMFUENGAPId,
			"ran_ue_ngap_id", fail.RANUENGAPId,
			"supi", supi,
			"cause_present", fail.CausePresent,
			"cause_value", fail.CauseValue,
			"failed_psis", fail.FailedPSIs,
			"outcome", outcome,
			"result", "FAILURE",
			"cause", "initial_context_setup_failure",
			"spec_ref", specRefICSFailure,
		)

		if rollback {
			s.rollbackFailedRegistration(ctx, ue, fail, procedure)
			return
		}

		// Registered UE: abort the procedure, keep the registration. AbortRegAccept
		// stops T3550 and re-enters 5GMM-REGISTERED when a REGISTRATION ACCEPT was
		// pending (TS 24.501 §5.5.1.3.8 a)); the 5G-GUTI(s) are not touched, so the
		// old and the new one both keep resolving.
		ue.AbortRegAccept()
		ue.ClearRegProc()
		s.relayFailedPDUSessions(ctx, ue, fail.AMFUENGAPId, fail.FailedPSIs, fail.FailedTransfers,
			procedure, "InitialContextSetupFailure", specRefICSFailure)
		if err := s.SendUEContextReleaseCommandForUE(
			ue, ngapCausePresentRadioNetwork, ngapCauseReleaseDueTo5gcGeneratedReason); err != nil {
			s.logger.Warn("SendUEContextReleaseCommandForUE failed after ICS failure — gNB may self-release",
				"nf", "AMF",
				"procedure", procedure,
				"correlation_id", logging.CorrelationID(ctx),
				"interface", "N2",
				"direction", "OUT",
				"error", err,
				"amf_ue_ngap_id", fail.AMFUENGAPId,
				"supi", supi,
				"result", "FAILURE",
				"spec_ref", "TS 38.413 §8.3.3",
			)
		}
	})
}

// rollbackFailedRegistration undoes an initial registration whose ICS failed:
// 5GMM-DEREGISTERED and PendingRemoval BEFORE the release command (so the
// watchdog is armed and handleUEContextReleaseComplete removes the context,
// nf/amf CLAUDE.md §9). Every held PDU session is released at the SMF and the PCF
// / UDM state is cleaned BEFORE the release command is sent, so nothing leaks:
// the context can only be removed after the N2 release completes. Both steps are
// bounded (smfFailureLegTimeout per SM release, regAbortCleanupTimeout for the
// abort handler), so a hung peer delays the release command, never blocks it.
// Runs on the UE serial queue. Ref: TS 23.502 §4.2.2.2.2, §4.2.2.3.2 step 2-3
func (s *Server) rollbackFailedRegistration(ctx context.Context, ue *amfctx.UEContext,
	fail *InitialContextSetupFailureMsg, procedure string) {
	ue.ClearRegProc() // T3550: the Accept never reached the UE
	ue.Lock()
	ue.State = amfctx.GMMDeregistered
	ue.PendingRemoval = true
	supi := ue.SUPI
	held := make([]uint8, 0, len(ue.PDUSessions))
	for psi := range ue.PDUSessions {
		held = append(held, psi)
	}
	ue.Unlock()

	// Nsmf_PDUSession_ReleaseSMContext for every held session (the failed PSIs
	// are a subset), awaited, then PCF / UDM cleanup.
	var wg sync.WaitGroup
	s.releaseFailedPDUSessions(ctx, ue, fail.AMFUENGAPId, held,
		procedure, "InitialContextSetupFailure", "TS 23.502 §4.2.2.3.2 step 2, TS 38.413 §8.3.1.3", &wg)
	wg.Wait()
	if s.onRegistrationAbort != nil {
		s.onRegistrationAbort(ctx, ue, procedure)
	}

	if err := s.SendUEContextReleaseCommandForUE(
		ue, ngapCausePresentRadioNetwork, ngapCauseReleaseDueTo5gcGeneratedReason); err != nil {
		s.logger.Warn("SendUEContextReleaseCommandForUE failed after ICS failure — gNB may self-release",
			"nf", "AMF",
			"procedure", procedure,
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "OUT",
			"error", err,
			"amf_ue_ngap_id", fail.AMFUENGAPId,
			"supi", supi,
			"result", "FAILURE",
			"spec_ref", "TS 38.413 §8.3.3",
		)
	}
}

// ---- PDU Session Resource Release Response (TS 38.413 §8.4.2) -----------

func (s *Server) handlePDUSessionResourceReleaseResponse(ctx context.Context, gnb *GNBContext, msg *Message) {
	resp, ok := msg.Value.(*PDUSessionResourceReleaseResponseMsg)
	if !ok {
		return
	}
	s.logger.Info("PDU Session Resource Release confirmed by gNB",
		"procedure", "PDUSessionRelease",
		"interface", "N2",
		"direction", "IN",
		"message_type", "PDUSessionResourceReleaseResponse",
		"amf_ue_ngap_id", resp.AMFUENGAPId,
		"spec_ref", "TS 38.413 §8.4.2",
	)
	if s.onPDUSessionRelease != nil {
		s.onPDUSessionRelease(ctx, resp.AMFUENGAPId)
	}
}

// ---- NG Setup (TS 38.413 §8.7.1) ----------------------------------------

// handleNGSetup processes the NG Setup Request from the gNB.
func (s *Server) handleNGSetup(ctx context.Context, gnb *GNBContext, msg *Message) {
	log := s.logger.With(
		"procedure", "NGSetup",
		"interface", "N2",
	)
	// logIn carries the IN-side keys; OUT lines use log plus their own
	// direction/message_type/spec_ref so no JSON key is emitted twice.
	logIn := log.With(
		"direction", "IN",
		"message_type", "NGSetupRequest",
		"spec_ref", "TS 38.413 §8.7.1",
	)
	req, ok := msg.Value.(*NGSetupRequest)
	if !ok {
		logIn.Error("NGSetupRequest body decode failed")
		return
	}
	// NG Setup clears the AMF overload state at the gNB: no OVERLOAD START until
	// this setup is answered. Ref: TS 38.413 §8.7.1.1
	setupAnswered := true
	if s.overload != nil {
		s.beginOverloadNGSetup(gnb)
		defer func() { s.endOverloadNGSetup(gnb, setupAnswered) }()
	}
	served := filterServedTAs(req.SupportedTAList, s.cfg)
	effective, overridden := s.ranProfiles.Resolve(req.RANNode, req.RANNodeName, req.InferredRelease)
	if len(served) == 0 {
		// A new NG Setup erases the existing application-level configuration
		// (TS 38.413 §8.7.1.2): drop stored TAs and leave NG_READY, so the gNB
		// is neither paged nor listed as ready. Ref: TS 38.413 §8.7.1.3.
		gnb.mu.Lock()
		gnb.SupportedTAs = nil
		if gnb.State == GNBStateNGReady {
			gnb.State = GNBStateSCTPUp
		}
		gnb.mu.Unlock()
	} else {
		gnb.mu.Lock()
		gnb.GlobalGNBID = req.GlobalRANNodeID
		gnb.RANNode = req.RANNode
		gnb.Name = req.RANNodeName
		gnb.SupportedTAs = served
		gnb.inferredRelease = clampRANRelease(req.InferredRelease)
		gnb.release = effective
		gnb.releaseOverride = overridden
		gnb.mu.Unlock()
	}

	logIn.Info("NG Setup Request received",
		"gnb_name", req.RANNodeName,
		"gnb_id", req.RANNode.IDString(),
	)
	logIn.Info("gNB release capability",
		"gnb_name", req.RANNodeName,
		"gnb_id", req.RANNode.IDString(),
		"inferred_release", clampRANRelease(req.InferredRelease).String(),
		"effective_release", effective.String(),
		"override_applied", overridden,
		"result", "OK",
		// spec_ref is inherited from log (TS 38.413 §8.7.1); the IE→release
		// table is TS 38.413 §9.2.6.1 / §9.4.4 (see ran_release.go).
	)
	if len(served) == 0 {
		// No Supported TA Item is served: NG SETUP FAILURE, gNB stays SCTP_UP.
		// Ref: TS 38.413 §8.7.1.3, §8.7.1.4, §9.3.1.2.
		log.Warn("NG Setup rejected: no served TA in Supported TA List",
			"direction", "OUT", "message_type", "NGSetupFailure",
			"gnb_name", req.RANNodeName, "gnb_id", req.RANNode.IDString(),
			"tacs", taTACs(req.SupportedTAList), "result", "REJECT",
			"cause", "unknown_plmn_or_snpn",
			"spec_ref", "TS 38.413 §8.7.1.3, §8.7.1.4")
		metrics.ProcedureTotal.WithLabelValues("AMF", "NGSetup", "FAILURE").Inc()
		ttw := ngapType.TimeToWait{Value: ngSetupUnservedTimeToWait}
		fail := BuildNGSetupFailureWithTimeToWait(ngapType.CausePresentMisc,
			int64(ngapType.CauseMiscPresentUnknownPLMNOrSNPN), &ttw, req.NotifyCD)
		if _, err := gnb.writeNGAP(fail); err != nil {
			log.Error("send NG Setup Failure failed", "direction", "OUT", "message_type", "NGSetupFailure", "spec_ref", "TS 38.413 §8.7.1.3", "error", err, "result", "FAILURE")
		}
		return
	}
	if len(served) < len(req.SupportedTAList) {
		log.Warn("NG Setup: unserved TAs dropped from the Supported TA List",
			"direction", "IN", "message_type", "NGSetupRequest",
			"gnb_name", req.RANNodeName, "dropped_tacs", droppedTACs(req.SupportedTAList, served),
			"result", "OK", "spec_ref", "TS 38.413 §8.7.1.2")
	}
	log.Info("sending NG Setup Response",
		"direction", "OUT",
		"message_type", "NGSetupResponse",
		"spec_ref", "TS 38.413 §8.7.1.2",
	)

	resp := BuildNGSetupResponseWithDiagnostics(s.cfg.Name, s.cfg.MCC, s.cfg.MNC,
		s.cfg.RegionID, s.cfg.SetID, s.cfg.AMFID, s.cfg.SNSSAIs, req.NotifyCD)
	if _, err := gnb.writeNGAP(resp); err != nil {
		log.Error("send NG Setup Response failed", "direction", "OUT", "message_type", "NGSetupResponse", "spec_ref", "TS 38.413 §8.7.1.2", "error", err)
		setupAnswered = false
		return
	}
	metrics.ProcedureTotal.WithLabelValues("AMF", "NGSetup", "OK").Inc()
	s.markGNBReady(gnb)
}

// ---- Initial UE Message (TS 38.413 §8.6.1) ------------------------------

// rejectInitialNASAndRelease answers an INITIAL UE MESSAGE whose NAS message
// cannot be served (unknown 5G-S-TMSI, or a Service Request without 5G-S-TMSI)
// with rejectPDU over a temporary UE-associated logical NG connection, then
// releases that connection so the UE's retry arrives as a fresh INITIAL UE
// MESSAGE. Ref: TS 38.413 §8.3.3, §8.6.1.3; TS 24.501 §5.5.1.3.5, §5.6.1.5.2
func (s *Server) rejectInitialNASAndRelease(ctx context.Context, gnb *GNBContext,
	ranID int64, rejectPDU []byte, rejectName string) {
	// Allocate a temporary context just to supply AMF UE NGAP ID for the NGAP PDU.
	tempUE := s.mgr.AllocateUEContext(ranID)
	gnb.mu.Lock()
	gnb.UEs[ranID] = tempUE
	gnb.mu.Unlock()
	if _, err := gnb.writeNGAP(BuildDownlinkNASTransport(tempUE.AMFUENGAPId, ranID, rejectPDU)); err != nil {
		s.logger.Error("send reject failed", "error", err, "reject", rejectName)
		gnb.mu.Lock()
		delete(gnb.UEs, ranID)
		gnb.mu.Unlock()
		s.mgr.Remove(ctx, tempUE)
		return
	}
	// Release the logical NGAP/RRC connection instead of dropping the context
	// on the floor. The reject makes the UE start a *new* registration
	// immediately; if the RRC connection is left up, that registration arrives
	// as an UplinkNASTransport against an AMF UE NGAP ID we already removed and
	// is discarded, stalling the UE until T3510 expires (~16 s). Releasing here
	// puts the UE in RRC-IDLE so its retry arrives as a fresh InitialUEMessage.
	// PendingRemoval must be set BEFORE the command so the watchdog is armed and
	// handleUEContextReleaseComplete removes the context (nf/amf/internal/ngap/CLAUDE.md).
	// The gNB is addressed directly rather than via SendUEContextReleaseCommandForUE:
	// that resolves the gNB through ue.GNBAddr, which a temp context never has, so
	// it would silently skip the release *and* return nil — leaking tempUE.
	// Ref: TS 38.413 §8.3.3, TS 24.501 §5.5.1.3.5.
	tempUE.PendingRemoval = true
	if err := s.SendUEContextReleaseCommand(gnb, tempUE.AMFUENGAPId, ranID,
		ngapCausePresentNas, ngapCauseNasNormalRelease); err != nil {
		// Could not ask the gNB to release: clean up locally so the temp
		// context does not linger (the gNB will self-release on RRC timeout).
		s.logger.Warn("UEContextReleaseCommand after reject failed — cleaning up locally",
			"error", err, "amf_ue_ngap_id", tempUE.AMFUENGAPId)
		gnb.mu.Lock()
		delete(gnb.UEs, ranID)
		gnb.mu.Unlock()
		s.mgr.Remove(ctx, tempUE)
		return
	}
	// Backstop: if UEContextReleaseComplete never arrives, force-remove tempUE.
	s.startPendingRemovalTimer(tempUE)
}

// handleInitialUEMessage processes the first NAS message from a UE on a new
// SCTP stream. Two cases:
//   - Fresh registration: no 5G-S-TMSI IE → allocate new UE context.
//   - Service Request (CM-IDLE → CM-CONNECTED): 5G-S-TMSI present → look up
//     existing UE context and re-use the stored security context.
//
// Ref: TS 38.413 §8.6.1, TS 23.502 §4.2.3
func (s *Server) handleInitialUEMessage(ctx context.Context, gnb *GNBContext, msg *Message) {
	req, ok := msg.Value.(*InitialUEMessage)
	if !ok {
		s.logger.Error("InitialUEMessage body decode failed")
		return
	}
	// Counted first, so that the message crossing the threshold is itself subject
	// to NAS rejection. Ref: TS 23.501 §5.19.5.2
	s.overload.Observe()
	initialInfo := &amfctx.InitialUEMessageInfo{RRCCause: req.RRCEstablishmentCause}

	// Returning UE path: 5G-S-TMSI present AND NAS PDU is not a plain Initial
	// Registration Request. UERANSIM always includes 5G-S-TMSI in InitialUEMessage
	// even for Service Requests and secured Registration Updates (Periodic/Mobility).
	// Plain Initial Registration (SHT=0x00, MT=0x41) always starts fresh.
	// Service Requests and security-protected Registration Updates (SHT≠0x00) reach
	// an existing UE context; the NAS handler dispatches further based on message type.
	// Ref: TS 24.501 §5.5.1.2.1, §5.6.1.1; TS 38.413 §8.6.1
	isPlainRegistrationRequest := len(req.NASPdu) >= 3 &&
		req.NASPdu[0] == 0x7E &&
		req.NASPdu[1]&0x0F == 0x00 &&
		req.NASPdu[2] == 0x41

	if req.FiveGSTMSI != nil && !isPlainRegistrationRequest {
		if ue, found := s.lookupOwnTMSI(ctx, req); found {
			// Update N2 context for the new gNB radio connection.
			ue.Lock()
			ue.RANUENGAPId = req.RANUENGAPId
			ue.GNBAddr = gnb.remoteAddrString()
			// New UE-associated logical NG connection: the gNB holds no UE-AMBR yet.
			ue.UEAMBRSentToRAN = false
			if req.TAI != nil {
				ue.TAI = amfctx.TAI{MCC: req.TAI.MCC, MNC: req.TAI.MNC, TAC: req.TAI.TAC}
			}
			ue.CMState = amfctx.CMConnected
			// UE is reconnecting — cancel Mobile Reachable and Implicit Detach timers.
			// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
			ue.StopAllTimers()
			ue.Unlock()

			// Promote from IdleUEs back to active UEs (old RAN ID may differ).
			gnb.mu.Lock()
			for ranID, idle := range gnb.IdleUEs {
				if idle == ue {
					delete(gnb.IdleUEs, ranID)
					break
				}
			}
			gnb.UEs[req.RANUENGAPId] = ue
			gnb.mu.Unlock()

			s.logger.Info("returning CM-IDLE UE — routing to NAS handler",
				"interface", "N2",
				"direction", "IN",
				"message_type", "InitialUEMessage",
				"ran_ue_ngap_id", req.RANUENGAPId,
				"amf_ue_ngap_id", ue.AMFUENGAPId,
				"supi", ue.SUPI,
				"tmsi", fmt.Sprintf("%08x", *req.FiveGSTMSI),
				"spec_ref", "TS 23.502 §4.2.3 / §4.2.2.2.3 / §4.2.2.2.4",
			)
			// NAS procedures make blocking SBI calls — run on the UE's serial
			// queue so other UEs' NGAP messages are not delayed.
			nasPDU := req.NASPdu
			ue.EnqueueSerial(func() {
				// The NAS message arrived on a new N2 connection: a Registration
				// Update must derive a fresh KgNB and send ICS (TS 33.501 §6.8.1.2.1).
				ue.Lock()
				ue.NASOnNewN2Connection = true
				ue.NASInitialUEMessage = initialInfo
				ue.Unlock()
				defer func() {
					ue.Lock()
					ue.NASOnNewN2Connection = false
					ue.NASInitialUEMessage = nil
					ue.Unlock()
				}()
				if err := s.nasHandler.HandleNASMessage(ctx, ue, nasPDU); err != nil {
					s.logger.Error("NAS handler error (returning UE)", "error", err,
						"amf_ue_ngap_id", ue.AMFUENGAPId)
				}
			})
			return
		}
		// TMSI not found (AMF restarted or context evicted).
		msgType, typeKnown := nas.PeekMessageType(req.NASPdu)
		if unknownTMSIStartsFreshRegistration(req.NASPdu) {
			// Initial/emergency registration with an unknown 5G-GUTI: no #10 (an
			// abnormal case over 3GPP access, TS 24.501 §5.5.1.2.5) — take the
			// fresh-context path so Phase1 asks for the SUCI (IDENTITY REQUEST).
			// Ref: TS 23.502 §4.2.2.2.2 step 6; TS 24.501 §5.5.1.2.7.
			s.logger.Info("initial registration with unknown 5G-GUTI — requesting SUCI",
				"nf", "AMF",
				"procedure", "InitialRegistration",
				"correlation_id", logging.CorrelationID(ctx),
				"interface", "N2",
				"direction", "IN",
				"ran_ue_ngap_id", req.RANUENGAPId,
				"tmsi", fmt.Sprintf("%08x", *req.FiveGSTMSI),
				"spec_ref", "TS 23.502 §4.2.2.2.2 step 6",
			)
		} else {
			if s.rejectUnknownTMSIForOverload(ctx, gnb, req) {
				return
			}
			rejectPDU, rejectName, specRef := rejectForUnknownTMSI(msgType, typeKnown)
			s.logger.Warn("initial NAS message: TMSI not found — rejecting",
				"tmsi", fmt.Sprintf("%08x", *req.FiveGSTMSI),
				"message_type", nasMessageTypeName(msgType, typeKnown),
				"reject", rejectName,
				"spec_ref", specRef,
			)
			s.rejectInitialNASAndRelease(ctx, gnb, req.RANUENGAPId, rejectPDU, rejectName)
			return
		}
	}

	// Service Request / Control Plane Service Request without 5G-S-TMSI: the
	// 5G-S-TMSI is expected (the UE is identified only by it), so the procedure
	// has failed — answer SERVICE REJECT #9 and release instead of running the
	// request on an empty context. Ref: TS 38.413 §8.6.1.3, TS 24.501 §5.6.1.5.2
	if req.FiveGSTMSI == nil {
		if mt, known := nas.PeekMessageType(req.NASPdu); known &&
			(mt == nas.MsgTypeServiceRequest || mt == nas.MsgTypeControlPlaneServiceRequest) {
			rejectPDU, rejectName, specRef := rejectForUnknownTMSI(mt, known)
			s.logger.Warn("initial NAS message: Service Request without 5G-S-TMSI — rejecting",
				"nf", "AMF",
				"procedure", "ServiceRequest",
				"correlation_id", logging.CorrelationID(ctx),
				"interface", "N2",
				"direction", "IN",
				"message_type", nasMessageTypeName(mt, known),
				"ran_ue_ngap_id", req.RANUENGAPId,
				"reject", rejectName,
				"result", "REJECT",
				"spec_ref", "TS 38.413 §8.6.1.3, "+specRef,
			)
			s.rejectInitialNASAndRelease(ctx, gnb, req.RANUENGAPId, rejectPDU, rejectName)
			return
		}
	}

	// Fresh registration path.
	ue := s.mgr.AllocateUEContext(req.RANUENGAPId)
	corrID := logging.CorrelationID(ctx)
	if corrID == "" {
		corrID = fmt.Sprintf("init-reg-%d", req.RANUENGAPId)
	}

	log := s.logger.With(
		"procedure", "InitialRegistration",
		"interface", "N2",
		"direction", "IN",
		"message_type", "InitialUEMessage",
		"ran_ue_ngap_id", req.RANUENGAPId,
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"correlation_id", corrID,
		"spec_ref", "TS 38.413 §8.6.1",
	)
	log.Info("Initial UE Message received")

	// Pin this UE to its serving gNB by address. RANUENGAPId is only unique
	// per gNB, so routing by it across multiple gNBs is non-deterministic when
	// two gNBs happen to assign the same RAN-local ID to different UEs.
	// The INITIAL UE MESSAGE moves the UE to CM-CONNECTED at the AMF.
	// Ref: TS 23.501 §5.3.3.2.2
	ue.Lock()
	ue.GNBAddr = gnb.remoteAddrString()
	if req.TAI != nil {
		ue.TAI = amfctx.TAI{MCC: req.TAI.MCC, MNC: req.TAI.MNC, TAC: req.TAI.TAC}
	}
	ue.CMState = amfctx.CMConnected
	ue.Unlock()
	gnb.mu.Lock()
	gnb.UEs[req.RANUENGAPId] = ue
	gnb.mu.Unlock()

	// Hand NAS PDU to NAS handler on the UE's serial queue: registration
	// drives blocking SBI calls (AUSF auth, UDM SDM, PCF) that must not stall
	// the SCTP read loop for other UEs during registration bursts.
	nasPDU := req.NASPdu
	ue.EnqueueSerial(func() {
		ue.Lock()
		ue.NASInitialUEMessage = initialInfo
		ue.Unlock()
		defer func() {
			ue.Lock()
			ue.NASInitialUEMessage = nil
			ue.Unlock()
		}()
		if err := s.nasHandler.HandleNASMessage(ctx, ue, nasPDU); err != nil {
			log.Error("NAS handler error", "error", err)
		}
	})
}

// ---- Uplink NAS Transport (TS 38.413 §8.6.3) ----------------------------

func (s *Server) handleUplinkNASTransport(ctx context.Context, gnb *GNBContext, msg *Message) {
	req, ok := msg.Value.(*UplinkNASTransport)
	if !ok {
		s.logger.Error("UplinkNASTransport decode failed")
		return
	}
	ue, found := s.mgr.GetByNGAPId(req.AMFUENGAPId)
	if !found {
		s.logger.Warn("UplinkNASTransport for unknown AMF UE NGAP ID",
			"amf_ue_ngap_id", req.AMFUENGAPId)
		// Not the last message of a procedure: ERROR INDICATION with the received IDs.
		// Ref: TS 38.413 §10.6, §8.7.5.2.
		s.sendUnknownLocalUENGAPID(ctx, gnb, req.AMFUENGAPId, req.RANUENGAPId)
		s.localReleaseByRANUENGAPID(ctx, gnb, req.RANUENGAPId, req.AMFUENGAPId)
		return
	}

	// The (AMF, RAN) UE NGAP ID pair must be a live logical NG-connection of THIS gNB:
	// after an NG RESET (or any local release) the association is gone even though the
	// UE context (CM-IDLE, REGISTERED) keeps its AMF UE NGAP ID. Reject without
	// processing the NAS and without touching the registered UE.
	// Ref: TS 38.413 §8.7.4.2.2, §10.6 (unknown local UE NGAP ID).
	if gnb.isReleasedAssociation(req.RANUENGAPId, ue) {
		s.logger.Warn("UplinkNASTransport on a released UE-associated logical NG-connection",
			"nf", "AMF", "procedure", "ErrorIndication", "interface", "N2", "direction", "IN",
			"message_type", "UplinkNASTransport", "amf_ue_ngap_id", req.AMFUENGAPId,
			"ran_ue_ngap_id", req.RANUENGAPId, "result", "REJECT",
			"spec_ref", "TS 38.413 §10.6")
		s.sendUnknownLocalUENGAPID(ctx, gnb, req.AMFUENGAPId, req.RANUENGAPId)
		return
	}

	// Drop NAS messages on a context that is pending N2 release (deregistration
	// in progress). The UE may send a new Registration Request immediately after
	// receiving the Deregistration Accept but before the gNB issues RRC Release.
	// Processing it here would start a new auth flow on the old NGAP ID, which
	// the gNB will reject with ErrorIndication once it releases the UE context.
	// The UE will re-register cleanly after the RRC Release.
	// Ref: TS 23.502 §4.2.2.3.2, TS 38.413 §8.3.3
	ue.Lock()
	pending := ue.PendingRemoval
	ue.Unlock()
	if pending {
		s.logger.Info("UplinkNASTransport dropped — UE context pending N2 release",
			"procedure", "Deregistration",
			"interface", "N2",
			"direction", "IN",
			"message_type", "UplinkNASTransport",
			"amf_ue_ngap_id", req.AMFUENGAPId,
			"supi", ue.SUPI,
			"spec_ref", "TS 23.502 §4.2.2.3.2",
		)
		return
	}

	s.logger.Info("Uplink NAS Transport",
		"procedure", "NASTransport",
		"interface", "N2",
		"direction", "IN",
		"message_type", "UplinkNASTransport",
		"amf_ue_ngap_id", req.AMFUENGAPId,
		"supi", ue.SUPI,
	)
	// NAS procedures (e.g. UL NAS Transport → Nsmf_PDUSession_CreateSMContext)
	// block on SBI calls — run on the UE's serial queue so one slow SMF call
	// cannot back up NGAP processing for every other UE on this association.
	nasPDU := req.NASPdu
	ue.EnqueueSerial(func() {
		if err := s.nasHandler.HandleNASMessage(ctx, ue, nasPDU); err != nil {
			s.logger.Error("NAS handler error", "error", err,
				"amf_ue_ngap_id", req.AMFUENGAPId)
		}
	})
}

// findGNBForUE returns the GNBContext serving the given UE using a direct
// address lookup. RANUENGAPId is gNB-local and not globally unique — routing
// by scanning all gNBs is non-deterministic when two gNBs assign the same ID.
// GNBAddr is set at UE context creation (handleInitialUEMessage) and updated
// on every handover, so it always points to the current serving gNB.
func (s *Server) findGNBForUE(ue *amfctx.UEContext) *GNBContext {
	ue.Lock()
	addr := ue.GNBAddr
	ue.Unlock()
	if addr == "" {
		return nil
	}
	s.mu.RLock()
	gnb := s.gnbs[addr]
	s.mu.RUnlock()
	return gnb
}

// ---- Send Downlink NAS Transport ----------------------------------------

// SendDownlinkNASTransport sends a NAS PDU to the UE via the gNB.
// Ref: TS 38.413 §8.6.2
func (s *Server) SendDownlinkNASTransport(ue *amfctx.UEContext, nasPDU []byte) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return fmt.Errorf("ngap: no gNB found for UE %d", ue.RANUENGAPId)
	}

	pdu := BuildDownlinkNASTransport(ue.AMFUENGAPId, ue.RANUENGAPId, nasPDU)
	s.logger.Info("Downlink NAS Transport",
		"procedure", "NASTransport",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "DownlinkNASTransport",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"supi", ue.SUPI,
		"spec_ref", "TS 38.413 §8.6.2",
	)
	_, err := gnb.writeNGAP(pdu)
	return err
}

// ---- Send Initial Context Setup Request ---------------------------------

// SendInitialContextSetupRequest sends an Initial Context Setup Request to the
// gNB that serves the UE.  It carries KgNB (AS security base key), UE security
// capability bitmaps, and the integrity-protected RegistrationAccept NAS PDU.
// pduSessions, when non-empty, is the PDUSessionResourceSetupListCxtReq for
// user-plane re-activation during Service Request (TS 23.502 §4.2.3 step 6);
// pass nil for Initial Registration.
// Ref: TS 38.413 §8.3.1
func (s *Server) SendInitialContextSetupRequest(
	ue *amfctx.UEContext,
	nasPDU []byte,
	kgnb [32]byte,
	cipherAlg, integAlg byte,
	encAlgsBitmap, intAlgsBitmap uint16,
	pduSessions []PDUSessionSetupItemCxtReq,
) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return fmt.Errorf("ngap: no gNB found for UE %d", ue.RANUENGAPId)
	}

	// Subscribed UE-AMBR from UDM am-data is stored in kbit/s; NGAP BitRate is
	// bit/s. Zero (no subscription value) falls back to the builder's default.
	// Ref: TS 38.413 §9.3.1.58
	// UE Security Capabilities: map the verbatim NAS IE (NR bits 1-7 and the
	// E-UTRA octets 5/6) when stored, the caller's NR bitmaps otherwise. A stored
	// UE Radio Capability goes into IE 117.
	// Ref: TS 38.413 §9.3.1.86, TS 23.501 §5.4.4.1
	secCap := UESecCapBitmaps{Enc: encAlgsBitmap, Int: intAlgsBitmap}
	ue.Lock()
	if c, ok := ueSecCapFromNAS(ue.RawUESecCap); ok {
		secCap = c
	}
	radioCap := append([]byte(nil), ue.UERadioCapability...)
	ue.Unlock()
	procName := icsProcedureName(ue.PendingICS())
	pdu, encErr := buildInitialContextSetupRequest(
		ue.AMFUENGAPId, ue.RANUENGAPId,
		nasPDU, kgnb,
		secCap,
		s.cfg.MCC, s.cfg.MNC,
		s.cfg.RegionID, s.cfg.SetID, s.cfg.AMFID,
		ue.AllowedNSSAI,
		int64(ue.SubscribedAMBR.UL)*1000, int64(ue.SubscribedAMBR.DL)*1000,
		ue.RFSP,
		pduSessions,
		gnb.PeerRAN(),
		radioCap,
	)
	if encErr != nil || len(pdu) == 0 {
		// The NGAP encode failed (e.g. a list beyond its SIZE bound): nothing
		// was or can be sent, so do not report it as sent.
		s.logger.Error("Initial Context Setup Request encode failed",
			"nf", "AMF",
			"procedure", procName,
			"interface", "N2",
			"direction", "OUT",
			"message_type", "InitialContextSetupRequest",
			"amf_ue_ngap_id", ue.AMFUENGAPId,
			"supi", ue.SUPI,
			"result", "FAILURE",
			"cause", "ngap_encode_failed",
			"error", encErr,
			"spec_ref", "TS 38.413 §8.3.1, §9.2.2.1",
		)
		return fmt.Errorf("%w: %w", errICSEncodeFailed, encErr)
	}
	s.logger.Info("Initial Context Setup Request",
		"procedure", procName,
		"interface", "N2",
		"direction", "OUT",
		"message_type", "InitialContextSetupRequest",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"supi", ue.SUPI,
		"rfsp", ue.RFSP,
		"pdu_sessions_cxt_req", len(pduSessions),
		"ue_ambr_included", len(pduSessions) > 0,
		"ue_radio_capability_included", len(radioCap) > 0,
		"spec_ref", "TS 38.413 §8.3.1, §9.2.2.1",
	)
	_, err := gnb.writeNGAP(pdu)
	if err == nil {
		// An ICS Request establishes a fresh UE context at the gNB: it holds a
		// UE-AMBR only if this request carried one (i.e. with PDU sessions).
		ue.Lock()
		ue.UEAMBRSentToRAN = len(pduSessions) > 0
		ue.Unlock()
	}
	return err
}

// icsProcedureName maps the pending ICS kind to the `procedure` log field of the
// ICS send path; ICSNone (sender recorded no kind) is the ICS procedure itself.
func icsProcedureName(k amfctx.ICSKind) string {
	if k == amfctx.ICSNone {
		return "InitialContextSetup"
	}
	return k.String()
}

// errICSEncodeFailed is returned by SendInitialContextSetupRequest when the
// INITIAL CONTEXT SETUP REQUEST could not be APER-encoded.
var errICSEncodeFailed = errors.New("ngap: encode initial context setup request failed")

// SendPDUSessionResourceSetupRequest sends a PDU Session Resource Setup Request to gNB.
// UE-AMBR (optional IE) is included only when the gNB has not yet received one in
// the current N2 context (ue.UEAMBRSentToRAN false), since the registration ICS
// Request carries none. Ref: TS 38.413 §8.2.1
func (s *Server) SendPDUSessionResourceSetupRequest(
	ue *amfctx.UEContext,
	pduSessionID uint8,
	nasPDU []byte,
	n2SmInfo []byte,
) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return fmt.Errorf("ngap: no gNB found for UE %d", ue.RANUENGAPId)
	}

	// Look up the resolved S-NSSAI for this PDU session
	var sst uint8 = 1
	sdBytes := []byte{0x00, 0x00, 0x01}
	ue.Lock()
	if sess, ok := ue.PDUSessions[pduSessionID]; ok {
		sst = sess.SNSSAI.SST
		sdBytes = snssaiSDBytes(sess.SNSSAI.SD)
	}
	ue.Unlock()

	// UE-AMBR: deliver it here if the gNB does not hold one yet for this N2 context.
	var ueAMBR *UEAMBR
	ue.Lock()
	if !ue.UEAMBRSentToRAN {
		ueAMBR = NewUEAMBRFromKbps(ue.SubscribedAMBR.UL, ue.SubscribedAMBR.DL)
	}
	ue.Unlock()

	pdu := BuildPDUSessionResourceSetupRequest(
		ue.AMFUENGAPId, ue.RANUENGAPId,
		pduSessionID, nasPDU, n2SmInfo,
		sst, sdBytes,
		ueAMBR,
		gnb.PeerRAN(),
	)

	s.logger.Info("PDU Session Resource Setup Request",
		"procedure", "PDUSessionEstablishment",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "PDUSessionResourceSetupRequest",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"pdu_session_id", pduSessionID,
		"supi", ue.SUPI,
		"ue_ambr_included", ueAMBR != nil,
		"spec_ref", "TS 38.413 §8.2.1",
	)

	_, err := gnb.writeNGAP(pdu)
	if err == nil && ueAMBR != nil {
		ue.Lock()
		ue.UEAMBRSentToRAN = true
		ue.Unlock()
	}
	return err
}

// ---- Send PDU Session Resource Modify Request ---------------------------

// SendPDUSessionResourceModifyRequest sends an NGAP PDU Session Resource Modify Request
// to the gNB serving the UE. The nasPDU must be a secured DL NAS Transport containing
// the 5GSM PDU Session Modification Command. n2SmInfo is the APER-encoded
// PDUSessionResourceModifyRequestTransfer.
// Ref: TS 38.413 §8.2.1
func (s *Server) SendPDUSessionResourceModifyRequest(
	ue *amfctx.UEContext,
	pduSessionID uint8,
	nasPDU []byte,
	n2SmInfo []byte,
) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return fmt.Errorf("ngap: no gNB found for UE %d", ue.RANUENGAPId)
	}

	pdu := BuildPDUSessionResourceModifyRequest(
		ue.AMFUENGAPId, ue.RANUENGAPId,
		pduSessionID, nasPDU, n2SmInfo,
	)
	if pdu == nil {
		return fmt.Errorf("ngap: BuildPDUSessionResourceModifyRequest returned nil")
	}

	s.logger.Info("PDU Session Resource Modify Request",
		"procedure", "PDUSessionModification",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "PDUSessionResourceModifyRequest",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"pdu_session_id", pduSessionID,
		"supi", ue.SUPI,
		"spec_ref", "TS 38.413 §8.2.1",
	)
	_, err := gnb.writeNGAP(pdu)
	return err
}

// handlePDUSessionResourceModifyResponse processes the gNB's confirmation that
// PDU session resources have been modified.
// Ref: TS 38.413 §8.2.1
func (s *Server) handlePDUSessionResourceModifyResponse(ctx context.Context, gnb *GNBContext, msg *Message) {
	resp, ok := msg.Value.(*PDUSessionResourceModifyResponseMsg)
	if !ok {
		return
	}
	s.logger.Info("PDU Session Resource Modify confirmed by gNB",
		"procedure", "PDUSessionModification",
		"interface", "N2",
		"direction", "IN",
		"message_type", "PDUSessionResourceModifyResponse",
		"amf_ue_ngap_id", resp.AMFUENGAPId,
		"spec_ref", "TS 38.413 §8.2.1",
	)
}

// ---- Send PDU Session Resource Release Command --------------------------

// SendPDUSessionResourceReleaseCommand sends an NGAP PDU Session Resource Release Command
// to the gNB serving the UE. The nasPDU must be a secured DL NAS Transport containing
// the 5GSM PDU Session Release Command.
// Ref: TS 38.413 §8.4.2
func (s *Server) SendPDUSessionResourceReleaseCommand(ue *amfctx.UEContext, pduSessionID uint8, nasPDU []byte) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return fmt.Errorf("ngap: no gNB found for UE %d", ue.RANUENGAPId)
	}

	pdu := BuildPDUSessionResourceReleaseCommand(ue.AMFUENGAPId, ue.RANUENGAPId, pduSessionID, nasPDU)
	s.logger.Info("PDU Session Resource Release Command",
		"procedure", "PDUSessionRelease",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "PDUSessionResourceReleaseCommand",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"pdu_session_id", pduSessionID,
		"supi", ue.SUPI,
		"spec_ref", "TS 38.413 §8.4.2",
	)
	_, err := gnb.writeNGAP(pdu)
	return err
}

// ErrNoN2Association is returned by SendUEContextReleaseCommandForUEStrict when
// the UE has no live serving gNB association, so nothing was sent.
var ErrNoN2Association = errors.New("amf: no N2 association for UE")

// SendUEContextReleaseCommandForUE sends a UE Context Release Command to the gNB
// that is currently serving the given UE. Used for AMF-initiated releases such as
// network-side deregistration and UE deregistration while CM-CONNECTED.
// If the UE is already CM-IDLE (no gNB entry), this is a no-op returning nil.
// Callers that must distinguish "sent" from "skipped" use
// SendUEContextReleaseCommandForUEStrict.
// Ref: TS 38.413 §8.3.3
func (s *Server) SendUEContextReleaseCommandForUE(ue *amfctx.UEContext, causePresent int, causeValue int64) error {
	err := s.SendUEContextReleaseCommandForUEStrict(ue, causePresent, causeValue)
	if errors.Is(err, ErrNoN2Association) {
		return nil
	}
	return err
}

// SendUEContextReleaseCommandForUEStrict behaves like
// SendUEContextReleaseCommandForUE but returns ErrNoN2Association (instead of
// nil) when no serving gNB is found and nothing was sent. The gNB lookup and the
// send happen in one call, so there is no check/send window for the caller.
// Ref: TS 38.413 §8.3.3
func (s *Server) SendUEContextReleaseCommandForUEStrict(ue *amfctx.UEContext, causePresent int, causeValue int64) error {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		// UE is already CM-IDLE or not tracked — no N2 connection to release.
		// This is normal when the gNB initiated AN Release before deregistration
		// reached this point, or when the SCTP association is already gone.
		s.logger.Info("UE Context Release Command skipped — UE already CM-IDLE or no gNB",
			"procedure", "ANRelease",
			"interface", "N2",
			"direction", "OUT",
			"amf_ue_ngap_id", ue.AMFUENGAPId,
			"supi", ue.SUPI,
			"spec_ref", "TS 38.413 §8.3.3",
		)
		return ErrNoN2Association
	}
	// An N2 handover from this association ends with it (the SMF cancel is queued here,
	// ahead of the AN release).
	s.abortN2OnSourceRelease(gnb, ue.AMFUENGAPId, ue.RANUENGAPId)
	if err := s.SendUEContextReleaseCommand(gnb, ue.AMFUENGAPId, ue.RANUENGAPId, causePresent, causeValue); err != nil {
		return err
	}
	// Arm the PendingRemoval watchdog if the UE context is being torn down (deregistration,
	// NW-initiated release). The caller must set ue.PendingRemoval = true BEFORE calling
	// this function so that the watchdog is always armed when needed.
	// Ref: TS 38.413 §8.3.3
	ue.Lock()
	pending := ue.PendingRemoval
	ue.Unlock()
	if pending {
		s.startPendingRemovalTimer(ue)
	}
	return nil
}

// HasN2Association reports whether the UE has a serving gNB with a live N2
// association (GNBAddr resolves to a tracked gNB). It lets callers distinguish
// "release sent" from the silent skip of SendUEContextReleaseCommandForUE.
// Ref: TS 38.413 §8.3.3
func (s *Server) HasN2Association(ue *amfctx.UEContext) bool {
	return s.findGNBForUE(ue) != nil
}

// SendPaging emits an NGAP Paging for a CM-IDLE UE to every connected gNB whose
// supported Tracking Areas cover the UE's registration TAI. If no connected gNB
// advertises that TAC, the Paging is broadcast to all connected gNBs as a best
// effort (the UE may have moved within the registration area).
// Ref: TS 38.413 §8.5.1 / §9.2.4.1, TS 23.502 §4.2.3.3 step 4b.
func (s *Server) SendPaging(ue *amfctx.UEContext) error {
	ue.Lock()
	guti := ue.GUTI
	tai := ue.TAI
	supi := ue.SUPI
	ue.Unlock()

	if guti == nil {
		return fmt.Errorf("amf: paging %s: no GUTI/5G-TMSI assigned", supi)
	}

	plmn := plmnFromMCCMNC(tai.MCC, tai.MNC)
	if tai.MCC == "" {
		plmn = plmnFromMCCMNC(s.cfg.MCC, s.cfg.MNC)
	}
	tais := []TAIForPaging{{PLMN: plmn, TAC: tai.TAC}}
	pdu := BuildPaging(s.cfg.SetID, s.cfg.AMFID, guti.TMSI, tais)
	if pdu == nil {
		return fmt.Errorf("amf: paging %s: encode failed", supi)
	}

	s.mu.RLock()
	gnbs := make([]*GNBContext, 0, len(s.gnbs))
	for _, g := range s.gnbs {
		gnbs = append(gnbs, g)
	}
	s.mu.RUnlock()

	if len(gnbs) == 0 {
		return fmt.Errorf("amf: paging %s: no gNB connected", supi)
	}

	// Prefer gNBs that advertise the UE's TAC.
	var targets []*GNBContext
	for _, g := range gnbs {
		g.mu.Lock()
		tas := append([]SupportedTA(nil), g.SupportedTAs...)
		g.mu.Unlock()
		for _, ta := range tas {
			if ta.TAC == tai.TAC {
				targets = append(targets, g)
				break
			}
		}
	}
	if len(targets) == 0 {
		targets = gnbs // best-effort broadcast
	}

	var sent int
	for _, g := range targets {
		if _, err := g.writeNGAP(pdu); err != nil {
			s.logger.Warn("paging write failed",
				"procedure", "NetworkTriggeredServiceRequest",
				"interface", "N2", "direction", "OUT",
				"supi", supi, "gnb", g.Name, "error", err,
			)
			continue
		}
		sent++
	}
	if sent == 0 {
		return fmt.Errorf("amf: paging %s: no gNB accepted the Paging", supi)
	}

	s.logger.Info("NGAP Paging sent",
		"procedure", "NetworkTriggeredServiceRequest",
		"interface", "N2", "direction", "OUT",
		"supi", supi,
		"tmsi", fmt.Sprintf("%08x", guti.TMSI),
		"tac", tai.TAC,
		"gnbs_paged", sent,
		"spec_ref", "TS 38.413 §8.5.1",
	)
	return nil
}

// ---- UE Context Release (TS 38.413 §8.3.4 and §8.3.3) -------------------

// handleUEContextReleaseRequest processes the gNB's unsolicited UE Context Release
// Request and responds immediately with a UE Context Release Command.
// Ref: TS 38.413 §8.3.4
func (s *Server) handleUEContextReleaseRequest(ctx context.Context, gnb *GNBContext, msg *Message) {
	req, ok := msg.Value.(*UEContextReleaseRequestMsg)
	if !ok {
		s.logger.Error("UEContextReleaseRequest body decode failed")
		return
	}

	// A pending N2 handover ends when its source or target association is released,
	// whether or not the UE context still exists.
	s.abortN2OnSourceRelease(gnb, req.AMFUENGAPId, req.RANUENGAPId)
	ownRelease := s.abortN2OnTargetReleaseRequest(gnb, req.AMFUENGAPId, req.RANUENGAPId)

	ue, found := s.mgr.GetByNGAPId(req.AMFUENGAPId)
	if !found {
		s.logger.Warn("UEContextReleaseRequest: unknown AMF UE NGAP ID",
			"amf_ue_ngap_id", req.AMFUENGAPId)
		if ownRelease { // the handover abort left the release to this handler
			if err := s.SendUEContextReleaseCommand(gnb, req.AMFUENGAPId, req.RANUENGAPId,
				req.CausePresent, req.CauseValue); err != nil {
				s.logger.Error("SendUEContextReleaseCommand failed",
					"amf_ue_ngap_id", req.AMFUENGAPId, "error", err)
			}
		}
		return
	}

	s.logger.Info("UE Context Release Request received — sending Command",
		"procedure", "ANRelease",
		"interface", "N2",
		"direction", "IN",
		"message_type", "UEContextReleaseRequest",
		"amf_ue_ngap_id", req.AMFUENGAPId,
		"ran_ue_ngap_id", req.RANUENGAPId,
		"cause_present", req.CausePresent,
		"cause_value", req.CauseValue,
		"supi", ue.SUPI,
		"spec_ref", "TS 38.413 §8.3.4",
	)

	if err := s.SendUEContextReleaseCommand(gnb, req.AMFUENGAPId, req.RANUENGAPId,
		req.CausePresent, req.CauseValue); err != nil {
		s.logger.Error("SendUEContextReleaseCommand failed",
			"amf_ue_ngap_id", req.AMFUENGAPId, "error", err)
	}
}

// handleUEContextReleaseComplete processes the gNB's confirmation that the UE context
// has been released. Transitions the UE to CM-IDLE and notifies the SMF.
// Ref: TS 38.413 §8.3.3
func (s *Server) handleUEContextReleaseComplete(ctx context.Context, gnb *GNBContext, msg *Message) {
	cpl, ok := msg.Value.(*UEContextReleaseCompleteMsg)
	if !ok {
		s.logger.Error("UEContextReleaseComplete body decode failed")
		return
	}

	// Release Complete of the target of an aborted N2 handover: checked first, both gNBs
	// may use the same RAN UE NGAP ID.
	if s.consumeN2ReleaseComplete(gnb, cpl.AMFUENGAPId, cpl.RANUENGAPId) {
		return
	}

	// Source-side release after a completed N2 handover: the UE context was migrated to
	// the target gNB by handleHandoverNotify, so this Release Complete confirms only the
	// release of the old UE-associated logical NG connection. No CM-state change and no
	// AN release towards the SMF. Ref: TS 23.502 §4.9.1.3.3; TS 38.413 §8.3.3.
	if ue, found := s.mgr.GetByNGAPId(cpl.AMFUENGAPId); found && isStaleSourceRelease(ue, gnb, cpl.RANUENGAPId) {
		gnb.mu.Lock()
		delete(gnb.UEs, cpl.RANUENGAPId)
		delete(gnb.IdleUEs, cpl.RANUENGAPId)
		gnb.mu.Unlock()
		s.logger.Info("UE Context Release Complete from source gNB after handover — UE stays CM-CONNECTED",
			"nf", "AMF",
			"procedure", procN2Handover,
			"interface", "N2",
			"direction", "IN",
			"message_type", "UEContextReleaseComplete",
			"amf_ue_ngap_id", cpl.AMFUENGAPId,
			"ran_ue_ngap_id", cpl.RANUENGAPId,
			"supi", ue.SUPI,
			"spec_ref", "TS 23.502 §4.9.1.3.3 (UE Context Release in the source NG-RAN); TS 38.413 §8.3.3",
		)
		return
	}

	s.abortN2OnSourceRelease(gnb, cpl.AMFUENGAPId, cpl.RANUENGAPId) // backstop

	// Move UE from UEs (CM-CONNECTED) to IdleUEs (CM-IDLE).
	// We keep the UE in IdleUEs so that if the gNB SCTP connection closes before
	// the UE reconnects via Service Request, the defer in handleGNBConn can still
	// find it and clean up its PDU sessions. Using cpl.RANUENGAPId rather than
	// ue.RANUENGAPId avoids a nil-deref if the lookup below fails.
	gnb.mu.Lock()
	if ue, ok := gnb.UEs[cpl.RANUENGAPId]; ok {
		gnb.IdleUEs[cpl.RANUENGAPId] = ue
	}
	delete(gnb.UEs, cpl.RANUENGAPId)
	gnb.mu.Unlock()

	ue, found := s.mgr.GetByNGAPId(cpl.AMFUENGAPId)
	if !found {
		// Context already gone (e.g. manager cleared it). Remove from IdleUEs too.
		gnb.mu.Lock()
		delete(gnb.IdleUEs, cpl.RANUENGAPId)
		gnb.mu.Unlock()
		s.logger.Warn("UEContextReleaseComplete: unknown AMF UE NGAP ID",
			"amf_ue_ngap_id", cpl.AMFUENGAPId)
		return
	}

	// Transition UE to CM-IDLE.
	ue.Lock()
	ue.CMState = amfctx.CMIdle
	ue.UEAMBRSentToRAN = false // UE-associated NG connection released
	pending := ue.PendingRemoval
	ue.Unlock()
	ue.ClearN2Release()
	s.dropUEContextModification(ue)

	// The registration supervision timer (T3550/T3560/T3570) must not keep
	// retransmitting on a released N2 connection. A REGISTRATION ACCEPT still
	// awaiting its COMPLETE is aborted locally (UE enters 5GMM-REGISTERED, nothing is
	// rejected, TS 24.501 §5.5.1.2.8 a), §5.5.1.3.8 a)); any other pending
	// registration common procedure is dropped.
	ue.AbortRegAccept()
	ue.ClearRegProc()

	s.logger.Info("UE Context Release Complete — UE is CM-IDLE",
		"procedure", "ANRelease",
		"interface", "N2",
		"direction", "IN",
		"message_type", "UEContextReleaseComplete",
		"amf_ue_ngap_id", cpl.AMFUENGAPId,
		"ran_ue_ngap_id", cpl.RANUENGAPId,
		"supi", ue.SUPI,
		"cm_state", "CM-IDLE",
		"pending_removal", pending,
		"spec_ref", "TS 38.413 §8.3.3",
	)

	if pending {
		// Deregistration: the UE context is being fully torn down; remove from
		// IdleUEs so onGNBDisconnect does not attempt a redundant cleanup.
		// Also stop the PendingRemoval watchdog — the release completed normally.
		gnb.mu.Lock()
		delete(gnb.IdleUEs, cpl.RANUENGAPId)
		gnb.mu.Unlock()

		ue.Lock()
		if ue.PendingRemovalTimer != nil {
			ue.PendingRemovalTimer.Stop()
		}
		ue.Unlock()

		s.mgr.Remove(ctx, ue)
		s.logger.Info("UE context removed after deregistration N2 release",
			"procedure", "Deregistration",
			"amf_ue_ngap_id", cpl.AMFUENGAPId,
			"supi", ue.SUPI,
			"spec_ref", "TS 23.502 §4.2.2.3.2",
		)
		return
	}
	// A context that never completed a registration (5GMM-DEREGISTERED, no PDU
	// session) has nothing for the mobile reachable timer to supervise: drop it
	// with the N2 connection so failed/rejected attempts do not pile up.
	// Ref: TS 24.501 §5.3.7 (registered UEs only)
	ue.Lock()
	neverRegistered := ue.State == amfctx.GMMDeregistered && len(ue.PDUSessions) == 0
	ue.Unlock()
	if neverRegistered {
		gnb.mu.Lock()
		delete(gnb.IdleUEs, cpl.RANUENGAPId)
		gnb.mu.Unlock()
		s.mgr.Remove(ctx, ue)
		s.logger.Info("UE context removed at N2 release — UE never registered",
			"nf", "AMF",
			"procedure", "ANRelease",
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "IN",
			"message_type", "UEContextReleaseComplete",
			"amf_ue_ngap_id", cpl.AMFUENGAPId,
			"ran_ue_ngap_id", cpl.RANUENGAPId,
			"supi", ue.SUPI,
			"spec_ref", "TS 24.501 §5.3.7",
		)
		return
	}

	// Normal AN Release: UE stays in IdleUEs so onGNBDisconnect can release
	// its PDU sessions if the gNB SCTP association closes before reconnection.

	// Normal AN Release (no deregistration): notify SMF to deactivate DL forwarding.
	// The callback makes one blocking SBI call per PDU session — run it on the
	// UE's serial queue so a Service Request arriving right after (same UE) is
	// processed after the deactivation, and other UEs are not delayed.
	if s.onANRelease != nil {
		ue.EnqueueSerial(func() {
			s.onANRelease(ctx, ue)
		})
	}

	// Work waiting for this release (subscribed NSSAI change), after the
	// deactivation queued above.
	if f := ue.TakeN2ReleasedHook(); f != nil {
		ue.EnqueueSerial(f)
	}

	// Start Mobile Reachable Timer: UE is now CM-IDLE. If it does not reconnect
	// (Service Request or Periodic Registration) before this expires, the AMF
	// will initiate implicit detach.
	// Ref: TS 24.501 §5.3.7; TS 23.501 §5.4.1.1
	s.StartMobileReachableTimer(ue)
}

// isStaleSourceRelease reports whether a UEContextReleaseComplete received from gnb with
// ranID refers to a UE-associated NG connection the UE context no longer uses, i.e. the
// source-side connection released after a completed N2 handover. handleHandoverNotify
// migrates ue.GNBAddr and ue.RANUENGAPId to the target, so a mismatch on either (the
// gNB address, or the RAN UE NGAP ID when source and target are the same gNB) identifies it.
func isStaleSourceRelease(ue *amfctx.UEContext, gnb *GNBContext, ranID int64) bool {
	ue.Lock()
	defer ue.Unlock()
	if ue.GNBAddr != "" && ue.GNBAddr != gnb.remoteAddrString() {
		return true
	}
	return ue.RANUENGAPId != 0 && ue.RANUENGAPId != ranID
}

// SendUEContextReleaseCommand sends an NGAP UE Context Release Command to the gNB.
// Used both for AMF-initiated release and as the response to a gNB Release Request.
// Ref: TS 38.413 §8.3.3
func (s *Server) SendUEContextReleaseCommand(gnb *GNBContext, amfUEID, ranUEID int64, causePresent int, causeValue int64) error {
	pdu := BuildUEContextReleaseCommand(amfUEID, ranUEID, causePresent, causeValue)
	if pdu == nil {
		return fmt.Errorf("ngap: BuildUEContextReleaseCommand returned nil")
	}
	s.logger.Info("UE Context Release Command",
		"procedure", "ANRelease",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "UEContextReleaseCommand",
		"amf_ue_ngap_id", amfUEID,
		"ran_ue_ngap_id", ranUEID,
		"spec_ref", "TS 38.413 §8.3.3",
	)
	// Recorded before the write so that nothing is started on a connection that
	// is being released. Ref: TS 38.413 §8.3.3
	if s.mgr != nil {
		if ue, found := s.mgr.GetByNGAPId(amfUEID); found {
			ue.MarkN2Release(gnb.remoteAddrString(), ranUEID)
		}
	}
	_, err := gnb.writeNGAP(pdu)
	return err
}

// ---- Location Reporting Control / Location Report (TS 38.413 §8.17.1) ------

// SendLocationReportingControl sends an NGAP LocationReportingControl PDU to the
// gNB serving ue, then returns a channel on which the caller can block for the
// matching LocationReport. The caller is responsible for cleaning up the pending
// map entry on timeout (see LocateUE).
//
// Ref: TS 38.413 §8.17.1; TS 23.273 §7.2 (Cell-ID positioning).
func (s *Server) SendLocationReportingControl(ue *amfctx.UEContext) (<-chan LocationResult, error) {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return nil, fmt.Errorf("amf: send location reporting control: no gNB for UE %d",
			ue.AMFUENGAPId)
	}

	pdu := BuildLocationReportingControl(ue.AMFUENGAPId, ue.RANUENGAPId)
	if pdu == nil {
		return nil, fmt.Errorf("amf: send location reporting control: encode failed")
	}

	// Buffer of 1: the LocationReport handler sends and moves on even if the
	// caller has already timed out (avoids goroutine leak in the handler).
	ch := make(chan LocationResult, 1)
	s.pendingLoc.Store(ue.AMFUENGAPId, ch)

	s.logger.Info("NGAP LocationReportingControl sent",
		"procedure", "ProvideLocationInfo",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "LocationReportingControl",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"ran_ue_ngap_id", ue.RANUENGAPId,
		"supi", ue.SUPI,
		"spec_ref", "TS 38.413 §8.17.1",
	)

	if _, err := gnb.writeNGAP(pdu); err != nil {
		s.pendingLoc.Delete(ue.AMFUENGAPId)
		return nil, fmt.Errorf("amf: send location reporting control: write: %w", err)
	}
	return ch, nil
}

// handleLocationReport processes an NGAP LocationReport received from the gNB.
// It resolves the pending channel keyed by AMF-UE-NGAP-ID and delivers the result.
// Ref: TS 38.413 §8.17.1; TS 23.273 §7.2.
func (s *Server) handleLocationReport(ctx context.Context, gnb *GNBContext, msg *Message) {
	rep, ok := msg.Value.(*LocationReportMsg)
	if !ok || rep == nil {
		s.logger.Error("LocationReport body decode failed",
			"procedure", "ProvideLocationInfo",
			"interface", "N2",
			"direction", "IN",
			"spec_ref", "TS 38.413 §8.17.1",
		)
		return
	}

	s.logger.Info("NGAP LocationReport received",
		"procedure", "ProvideLocationInfo",
		"interface", "N2",
		"direction", "IN",
		"message_type", "LocationReport",
		"amf_ue_ngap_id", rep.AMFUENGAPId,
		"ran_ue_ngap_id", rep.RANUENGAPId,
		"nr_cell_id", rep.NRCellID,
		"spec_ref", "TS 38.413 §8.17.1",
	)

	val, loaded := s.pendingLoc.LoadAndDelete(rep.AMFUENGAPId)
	if !loaded {
		// Late or spurious LocationReport — no waiting caller.
		s.logger.Warn("LocationReport: no pending locate request",
			"amf_ue_ngap_id", rep.AMFUENGAPId,
			"spec_ref", "TS 38.413 §8.17.1",
		)
		return
	}
	ch, ok := val.(chan LocationResult)
	if !ok {
		return
	}
	// Non-blocking send: ch is buffered(1). If the caller already timed out the
	// send simply succeeds into the buffer and the channel is GC'd.
	ch <- LocationResult{NRCellID: rep.NRCellID, TAI: rep.TAI}
}

// ---- NGAP NRPPa Transport (TS 38.413 §8.17.3 / §8.17.4) ------------------

// SendDownlinkNRPPa sends an NGAP DownlinkUEAssociatedNRPPaTransport PDU to
// the gNB serving the UE. The nrppaPDU bytes are carried as an opaque NRPPa-PDU
// IE — the AMF never decodes them. routingID may be nil if not yet established.
//
// A buffered channel is registered in pendingNRPPa keyed by ue.AMFUENGAPId;
// the caller blocks on it until the matching UL NRPPa arrives or times out.
// The caller is responsible for cleaning up the pending entry on timeout.
//
// Ref: TS 38.413 §8.17.3; TS 23.273 §7.2 step C; TS 29.518 §5.2.2.6.
func (s *Server) SendDownlinkNRPPa(ue *amfctx.UEContext, nrppaPDU []byte, routingID []byte) (<-chan NRPPaResult, error) {
	gnb := s.findGNBForUE(ue)
	if gnb == nil {
		return nil, fmt.Errorf("amf: send downlink nrppa: no gNB for UE %d", ue.AMFUENGAPId)
	}

	pdu := BuildDownlinkUEAssociatedNRPPaTransport(ue.AMFUENGAPId, ue.RANUENGAPId, nrppaPDU, routingID)
	if pdu == nil {
		return nil, fmt.Errorf("amf: send downlink nrppa: encode failed")
	}

	// Buffer of 1: the handleUplinkNRPPa handler sends into the buffer and
	// continues even if the caller has already timed out (no goroutine leak).
	ch := make(chan NRPPaResult, 1)
	s.pendingNRPPa.Store(ue.AMFUENGAPId, ch)

	s.logger.Info("NGAP DownlinkUEAssociatedNRPPaTransport sent",
		"procedure", "NRPPaTransport",
		"interface", "N2",
		"direction", "OUT",
		"message_type", "DownlinkUEAssociatedNRPPaTransport",
		"amf_ue_ngap_id", ue.AMFUENGAPId,
		"ran_ue_ngap_id", ue.RANUENGAPId,
		"supi", ue.SUPI,
		"nrppa_pdu_len", len(nrppaPDU),
		"spec_ref", "TS 38.413 §8.17.3",
	)
	metrics.AMFNRPPaTransportTotal.WithLabelValues("DL", "UE").Inc()

	if _, err := gnb.writeNGAP(pdu); err != nil {
		s.pendingNRPPa.Delete(ue.AMFUENGAPId)
		return nil, fmt.Errorf("amf: send downlink nrppa: write: %w", err)
	}
	return ch, nil
}

// handleUplinkUEAssociatedNRPPa processes an NGAP UplinkUEAssociatedNRPPaTransport
// message received from the gNB. It resolves the pending channel keyed by
// AMF-UE-NGAP-ID and delivers the opaque NRPPa-PDU bytes to the waiting caller
// (the dl-nrppa-info SBI handler that is blocking on the channel).
//
// If no pending channel is found the PDU is an orphan and is dropped with a
// warning log. The AMF never decodes the NRPPa-PDU content.
//
// Ref: TS 38.413 §8.17.3; TS 23.273 §7.2 step C.
func (s *Server) handleUplinkUEAssociatedNRPPa(ctx context.Context, gnb *GNBContext, msg *Message) {
	ul, ok := msg.Value.(*UplinkUEAssociatedNRPPaTransportMsg)
	if !ok || ul == nil {
		s.logger.Error("UplinkUEAssociatedNRPPaTransport body decode failed",
			"procedure", "NRPPaTransport",
			"interface", "N2",
			"direction", "IN",
			"spec_ref", "TS 38.413 §8.17.3",
		)
		return
	}

	s.logger.Info("UplinkNRPPa received",
		"procedure", "NRPPaTransport",
		"interface", "N2",
		"direction", "IN",
		"message_type", "UplinkUEAssociatedNRPPaTransport",
		"amf_ue_ngap_id", ul.AMFUENGAPId,
		"ran_ue_ngap_id", ul.RANUENGAPId,
		"nrppa_pdu_len", len(ul.NRPPaPDU),
		"spec_ref", "TS 38.413 §8.17.3",
	)
	metrics.AMFNRPPaTransportTotal.WithLabelValues("UL", "UE").Inc()

	val, loaded := s.pendingNRPPa.LoadAndDelete(ul.AMFUENGAPId)
	if !loaded {
		// No matching pending DL NRPPa request — this is an orphan.
		// Log and drop: the LMF must handle the missing UL NRPPa via its own
		// guard timer. Ref: TS 23.273 §7.2 (error table: nrppa_orphan).
		s.logger.Warn("UplinkNRPPa orphan — no pending dl-nrppa-info request",
			"procedure", "NRPPaTransport",
			"amf_ue_ngap_id", ul.AMFUENGAPId,
			"result", "nrppa_orphan",
			"spec_ref", "TS 38.413 §8.17.3",
		)
		return
	}
	ch, ok := val.(chan NRPPaResult)
	if !ok {
		return
	}
	// Non-blocking send: ch is buffered(1). If the caller has already timed out
	// the send succeeds into the buffer and the channel is GC'd.
	ch <- NRPPaResult{NRPPaPDU: ul.NRPPaPDU, RoutingID: ul.RoutingID}
}

// handleUplinkNonUEAssociatedNRPPa processes an NGAP UplinkNonUEAssociatedNRPPaTransport
// message received from the gNB. In the E-CID MVP this path is exercised only by
// unit tests (cell-level NRPPa signalling not tied to a UE context). The AMF logs
// the event and drops the PDU unless a non-UE relay path is wired.
//
// Ref: TS 38.413 §8.17.4.
func (s *Server) handleUplinkNonUEAssociatedNRPPa(ctx context.Context, gnb *GNBContext, msg *Message) {
	ul, ok := msg.Value.(*UplinkNonUEAssociatedNRPPaTransportMsg)
	if !ok || ul == nil {
		s.logger.Error("UplinkNonUEAssociatedNRPPaTransport body decode failed",
			"procedure", "NRPPaTransport",
			"interface", "N2",
			"direction", "IN",
			"spec_ref", "TS 38.413 §8.17.4",
		)
		return
	}

	s.logger.Info("UplinkNRPPa received (non-UE-associated)",
		"procedure", "NRPPaTransport",
		"interface", "N2",
		"direction", "IN",
		"message_type", "UplinkNonUEAssociatedNRPPaTransport",
		"nrppa_pdu_len", len(ul.NRPPaPDU),
		"spec_ref", "TS 38.413 §8.17.4",
	)
	metrics.AMFNRPPaTransportTotal.WithLabelValues("UL", "NON_UE").Inc()
	// Non-UE-associated relay to LMF is wired in pass 2 (LMF side).
	// For pass 1 the AMF logs and drops.
}

// ---- Stub message types (kept for handler interface compatibility) ------

// NGSetupRequest holds decoded fields from an NG Setup Request.
type NGSetupRequest struct {
	// NotifyCD: see HandoverRequiredMsg.NotifyCD (NG SETUP RESPONSE, TS 38.413 §10.3.4.2).
	NotifyCD        *ngapType.CriticalityDiagnostics
	GlobalRANNodeID []byte
	RANNode         GlobalRANNode
	RANNodeName     string
	SupportedTAList []SupportedTA
	// InferredRelease is the release evidenced by the IEs of the request
	// (InferRANRelease), Rel-17 when nothing newer is present.
	InferredRelease capability.Release
}

// TAI is a Tracking Area Identity extracted from NGAP IEs.
type TAI struct {
	MCC string
	MNC string
	TAC uint32
}

// InitialUEMessage holds decoded fields from an Initial UE Message.
type InitialUEMessage struct {
	RANUENGAPId int64
	NASPdu      []byte
	TAI         *TAI
	// FiveGSTMSI is present when the UE is known to the network (returning from CM-IDLE).
	// A non-nil value means this is a Service Request, not a fresh registration.
	// The uint32 value is the 5G-TMSI extracted from the 5G-S-TMSI IE.
	// Ref: TS 38.413 §9.3.3.5, TS 23.502 §4.2.3
	FiveGSTMSI *uint32
	// FiveGSTMSISetID / FiveGSTMSIPointer are the AMF Set ID (10 bits) and AMF
	// Pointer (6 bits) of the 5G-S-TMSI; the 5G-TMSI is unique only within the
	// AMF that allocated it. Ref: TS 38.413 §9.3.3.20, TS 23.003 §2.10.1.
	FiveGSTMSISetID   uint16
	FiveGSTMSIPointer byte
	// RRCEstablishmentCause is nil when the IE is absent (TS 38.413 §9.3.1.111).
	RRCEstablishmentCause *int64
}

// UplinkNASTransport holds decoded fields from an Uplink NAS Transport.
type UplinkNASTransport struct {
	AMFUENGAPId int64
	RANUENGAPId int64
	NASPdu      []byte
}

// lookupOwnTMSI resolves the 5G-S-TMSI of an INITIAL UE MESSAGE to a UE context
// only when its AMF Set ID and AMF Pointer identify this AMF: a 5G-TMSI is unique
// only within the AMF that allocated it, so a foreign identity with the same
// 5G-TMSI value must be treated as unknown.
// Ref: TS 38.413 §9.3.3.20, TS 23.003 §2.10.1.
func (s *Server) lookupOwnTMSI(ctx context.Context, req *InitialUEMessage) (*amfctx.UEContext, bool) {
	if req.FiveGSTMSI == nil {
		return nil, false
	}
	id := s.mgr.AMFID
	if req.FiveGSTMSISetID != id.AMFSetID || req.FiveGSTMSIPointer != id.AMFID {
		s.logger.Warn("5G-S-TMSI belongs to another AMF — treating as unknown",
			"nf", "AMF",
			"procedure", "InitialUEMessage",
			"correlation_id", logging.CorrelationID(ctx),
			"interface", "N2",
			"direction", "IN",
			"ran_ue_ngap_id", req.RANUENGAPId,
			"tmsi", fmt.Sprintf("%08x", *req.FiveGSTMSI),
			"amf_set_id", req.FiveGSTMSISetID,
			"amf_pointer", req.FiveGSTMSIPointer,
			"spec_ref", "TS 38.413 §9.3.3.20, TS 23.003 §2.10.1",
		)
		return nil, false
	}
	return s.mgr.GetByTMSI(*req.FiveGSTMSI)
}

// taTACs lists the TACs of a Supported TA List (for logs).
func taTACs(tas []SupportedTA) []uint32 {
	out := make([]uint32, 0, len(tas))
	for _, t := range tas {
		out = append(out, t.TAC)
	}
	return out
}

// droppedTACs lists the TACs of all that are absent from kept (for logs).
func droppedTACs(all, kept []SupportedTA) []uint32 {
	in := make(map[uint32]bool, len(kept))
	for _, k := range kept {
		in[k.TAC] = true
	}
	var out []uint32
	for _, t := range all {
		if !in[t.TAC] {
			out = append(out, t.TAC)
		}
	}
	return out
}
