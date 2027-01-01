// Package metrics provides the canonical Prometheus metrics registry for 5GC NFs.
// Each NF must call Register() once at startup with its name (e.g. "AMF").
// All metrics are prefixed fivegc_ to avoid collisions with host/process metrics.
package metrics

import (
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	// UERegistered tracks the number of UEs currently in GMMRegistered state.
	// Label: nf (always "AMF").
	UERegistered = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fivegc_ue_registered",
		Help: "Number of UEs currently in 5GMM-REGISTERED state.",
	}, []string{"nf"})

	// UEConnected tracks the number of N2 connections (gNB associations active).
	// Label: nf (always "AMF").
	UEConnected = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fivegc_ue_connected",
		Help: "Number of UEs with an active N2 (NGAP) association.",
	}, []string{"nf"})

	// ProcedureTotal counts 3GPP procedure completions.
	// Labels: nf, procedure (e.g. InitialRegistration), result (OK|REJECT|FAILURE).
	ProcedureTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_procedure_total",
		Help: "Total 3GPP procedure completions by NF, procedure name, and result.",
	}, []string{"nf", "procedure", "result"})

	// NASMessagesTotal counts NAS messages processed by the AMF.
	// Labels: nf, message_type, direction (IN|OUT), result (OK|FAILURE).
	NASMessagesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_nas_messages_total",
		Help: "Total NAS messages processed, labeled by type, direction, and result.",
	}, []string{"nf", "message_type", "direction", "result"})

	// SBIRequestsTotal counts SBI (HTTP/2) requests per NF.
	// Labels: nf, method, path_template, status_code (as string).
	SBIRequestsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_sbi_requests_total",
		Help: "Total SBI HTTP requests handled, labeled by method, path, and HTTP status code.",
	}, []string{"nf", "method", "path", "status_code"})

	// SBIRequestDurationSeconds tracks SBI handler latency.
	// Labels: nf, method, path_template.
	SBIRequestDurationSeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "fivegc_sbi_request_duration_seconds",
		Help:    "SBI request handler latency in seconds.",
		Buckets: []float64{.001, .005, .01, .025, .05, .1, .25, .5, 1, 2.5},
	}, []string{"nf", "method", "path"})

	// NGAPMessagesTotal counts NGAP messages exchanged over N2.
	// Labels: nf, message_type, direction (IN|OUT), result (OK|FAILURE).
	NGAPMessagesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_ngap_messages_total",
		Help: "Total NGAP messages processed, labeled by type, direction, and result.",
	}, []string{"nf", "message_type", "direction", "result"})

	// NGResetUEsReleasedTotal counts UE-associated logical NG-connections released locally
	// by an NG RESET from the gNB (TS 38.413 §8.7.4.2.2).
	// Labels: nf, reset_type (all|partial).
	NGResetUEsReleasedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_ng_reset_ues_released_total",
		Help: "UE NG-connections released by NG Reset, labeled by reset type.",
	}, []string{"nf", "reset_type"})

	// --- Session Management (SMF) ---

	// PDUSessionsActive is the number of active PDU sessions per DNN.
	// Labels: nf, dnn.
	PDUSessionsActive = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fivegc_pdu_sessions_active",
		Help: "Number of active PDU sessions.",
	}, []string{"nf", "dnn"})

	// PDUSessionTotal counts PDU session creation attempts.
	// Labels: nf, dnn, result (OK|FAILURE).
	PDUSessionTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_pdu_session_total",
		Help: "Total PDU session creation attempts by NF, DNN, and result.",
	}, []string{"nf", "dnn", "result"})

	// --- UPF Data Plane ---

	// UPFGTPPacketsTotal counts GTP-U T-PDUs processed by the UPF.
	// Labels: direction (uplink|downlink).
	UPFGTPPacketsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_upf_gtp_packets_total",
		Help: "Total GTP-U T-PDU packets processed.",
	}, []string{"direction"})

	// UPFGTPBytesTotal counts inner IP bytes forwarded over GTP-U.
	// Labels: direction (uplink|downlink), dnn.
	UPFGTPBytesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_upf_gtp_bytes_total",
		Help: "Total inner IP bytes forwarded over GTP-U.",
	}, []string{"direction", "dnn"})

	// UPFPFCPSessionsActive is the number of active PFCP sessions in the UPF.
	UPFPFCPSessionsActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_upf_pfcp_sessions_active",
		Help: "Number of active PFCP sessions in UPF.",
	})

	// UPFPacketDropsTotal counts GTP-U packets dropped by the UPF.
	// Labels: reason (no_session|no_route|tun_write_error|gtpu_send_error|
	// dl_no_session|dl_tunnel_not_ready|qer_mbr_exceeded|qer_gate_closed).
	// qer_mbr_exceeded = above a QER MBR / the Session-AMBR (TS 29.244 §5.4.4,
	// TS 23.501 §5.7.1.8); qer_gate_closed = QER Gate Status CLOSED (§5.4.3).
	UPFPacketDropsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_upf_packet_drops_total",
		Help: "Total GTP-U packets dropped.",
	}, []string{"reason"})

	// UPFUsageReportsTotal counts PFCP Session Report Requests (Usage Report)
	// emitted by the UPF for an installed URR. Label: trigger (VOLTH|PERIO).
	// Ref: TS 29.244 §5.2.2.4, §7.5.5, §8.2.44.
	UPFUsageReportsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_upf_usage_reports_total",
		Help: "Total PFCP Session Report Requests (Usage Report) emitted by the UPF, labeled by trigger (VOLTH|PERIO).",
	}, []string{"trigger"})

	// UPFRouterAdvertisementsTotal counts IPv6 Router Advertisements sent by
	// the UPF for delegated-prefix sessions. Label: trigger (periodic|solicited).
	// Ref: TS 23.501 §5.8.2.2.2, TS 29.244 §8.2.62, RFC 4861.
	UPFRouterAdvertisementsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_upf_router_advertisements_total",
		Help: "Total IPv6 Router Advertisements sent by the UPF, labeled by trigger (periodic|solicited).",
	}, []string{"trigger"})

	// UPFL4ChecksumRepairedTotal counts downlink packets read from the N6 TUN
	// whose TCP/UDP checksum was wrong and rewritten by the UPF before GTP-U
	// encapsulation. Labels: proto (tcp|udp), ip (v4|v6).
	// Ref: RFC 1071, RFC 793 §3.1, RFC 768, RFC 8200 §8.1; UPF-003.
	UPFL4ChecksumRepairedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_upf_l4_checksum_repaired_total",
		Help: "Total downlink TCP/UDP packets whose L4 checksum was repaired by the UPF, labeled by proto (tcp|udp) and ip (v4|v6).",
	}, []string{"proto", "ip"})

	// --- NRF Registry ---

	// NFInstancesRegistered tracks NF instances currently registered in the NRF.
	// Labels: nf_type.
	NFInstancesRegistered = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fivegc_nf_instances_registered",
		Help: "Number of NF instances currently registered in the NRF.",
	}, []string{"nf_type"})

	// NFDiscoveryTotal counts NF discovery requests served by the NRF.
	// Labels: target_nf_type, result (OK|EMPTY).
	NFDiscoveryTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_nf_discovery_total",
		Help: "Total NF discovery requests served by NRF.",
	}, []string{"target_nf_type", "result"})

	// --- Mobility (AMF) ---

	// HandoverTotal counts handover procedures by outcome.
	// Labels: nf, ho_type (xn|n2), result (OK|REJECT|FAILURE).
	HandoverTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_handover_total",
		Help: "Total handover procedures completed.",
	}, []string{"nf", "ho_type", "result"})

	// UERegisteredBySlice tracks the number of registered UEs per S-NSSAI.
	// Labels: nf, sst, sd.
	UERegisteredBySlice = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "fivegc_ue_registered_by_slice",
		Help: "Number of registered UEs per network slice (S-NSSAI).",
	}, []string{"nf", "sst", "sd"})

	// --- Authentication (AUSF) ---

	// AuthenticationTotal counts 5G-AKA authentication procedure completions.
	// Labels: nf, result (OK|FAILURE).
	AuthenticationTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_authentication_total",
		Help: "Total UE authentication procedure completions.",
	}, []string{"nf", "result"})

	// --- BSF Binding Support Function ---

	// BSFBindingsActive is the number of PCF bindings currently registered in the BSF.
	// A binding maps (UE IP, DNN, S-NSSAI) → serving PCF and is created by the PCF at
	// SM policy association creation and removed at deletion.
	// Ref: TS 29.521 §5, TS 23.501 §6.2.16
	BSFBindingsActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_bsf_bindings_active",
		Help: "Number of PCF bindings currently registered in the BSF (TS 29.521).",
	})

	// --- NEF Network Exposure Function ---

	// NEFSubscriptionsActive is the number of Nnef_AFsessionWithQoS subscriptions
	// currently active in the NEF. Incremented on successful Create; decremented on
	// successful Delete.
	// Ref: TS 29.522 §4.4.13, TS 23.501 §6.2.5
	NEFSubscriptionsActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_nef_subscriptions_active",
		Help: "Number of active Nnef_AFsessionWithQoS subscriptions in the NEF (TS 29.522).",
	})

	// --- LMF Location Management Function ---

	// LMFLocateTotal counts Nlmf_Location DetermineLocation requests by outcome.
	// Label: result ("OK" | "REJECT" | "FAILURE"). Incremented by the LMF on every
	// DetermineLocation request: OK on a successful Cell-ID fix, REJECT on a client
	// error (missing IE / unknown UE), FAILURE on a downstream/positioning failure.
	// Ref: TS 29.572 §5.2.2.2, TS 23.273 §7.2, TS 23.501 §6.2.18
	LMFLocateTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_lmf_locate_total",
		Help: "Total Nlmf_Location DetermineLocation requests by result (TS 29.572).",
	}, []string{"result"})

	// LMFSubscriptionCreateTotal counts Nlmf_Location EventSubscription Create requests.
	// Label: result ("OK" | "REJECT"). Incremented on every POST /nlmf-loc/v1/subscriptions.
	// Ref: TS 29.572 §5.2.3.2.
	LMFSubscriptionCreateTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_lmf_subscription_create_total",
		Help: "Total Nlmf_Location EventSubscription Create requests by result (TS 29.572 §5.2.3.2).",
	}, []string{"result"})

	// LMFSubscriptionsActive is the current number of active location event subscriptions.
	// Ref: TS 29.572 §5.2.3.
	LMFSubscriptionsActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_lmf_subscriptions_active",
		Help: "Current number of active Nlmf_Location EventSubscriptions (TS 29.572 §5.2.3).",
	})

	// LMFNotificationsTotal counts location notification delivery attempts.
	// Labels: event_trigger ("PERIODIC_REPORTING"|"AREA_OF_INTEREST"), result ("OK"|"RETRIED"|"DROPPED").
	// Ref: TS 29.572 §6.1.6.2.4.
	LMFNotificationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_lmf_notifications_total",
		Help: "Total Nlmf_Location notification delivery attempts by trigger type and result (TS 29.572 §6.1.6.2.4).",
	}, []string{"event_trigger", "result"})

	// LMFECIDTotal counts E-CID NRPPa positioning attempts by result.
	// Labels: result ("OK" | "FALLBACK_CELLID" | "FAILURE").
	//   OK            — E-CID weighted centroid computed and returned.
	//   FALLBACK_CELLID — NRPPa exchange failed or gNB capability=NONE; Cell-ID returned.
	//   FAILURE       — hard error (UE not found, context error); 4xx/5xx returned to LCS client.
	//
	// Ref: TS 23.273 §6.2.9 (E-CID positioning method);
	//      TS 29.572 §5.2.2.2 (DetermineLocation quality-driven method selection).
	LMFECIDTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_lmf_ecid_total",
		Help: "Total E-CID NRPPa positioning attempts by result (OK|FALLBACK_CELLID|FAILURE).",
	}, []string{"result"})

	// --- NRPPa Transport (AMF) ---

	// AMFNRPPaTransportTotal counts NGAP NRPPa Transport messages exchanged by the AMF.
	// Labels:
	//   direction: "UL" (gNB→AMF) or "DL" (AMF→gNB)
	//   assoc:     "UE" (UE-associated, ProcCode 8/50) or "NON_UE" (non-UE-associated, ProcCode 5/47)
	//
	// Ref: TS 38.413 §8.17.3 (UE-associated NRPPa Transport),
	//      TS 38.413 §8.17.4 (Non-UE-associated NRPPa Transport).
	AMFNRPPaTransportTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_amf_nrppa_transport_total",
		Help: "Total NGAP NRPPa Transport messages by direction (UL/DL) and association type (UE/NON_UE).",
	}, []string{"direction", "assoc"})

	// --- LPP Relay / GNSS positioning (LMF-005) ---

	// LMFGNSSTotal counts A-GNSS/LPP positioning attempts by result.
	// Labels: result ("OK" | "FALLBACK_ECID" | "FALLBACK_CELLID" | "FAILURE").
	//   OK               — GNSS WLS fix computed and returned.
	//   FALLBACK_ECID    — GNSS unsupported/failed; E-CID (LMF-004) fix returned instead.
	//   FALLBACK_CELLID  — GNSS and E-CID both unavailable; Cell-ID (LMF-001) fix returned.
	//   FAILURE          — hard error (UE not found, context error); 4xx/5xx returned to LCS client.
	//
	// Ref: TS 23.273 §6.2.10 (GNSS positioning method / A-GNSS via LPP);
	//      TS 29.572 §5.2.2.2 (DetermineLocation quality-driven method selection).
	LMFGNSSTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_lmf_gnss_total",
		Help: "Total A-GNSS/LPP positioning attempts by result (OK|FALLBACK_ECID|FALLBACK_CELLID|FAILURE).",
	}, []string{"result"})

	// AMFLPPTransportTotal counts NAS DL/UL NAS Transport messages carrying an
	// opaque LPP container (payload container type 0x03) relayed by the AMF.
	// Label: direction ("UL" | "DL").
	// Ref: TS 24.501 §8.7.4 (DL/UL NAS Transport carrying LPP); TS 23.273 §7.2
	// (AMF is a transparent relay).
	AMFLPPTransportTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_amf_lpp_transport_total",
		Help: "Total NAS DL/UL NAS Transport messages carrying an opaque LPP container, by direction (UL/DL).",
	}, []string{"direction"})

	// --- AMF overload control ---

	// AMFOverloadActive is 1 while the AMF is overloaded, else 0 (also when
	// overload control is off). No labels.
	// Ref: TS 23.501 §5.19.5.
	AMFOverloadActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_amf_overload_active",
		Help: "1 while the AMF is overloaded, else 0 (TS 23.501 §5.19.5).",
	})

	// AMFOverloadRejectsTotal counts REGISTRATION REJECT #22 messages due to AMF
	// overload, also counted as result=REJECT in ProcedureTotal.
	// Label: procedure (InitialRegistration|MobilityRegistrationUpdate|PeriodicRegistrationUpdate).
	// Ref: TS 24.501 §5.3.9.
	AMFOverloadRejectsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "fivegc_amf_overload_rejects_total",
		Help: "Total registration requests rejected due to AMF overload, by procedure (TS 24.501 §5.3.9).",
	}, []string{"procedure"})

	// --- SMF Secondary Authentication / DN-AAA (SMF-003) ---

	// SMFSecondaryAuthPending is the number of secondary authentication EAP
	// exchanges currently in flight at the SMF (PENDING_AUTH + AWAITING_AAA
	// states combined) — i.e. PDU sessions whose Establishment Accept/Reject is
	// gated on a DN-AAA EAP round-trip. Incremented when the SMF sends the PDU
	// SESSION AUTHENTICATION COMMAND (EAP-Request/Identity); decremented on the
	// terminal EAP-Success/EAP-Failure/unreachable outcome. A value that never
	// drains indicates a stuck DN-AAA or a UE that never answered.
	// Ref: TS 23.501 §5.6.6, TS 23.502 §4.3.2.3.
	SMFSecondaryAuthPending = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_smf_secondary_auth_pending",
		Help: "Number of secondary authentication (DN-AAA EAP) exchanges currently in flight at the SMF (TS 23.502 §4.3.2.3).",
	})

	// --- SMF PFCP node-level recovery (SMF-014) ---

	// SMFPDUSessionsHeld is the number of PDU sessions held RELEASING because
	// there is no PFCP association with the UPF; their AMF release waits for
	// re-association. Non-zero for long means a long UPF outage.
	// Ref: TS 23.527 §4.3.3.
	SMFPDUSessionsHeld = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "fivegc_smf_pdu_sessions_held",
		Help: "PDU sessions held RELEASING awaiting PFCP re-association with the UPF (TS 23.527 §4.3.3).",
	})
)

// MetricsServer builds a standalone HTTP server for the /metrics endpoint.
// Addr is the listen address (e.g. "0.0.0.0:9101").
func MetricsServer(addr string) *http.Server {
	return MetricsServerWithAdmin(addr, nil)
}

// logLevelAdminPath is the built-in admin route of MetricsServerWithAdmin; extra
// routes may not shadow it.
const logLevelAdminPath = "/admin/v1/log-level"

// adminPathPrefix is the only namespace extra AdminRoutes may use.
const adminPathPrefix = "/admin/"

// AdminRoute is an extra operator-facing handler mounted by
// MetricsServerWithAdmin. Like the log-level route it has no authentication, so
// it is served on the internal metrics port only.
type AdminRoute struct {
	// Pattern is the http.ServeMux pattern; it must start with "/admin/".
	Pattern string
	// Handler serves the route; a nil Handler makes the route be skipped.
	Handler http.Handler
}

// MetricsServerWithAdmin is MetricsServer plus an optional admin handler mounted
// at /admin/v1/log-level (see shared/logging.LevelAdmin) and any number of extra
// AdminRoutes. The admin routes have no authentication, so they must stay on the
// internal metrics port.
//
// A route is skipped (no panic, ServeMux.Handle would panic on duplicates) when
// its Handler is nil, its Pattern is outside "/admin/", or it duplicates
// /admin/v1/log-level or an earlier route.
func MetricsServerWithAdmin(addr string, logLevel http.Handler, routes ...AdminRoute) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	})
	mounted := map[string]bool{logLevelAdminPath: true}
	if logLevel != nil {
		mux.Handle(logLevelAdminPath, logLevel)
	}
	for _, rt := range routes {
		if rt.Handler == nil || !strings.HasPrefix(rt.Pattern, adminPathPrefix) || mounted[rt.Pattern] {
			continue
		}
		if handleSafely(mux, rt) {
			mounted[rt.Pattern] = true
		}
	}
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

// handleSafely mounts rt, converting a ServeMux pattern panic (malformed
// pattern) into a skipped route.
func handleSafely(mux *http.ServeMux, rt AdminRoute) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	mux.Handle(rt.Pattern, rt.Handler)
	return true
}

// SBIMiddleware wraps an http.Handler and records SBI metrics for the given NF.
// pathTemplate should be a stable string (e.g. "/nausf-auth/v1/ue-authentications")
// to avoid high-cardinality label explosions from dynamic path segments.
func SBIMiddleware(nf string, pathTemplate string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &captureWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)

		dur := time.Since(start).Seconds()
		sc := http.StatusText(rw.status)
		_ = sc

		SBIRequestsTotal.WithLabelValues(nf, r.Method, pathTemplate, statusStr(rw.status)).Inc()
		SBIRequestDurationSeconds.WithLabelValues(nf, r.Method, pathTemplate).Observe(dur)
	})
}

type captureWriter struct {
	http.ResponseWriter
	status int
}

func (w *captureWriter) WriteHeader(c int) {
	w.status = c
	w.ResponseWriter.WriteHeader(c)
}

func statusStr(code int) string {
	switch {
	case code < 300:
		return "2xx"
	case code < 400:
		return "3xx"
	case code < 500:
		return "4xx"
	default:
		return "5xx"
	}
}
