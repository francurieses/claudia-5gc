// Package server implements the HTTP/2 SBI server for the NRF.
//
// Endpoints implemented (3GPP TS 29.510 v17):
//
//	PUT    /nnrf-nfm/v1/nf-instances/{nfInstanceId}      NFRegister
//	PATCH  /nnrf-nfm/v1/nf-instances/{nfInstanceId}      NFUpdate
//	DELETE /nnrf-nfm/v1/nf-instances/{nfInstanceId}      NFDeregister
//	GET    /nnrf-nfm/v1/nf-instances/{nfInstanceId}      NFProfileRetrieve
//	GET    /nnrf-disc/v1/nf-instances                    NFDiscover
//	GET    /healthz                                      Liveness probe
//	GET    /metrics                                      Prometheus metrics
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/francurieses/claudia-5gc/nf/nrf/internal/config"
	"github.com/francurieses/claudia-5gc/nf/nrf/internal/registry"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/sbi"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
)

// Server is the NRF HTTP/2 SBI server.
type Server struct {
	cfg          *config.Config
	reg          registry.Registry
	subs         *registry.SubscriptionStore
	logger       *slog.Logger
	sbiSrv       *http.Server
	metrics      *http.Server
	oauth2Secret []byte
	// httpClient is used for sending NFStatusNotify callbacks to subscribers.
	httpClient *http.Client

	// profile gates the supportedFeatures wire behaviour (decisions D1/D2,
	// dev/REL19_PROGRAM.md §2); nil behaves as rel17.
	profile *capability.Profile
	// mgmtCat / discCat override the Nnrf_NFManagement / Nnrf_NFDiscovery
	// catalogs (tests inject Implemented entries); nil = the NRF defaults.
	mgmtCat, discCat *features.Catalog
}

// New constructs a Server.
func New(cfg *config.Config, reg registry.Registry, logger *slog.Logger) (*Server, error) {
	// Build the outbound client used for NFStatusNotify callbacks.
	// Must use mTLS so subscriber NFs (which require client certs) accept the connection.
	// Ref: TS 29.500 §4.4.1, TS 33.501 §13
	var notifyClient *http.Client
	if cfg.SBI.TLS.CertFile != "" && cfg.SBI.TLS.KeyFile != "" {
		nc, err := sbi.NewMTLSClient(cfg.SBI.TLS.CAFile, cfg.SBI.TLS.CertFile, cfg.SBI.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("sbi: build notify client: %w", err)
		}
		notifyClient = nc
	} else {
		notifyClient = newH2CClient()
	}

	mux := http.NewServeMux()
	s := &Server{
		cfg:          cfg,
		reg:          reg,
		subs:         registry.NewSubscriptionStore(),
		logger:       logger.With("component", "sbi-server"),
		oauth2Secret: []byte(cfg.OAuth2Secret),
		httpClient:   notifyClient,
	}

	// SBI routes
	mux.HandleFunc("GET /nnrf-nfm/v1/nf-instances", s.handleList)
	mux.HandleFunc("PUT /nnrf-nfm/v1/nf-instances/{nfInstanceId}", s.handleRegister)
	mux.HandleFunc("PATCH /nnrf-nfm/v1/nf-instances/{nfInstanceId}", s.handleUpdate)
	mux.HandleFunc("DELETE /nnrf-nfm/v1/nf-instances/{nfInstanceId}", s.handleDeregister)
	mux.HandleFunc("GET /nnrf-nfm/v1/nf-instances/{nfInstanceId}", s.handleGet)
	mux.HandleFunc("GET /nnrf-disc/v1/nf-instances", s.handleDiscover)
	// NFStatusSubscribe/Unsubscribe — TS 29.510 §5.2.2.5, §5.2.2.7
	mux.HandleFunc("POST /nnrf-nfm/v1/subscriptions", s.handleSubscribe)
	mux.HandleFunc("DELETE /nnrf-nfm/v1/subscriptions/{subscriptionId}", s.handleUnsubscribe)
	// OAuth2 token endpoint — TS 33.501 §13.4.1
	mux.HandleFunc("POST /oauth2/v1/token", s.handleToken)
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	tlsCfg, err := loadTLSConfig(cfg.SBI.TLS)
	if err != nil {
		return nil, fmt.Errorf("sbi: load TLS config: %w", err)
	}
	if tlsCfg == nil {
		s.logger.Warn("TLS not configured, using H2C cleartext (DEV ONLY)")
	}

	s.sbiSrv = &http.Server{
		Addr:              cfg.SBI.Address,
		Handler:           otelhttp.NewHandler(s.middleware(mux), "NRF"),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
	}

	// Metrics server (separado para no exponer Prometheus en SBI)
	mmux := http.NewServeMux()
	mmux.Handle("/metrics", promhttp.Handler())
	// Runtime log level (see shared/logging): internal metrics port only.
	mmux.Handle("/admin/v1/log-level", logging.NewLevelAdmin(logging.Level, logger))
	s.metrics = &http.Server{
		Addr:              cfg.Metrics.Address,
		Handler:           mmux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s, nil
}

// Start runs both servers until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	go func() {
		s.logger.Info("metrics server listening", "addr", s.cfg.Metrics.Address)
		if err := s.metrics.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("metrics server", "error", err)
		}
	}()

	s.logger.Info("SBI server listening", "addr", s.cfg.SBI.Address, "tls", s.sbiSrv.TLSConfig != nil)
	if s.sbiSrv.TLSConfig != nil {
		_ = http2.ConfigureServer(s.sbiSrv, &http2.Server{})
		return s.sbiSrv.ListenAndServeTLS("", "")
	}
	s.sbiSrv.Handler = h2c.NewHandler(s.sbiSrv.Handler, &http2.Server{})
	return s.sbiSrv.ListenAndServe()
}

// Shutdown stops both servers gracefully.
func (s *Server) Shutdown(ctx context.Context) error {
	_ = s.metrics.Shutdown(ctx)
	return s.sbiSrv.Shutdown(ctx)
}

// ServeH2C serves HTTP/2 cleartext on an already-bound net.Listener.
// Useful for tests that need a pre-allocated port.
func (s *Server) ServeH2C(ln net.Listener) error {
	s.sbiSrv.Handler = h2c.NewHandler(s.sbiSrv.Handler, &http2.Server{})
	return s.sbiSrv.Serve(ln)
}

// middleware adds correlation IDs, structured access logs, and soft Bearer
// token validation to every request. Token validation is in soft mode (logs
// WARN but does not reject) to allow gradual rollout. Set
// OAUTH2_ENFORCE=true to reject requests without valid tokens.
func (s *Server) middleware(next http.Handler) http.Handler {
	enforce := os.Getenv("OAUTH2_ENFORCE") == "true"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		corr := r.Header.Get("X-Correlation-Id")
		if corr == "" {
			corr = ulid.Make().String()
			r.Header.Set("X-Correlation-Id", corr)
		}
		w.Header().Set("X-Correlation-Id", corr)

		// Bearer token validation (skip for /healthz and /oauth2/v1/token).
		if r.URL.Path != "/healthz" && !strings.HasPrefix(r.URL.Path, "/oauth2/") {
			authHdr := r.Header.Get("Authorization")
			if strings.HasPrefix(authHdr, "Bearer ") {
				token := strings.TrimPrefix(authHdr, "Bearer ")
				if _, err := validateBearerToken(s.oauth2Secret, token); err != nil {
					s.logger.Warn("invalid Bearer token",
						"path", r.URL.Path,
						"error", err,
						"enforce", enforce,
						"spec_ref", "TS 33.501 §13.4.1",
					)
					if enforce {
						problem(w, http.StatusUnauthorized, "INVALID_TOKEN", err.Error())
						return
					}
				}
			} else if enforce && authHdr == "" {
				problem(w, http.StatusUnauthorized, "MISSING_TOKEN",
					"Authorization: Bearer required")
				return
			}
		}

		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		s.logger.Info("sbi access",
			"correlation_id", corr,
			"interface", "Nnrf",
			"direction", "IN",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rw.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"remote", r.RemoteAddr,
			"user_agent", r.UserAgent(),
		)
	})
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

// ---- Handlers ----------------------------------------------------------

// handleRegister implements PUT /nnrf-nfm/v1/nf-instances/{nfInstanceId}
// (TS 29.510 §5.2.2.2.2 — NFRegister).
// The response always carries heartBeatTimer so NFs know the expected interval.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("nfInstanceId")
	var p registry.NFProfile
	if s.specLiteral() {
		r.Body = http.MaxBytesReader(w, r.Body, features.MaxRequestBodyBytes)
	}
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.payloadTooLarge(w, r, "NFRegister")
			return
		}
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error())
		return
	}
	if p.NFInstanceID != "" && p.NFInstanceID != id {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", "nfInstanceId in body and URI mismatch")
		return
	}
	p.NFInstanceID = id
	if p.HeartBeatTimer == 0 {
		p.HeartBeatTimer = registry.DefaultHeartbeatTimer
	}
	if err := s.reg.Register(&p); err != nil {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error())
		return
	}
	metrics.NFInstancesRegistered.WithLabelValues(string(p.NFType)).Inc()
	go s.notifySubscribers(registry.NFEventRegistered, &p)
	w.Header().Set("Location", fmt.Sprintf("/nnrf-nfm/v1/nf-instances/%s", id))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated) // TS 29.510: 201 on create, 200 on update
	_ = json.NewEncoder(w).Encode(&p)
}

// handleUpdate — TS 29.510 §5.2.2.3 (PATCH).
// If the body is a JSON Patch array (starts with '['), it is treated as a
// heartbeat per TS 29.510 §5.2.2.3.4. Otherwise, full profile replace.
func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("nfInstanceId")
	if s.specLiteral() {
		r.Body = http.MaxBytesReader(w, r.Body, features.MaxRequestBodyBytes)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.payloadTooLarge(w, r, "NFUpdate")
			return
		}
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error())
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		// JSON Patch heartbeat — TS 29.510 §5.2.2.3.4
		if err := s.reg.Heartbeat(id); err != nil {
			problem(w, http.StatusNotFound, "RESOURCE_URI_STRUCTURE_NOT_FOUND", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Full profile replace
	var p registry.NFProfile
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&p); err != nil {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error())
		return
	}
	if err := s.reg.Update(id, &p); err != nil {
		problem(w, http.StatusNotFound, "RESOURCE_URI_STRUCTURE_NOT_FOUND", err.Error())
		return
	}
	go s.notifySubscribers(registry.NFEventProfileChanged, &p)
	w.WriteHeader(http.StatusNoContent)
}

// handleDeregister — TS 29.510 §5.2.2.4.
func (s *Server) handleDeregister(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("nfInstanceId")
	// Snapshot profile before deregistering for notification.
	p, existed := s.reg.Get(id)
	if err := s.reg.Deregister(id); err != nil {
		problem(w, http.StatusNotFound, "RESOURCE_URI_STRUCTURE_NOT_FOUND", err.Error())
		return
	}
	if existed {
		metrics.NFInstancesRegistered.WithLabelValues(string(p.NFType)).Dec()
		go s.notifySubscribers(registry.NFEventDeregistered, p)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleGet — TS 29.510 §5.2.2.9 (NFProfileRetrieval).
func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("nfInstanceId")
	// requester-features (Table 6.1.3.3.3.1-1): the NFProfile response has no
	// supportedFeatures attribute to answer in, so a value is only validated
	// and the negotiation logged. An absent or empty value is not negotiated.
	var neg negotiation
	rf := r.URL.Query().Get(queryRequesterFeatures)
	peerNF := peerNFType(r, "")
	if rf != "" {
		if err := features.Validate(rf); err != nil {
			s.rejectBadFeatures(w, r, "Nnrf", peerNF, s.mgmtCatalog(), rf,
				features.CauseOptionalQueryParamIncorrect, paramQueryRequesterFeatures, err)
			return
		}
		neg = s.negotiate(s.mgmtCatalog(), rf)
	}
	p, ok := s.reg.Get(id)
	if !ok {
		problem(w, http.StatusNotFound, "RESOURCE_URI_STRUCTURE_NOT_FOUND", "unknown nfInstanceId")
		return
	}
	if rf != "" {
		s.logOK(r, "Nnrf", peerNF, neg)
	}
	if s.specLiteral() {
		// nfServiceList iff Service-Map was negotiated, else nfServices
		// (TS 29.510 §6.1.6.2.2 NOTE 15).
		wantMap := neg.set.Has(featureNFMServiceMap)
		out, skipped, err := shapedProfile(p, shapeOpts{serviceMap: wantMap})
		if err != nil {
			s.logger.Error("NFProfileRetrieve: shape profile", "procedure", "NFProfileRetrieve",
				"interface", "Nnrf", "direction", "OUT", "result", "FAILURE", "error", err,
				"correlation_id", r.Header.Get("X-Correlation-Id"), "spec_ref", "TS 29.510 §6.1.6.2.2 NOTE 15")
			problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "profile encoding failed")
			return
		}
		if skipped > 0 {
			s.logger.Warn("NFProfileRetrieve: services dropped while shaping", "procedure", "NFProfileRetrieve",
				"interface", "Nnrf", "direction", "OUT", "result", "OK", "services_dropped", skipped,
				"nfInstanceId", id, "correlation_id", r.Header.Get("X-Correlation-Id"),
				"spec_ref", "TS 29.510 §5.2.2.9")
		}
		s.logger.Debug("NFProfileRetrieve shaped", "procedure", "NFProfileRetrieve",
			"interface", "Nnrf", "direction", "OUT", "result", "OK", "service_map", wantMap,
			"services_skipped", skipped, "correlation_id", r.Header.Get("X-Correlation-Id"),
			"spec_ref", "TS 29.510 §6.1.6.2.2 NOTE 15")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(append(out, '\n'))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}

// handleDiscover — TS 29.510 §5.3.2.2.2.
func (s *Server) handleDiscover(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	target := q.Get("target-nf-type")
	requester := q.Get("requester-nf-type")
	if target == "" || requester == "" {
		problem(w, http.StatusBadRequest, "MANDATORY_QUERY_PARAM_INCORRECT",
			"target-nf-type and requester-nf-type are mandatory")
		return
	}
	filter := registry.DiscoveryFilter{
		TargetNFType:    registry.NFType(target),
		RequesterNFType: registry.NFType(requester),
		ServiceNames:    splitNonEmpty(q.Get("service-names")),
	}
	// Parse optional snssais filter (JSON-encoded array per TS 29.510 §6.2.3.2.3.1)
	if raw := q.Get("snssais"); raw != "" {
		var snssais []registry.SNSSAI
		if err := json.Unmarshal([]byte(raw), &snssais); err == nil {
			filter.SNSSAIs = snssais
		}
	}
	// Parse optional dnn filter (TS 29.510 §6.2.3.2.3.1)
	if dnn := q.Get("dnn"); dnn != "" {
		filter.DNN = dnn
	}
	// supported-features (TS 29.510 §6.2.3.2.3.1): only meaningful with a single
	// service-name, ignored otherwise. Rel-19 "required-features" is not implemented.
	if sf := q.Get("supported-features"); sf != "" {
		if len(filter.ServiceNames) == 1 {
			// Schema check only (TS 29.571 §5.2.2 pattern, no length limit); an
			// optional parameter with an incorrect value is
			// OPTIONAL_QUERY_PARAM_INCORRECT (TS 29.500 Table 5.2.7.2-1) and the
			// InvalidParam name is "query <name>" (project rule; TS 29.571 §5.2.4.6).
			if err := features.Validate(sf); err != nil {
				problemParam(w, http.StatusBadRequest, "OPTIONAL_QUERY_PARAM_INCORRECT",
					"supported-features is not a valid SupportedFeatures hex string",
					"query supported-features", err.Error())
				return
			}
			filter.SupportedFeatures = sf
			s.logger.Debug("supported-features discovery filter applied",
				"procedure", "NFDiscover", "interface", "Nnrf", "direction", "IN",
				"correlation_id", r.Header.Get("X-Correlation-Id"),
				"service_name", filter.ServiceNames[0], "supported_features", sf,
				"spec_ref", "TS 29.510 §6.2.3.2.3.1")
		} else {
			s.logger.Debug("supported-features discovery filter ignored (needs exactly one service-name)",
				"procedure", "NFDiscover", "interface", "Nnrf", "direction", "IN",
				"correlation_id", r.Header.Get("X-Correlation-Id"),
				"service_names", len(filter.ServiceNames),
				"spec_ref", "TS 29.510 §6.2.3.2.3.1")
		}
	}
	// requester-features (TS 29.510 Table 6.2.3.2.3.1-1): the consumer's
	// Nnrf_NFDiscovery features. A non-hex value is
	// OPTIONAL_QUERY_PARAM_INCORRECT (TS 29.500 Table 5.2.7.2-1). Answered in
	// SearchResult.nrfSupportedFeatures (decision D1).
	rf := q.Get(queryRequesterFeatures)
	peerNF := peerNFType(r, requester)
	if err := features.Validate(rf); err != nil {
		s.rejectBadFeatures(w, r, "Nnrf", peerNF, s.discCatalog(), rf,
			features.CauseOptionalQueryParamIncorrect, paramQueryRequesterFeatures, err)
		return
	}
	neg := s.negotiate(s.discCatalog(), rf)
	s.logOK(r, "Nnrf", peerNF, neg)

	results := s.reg.Discover(filter)
	discResult := "EMPTY"
	if len(results) > 0 {
		discResult = "OK"
	}
	metrics.NFDiscoveryTotal.WithLabelValues(target, discResult).Inc()
	var instances any = results
	if s.specLiteral() {
		// nfServiceList iff Nnrf_NFDiscovery Service-Map (bit 6) was
		// negotiated, else nfServices (TS 29.510 §6.2.6.2.3 NOTE 10).
		wantMap := neg.set.Has(featureDiscServiceMap)
		shaped := make([]json.RawMessage, 0, len(results))
		for _, p := range results {
			out, skipped, err := shapedProfile(p, shapeOpts{serviceMap: wantMap})
			if skipped > 0 {
				s.logger.Warn("NFDiscover: services dropped while shaping", "procedure", "NFDiscover",
					"interface", "Nnrf", "direction", "OUT", "result", "OK", "services_dropped", skipped,
					"nfInstanceId", p.NFInstanceID, "correlation_id", r.Header.Get("X-Correlation-Id"),
					"spec_ref", "TS 29.510 §6.2.6.2.3 NOTE 10")
			}
			if err != nil {
				s.logger.Error("NFDiscover: shape profile", "procedure", "NFDiscover",
					"interface", "Nnrf", "direction", "OUT", "result", "FAILURE", "error", err,
					"correlation_id", r.Header.Get("X-Correlation-Id"), "spec_ref", "TS 29.510 §6.2.6.2.3 NOTE 10")
				problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "profile encoding failed")
				return
			}
			shaped = append(shaped, out)
		}
		instances = shaped
	}
	resp := map[string]any{
		"validityPeriod":    3600,
		"nfInstances":       instances,
		"searchId":          ulid.Make().String(),
		"numNfInstComplete": len(results),
	}
	if neg.answer != "" {
		resp["nrfSupportedFeatures"] = neg.answer
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleList implements NFListRetrieval (TS 29.510 §5.2.2.6): returns the set of
// registered NF instances. By default it returns the instance ids; with
// ?detail=true it inlines the full NF profiles. Read-only; consumed by the MCP
// server's nf_list tool.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	all := s.reg.Discover(registry.DiscoveryFilter{})
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Query().Get("detail") == "true" {
		_ = json.NewEncoder(w).Encode(map[string]any{"nfInstances": all})
	} else {
		ids := make([]string, 0, len(all))
		for _, p := range all {
			ids = append(ids, p.NFInstanceID)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"nfInstances": ids})
	}
	s.logger.Info("NF list retrieval",
		"procedure", "NFListRetrieval",
		"interface", "Nnrf",
		"direction", "IN",
		"results", len(all),
		"spec_ref", "TS 29.510 §5.2.2.6",
	)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"UP"}`))
}

// handleToken implements POST /oauth2/v1/token (client_credentials grant).
// Ref: TS 33.501 §13.4.1
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_INCORRECT", err.Error())
		return
	}
	grantType := r.FormValue("grant_type")
	if grantType != "client_credentials" {
		problem(w, http.StatusBadRequest, "UNSUPPORTED_GRANT_TYPE",
			"only client_credentials is supported")
		return
	}
	nfInstanceID := r.FormValue("nfInstanceId")
	scope := r.FormValue("scope")
	if nfInstanceID == "" {
		problem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "nfInstanceId required")
		return
	}
	token, err := issueJWT(s.oauth2Secret, s.cfg.NFInstanceID, nfInstanceID, scope)
	if err != nil {
		s.logger.Error("issue JWT", "error", err)
		problem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "token issue failed")
		return
	}
	s.logger.Info("access token issued",
		"procedure", "OAuthToken",
		"interface", "Nnrf",
		"subject", nfInstanceID,
		"scope", scope,
		"spec_ref", "TS 33.501 §13.4.1",
	)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   int(tokenTTL.Seconds()),
	})
}

// ---- helpers -----------------------------------------------------------

// problem encodes an RFC 7807 ProblemDetails payload (TS 29.500 §5.2.7.2).
func problem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": status,
		"cause":  cause,
		"detail": detail,
	})
}

// problemParam is problem() plus a single InvalidParam entry (TS 29.571 §5.2.4.6).
func problemParam(w http.ResponseWriter, status int, cause, detail, param, reason string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":        status,
		"cause":         cause,
		"detail":        detail,
		"invalidParams": []map[string]string{{"param": param, "reason": reason}},
	})
}

func splitNonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	out := strings.Split(s, ",")
	r := out[:0]
	for _, x := range out {
		if x = strings.TrimSpace(x); x != "" {
			r = append(r, x)
		}
	}
	return r
}

// loadTLSConfig builds the SBI server TLS configuration: mutual TLS, every
// client must present a certificate signed by ca_file. Returns nil only when
// neither cert nor key is configured (H2C, dev/test); an incomplete pair or an
// unusable ca_file is an error. Ref: TS 33.501 §13.1, TS 29.500 §5.1, §6.7.2.
func loadTLSConfig(cfg config.TLS) (*tls.Config, error) {
	if cfg.CertFile == "" && cfg.KeyFile == "" {
		return nil, nil // no TLS; caller will use H2C
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" {
		return nil, errors.New("cert_file and key_file must both be set")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS cert: %w", err)
	}
	caData, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caData) {
		return nil, fmt.Errorf("no certs found in CA file %q", cfg.CAFile)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
	}
	if path := os.Getenv("SSLKEYLOGFILE"); path != "" {
		if f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err == nil {
			tlsCfg.KeyLogWriter = f
		}
	}
	return tlsCfg, nil
}

// ---- NFStatusSubscribe / NFStatusNotify (TS 29.510 §5.2.2.5-7) ----------

// handleSubscribe handles POST /nnrf-nfm/v1/subscriptions.
// Creates an NF status subscription; NRF will POST NotificationData to
// the given notificationUri when matching NF profiles change.
// Under rel19 the 201 body is the full SubscriptionData and 400s are
// ProblemDetails; rel17 keeps {"subscriptionId"} and text/plain.
// Ref: TS 29.510 §5.2.2.5.2, §6.1.6.2.16
func (s *Server) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	corrID := r.Header.Get("X-Correlation-Id")
	log := s.logger.With("procedure", "NFStatusSubscribe", "correlation_id", corrID,
		"interface", "Nnrf", "direction", "IN",
		"spec_ref", "TS 29.510 §5.2.2.5.2")

	var req struct {
		NotificationURI string `json:"nfStatusNotificationUri"`
		ReqNFType       string `json:"reqNfType,omitempty"`
		ReqNFInstanceID string `json:"reqNfInstanceId,omitempty"`
		// RequesterFeatures is SubscriptionData.requesterFeatures (writeOnly,
		// TS 29.510 §6.1.6.2.16): the consumer's Nnrf_NFManagement features.
		RequesterFeatures string `json:"requesterFeatures,omitempty"`
		// ValidityTime is SubscriptionData.validityTime (DateTime).
		ValidityTime string `json:"validityTime,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, features.MaxRequestBodyBytes)
	cat := s.mgmtCatalog()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.payloadTooLarge(w, r, "NFStatusSubscribe")
			return
		}
		s.badRequest(w, features.CauseInvalidMsgFormat, err.Error(), "request body could not be read", "")
		return
	}
	// Decoder (not Unmarshal): the rel17 text/plain 400 body is the decoder's
	// error text, frozen by golden_nrf_subscribe_malformed_400.txt.
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); err != nil {
		if features.IsTypeErrorOn(err, bodyRequesterFeatures) {
			s.rejectBadFeatures(w, r, "Nnrf", peerNFType(r, ""), cat, "",
				features.CauseInvalidMsgFormat, paramRequesterFeatures, err)
			return
		}
		s.badRequest(w, features.CauseInvalidMsgFormat, err.Error(), "SubscriptionData is not valid JSON", "")
		return
	}
	if req.NotificationURI == "" {
		s.badRequest(w, "MANDATORY_IE_MISSING", "nfStatusNotificationUri required",
			"nfStatusNotificationUri required", "/nfStatusNotificationUri")
		return
	}
	peerNF := peerNFType(r, req.ReqNFType)
	if err := features.Validate(req.RequesterFeatures); err != nil {
		s.rejectBadFeatures(w, r, "Nnrf", peerNF, cat, req.RequesterFeatures,
			features.CauseInvalidMsgFormat, paramRequesterFeatures, err)
		return
	}
	if s.specLiteral() && req.ValidityTime != "" && !validDateTime(req.ValidityTime) {
		s.badRequest(w, features.CauseInvalidMsgFormat, "", "validityTime is not a valid DateTime", "/"+keyValidityTime)
		return
	}
	// Producer side: nrfSupportedFeatures is the NRF's own Nnrf_NFManagement set
	// (TS 29.510 §6.1.6.2.16); per D1 it is absent under rel17 when the request
	// had none. The intersection is kept on the subscription and in the log.
	neg := s.negotiate(cat, req.RequesterFeatures)

	sub := &registry.Subscription{
		NotificationURI: req.NotificationURI,
		ReqNFType:       registry.NFType(req.ReqNFType),
		ReqNFInstanceID: req.ReqNFInstanceID,
		Features:        neg.set,
	}
	var echo map[string]json.RawMessage
	var validity string
	if s.specLiteral() {
		if err := json.Unmarshal(body, &echo); err != nil || echo == nil {
			s.badRequest(w, features.CauseInvalidMsgFormat, "", "SubscriptionData is not a JSON object", "")
			return
		}
		intra, err := intraPLMN(echo[keyReqPlmnList], s.cfg.PLMN.MCC, s.cfg.PLMN.MNC)
		if err != nil {
			s.badRequest(w, features.CauseInvalidMsgFormat, "", "reqPlmnList is not a valid PlmnId array", "/"+keyReqPlmnList)
			return
		}
		sub.InterPLMN = !intra
		sub.SubscriptionID = registry.NewHyphenlessID()
		var vt time.Time
		validity, vt = subscriptionValidity(req.ValidityTime, time.Now())
		sub.ValidityTime = vt
	}
	subID := s.subs.Add(sub)
	s.logOK(r, "Nnrf", peerNF, neg)

	log.Info("NFStatusSubscription created",
		"subscriptionId", subID,
		"notificationUri", req.NotificationURI,
		"reqNFType", req.ReqNFType,
		"direction", "OUT", "result", "OK",
	)

	w.Header().Set("Content-Type", "application/json")
	if s.specLiteral() {
		// SubscriptionData: the request echoed (requesterFeatures and
		// completeProfileSubscription are writeOnly) plus the NRF-assigned
		// subscriptionId, validityTime and nrfSupportedFeatures.
		delete(echo, bodyRequesterFeatures)
		delete(echo, "completeProfileSubscription")
		echo[keySubscriptionID] = mustRaw(subID)
		echo[keyValidityTime] = mustRaw(validity)
		if neg.answer != "" {
			echo[keyNrfSupported] = mustRaw(neg.answer)
		}
		w.Header().Set("Location", s.apiRoot(r)+"/nnrf-nfm/v1/subscriptions/"+subID)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(echo)
		return
	}
	resp := map[string]string{"subscriptionId": subID}
	if neg.answer != "" {
		resp["nrfSupportedFeatures"] = neg.answer
	}
	w.Header().Set("Location", "/nnrf-nfm/v1/subscriptions/"+subID)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// mustRaw marshals a string; a string cannot fail to marshal.
func mustRaw(v string) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// apiRoot is the scheme and authority of this NRF's SBI as the client reached
// it, used for the absolute Location of a created subscription
// (TS 29.510 Table 6.1.3.4.3.1-4).
func (s *Server) apiRoot(r *http.Request) string {
	scheme := "http"
	if s.sbiSrv.TLSConfig != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// handleUnsubscribe handles DELETE /nnrf-nfm/v1/subscriptions/{subscriptionId}.
// Ref: TS 29.510 §5.2.2.7
func (s *Server) handleUnsubscribe(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	s.subs.Delete(subID)
	s.logger.Info("NFStatusSubscription deleted",
		"procedure", "NFStatusUnsubscribe",
		"subscriptionId", subID,
		"spec_ref", "TS 29.510 §5.2.2.7",
	)
	w.WriteHeader(http.StatusNoContent)
}

// notificationBody is the NFStatusNotify body with the profile as raw JSON
// (TS 29.510 §6.1.6.2.17).
type notificationBody struct {
	Event         registry.NFEvent `json:"event"`
	NFInstanceURI string           `json:"nfInstanceUri"`
	NFProfile     json.RawMessage  `json:"nfProfile,omitempty"`
}

// notifySubscribers dispatches an NFStatusNotify to all matching subscribers.
// Fire-and-forget — runs in a goroutine, logs failures. Under rel19 the body
// is built per subscription: nfServiceList iff the subscriber negotiated
// Service-Map (§6.1.6.2.16 NOTE 6), and interPlmnFqdn removed for intra-PLMN
// subscribers that did not negotiate Inter-Plmn-Fqdn (Table 6.1.9-1 bit 3);
// subscriptions past their validityTime are skipped.
// Ref: TS 29.510 §5.2.2.6
func (s *Server) notifySubscribers(event registry.NFEvent, profile *registry.NFProfile) {
	subs := s.subs.Matching(profile.NFType, profile.NFInstanceID)
	if len(subs) == 0 {
		return
	}

	data := registry.NotificationData{
		Event:         event,
		NFInstanceURI: "/nnrf-nfm/v1/nf-instances/" + profile.NFInstanceID,
	}
	if event != registry.NFEventDeregistered {
		data.NFProfile = profile
	}

	var legacyBody []byte
	if !s.specLiteral() {
		var err error
		legacyBody, err = json.Marshal(data)
		if err != nil {
			s.logger.Error("NFStatusNotify: marshal failed", "error", err)
			return
		}
	}

	now := time.Now()
	for _, sub := range subs {
		sub := sub
		body := legacyBody
		shapeLog := []any{}
		if s.specLiteral() {
			if !sub.ValidityTime.IsZero() && !now.Before(sub.ValidityTime) {
				s.logger.Info("NFStatusNotify skipped: subscription expired",
					"procedure", "NFStatusNotify", "interface", "Nnrf", "direction", "OUT",
					"result", "OK", "subscriptionId", sub.SubscriptionID,
					"spec_ref", "TS 29.510 §6.1.6.2.16")
				continue
			}
			nb := notificationBody{Event: data.Event, NFInstanceURI: data.NFInstanceURI}
			if data.NFProfile != nil {
				wantMap := sub.Features.Has(featureNFMServiceMap)
				strip := !sub.InterPLMN && !sub.Features.Has(featureNFMInterPlmnFqdn)
				out, skipped, err := shapedProfile(profile, shapeOpts{serviceMap: wantMap, stripInterPlmnFqdn: strip})
				if skipped > 0 {
					s.logger.Warn("NFStatusNotify: services dropped while shaping",
						"procedure", "NFStatusNotify", "interface", "Nnrf", "direction", "OUT",
						"result", "OK", "subscriptionId", sub.SubscriptionID, "services_dropped", skipped,
						"nfInstanceId", profile.NFInstanceID, "spec_ref", "TS 29.510 §6.1.6.2.16 NOTE 6")
				}
				if err != nil {
					s.logger.Error("NFStatusNotify: shape profile failed",
						"procedure", "NFStatusNotify", "interface", "Nnrf", "direction", "OUT",
						"result", "FAILURE", "subscriptionId", sub.SubscriptionID, "error", err,
						"spec_ref", "TS 29.510 §6.1.6.2.16 NOTE 6")
					metrics.ProcedureTotal.WithLabelValues("NRF", "NFStatusNotify", "FAILURE").Inc()
					continue
				}
				nb.NFProfile = out
				shapeLog = append(shapeLog, "service_map", wantMap, "inter_plmn_fqdn_stripped", strip)
			}
			var err error
			if body, err = json.Marshal(nb); err != nil {
				s.logger.Error("NFStatusNotify: marshal failed", "error", err)
				continue
			}
		}
		// Copy everything the goroutine reads: no shared pointer is touched
		// after the handler returns.
		subID, uri := sub.SubscriptionID, sub.NotificationURI
		nfInstanceID, nfType := profile.NFInstanceID, profile.NFType
		extra := append([]any(nil), shapeLog...)
		go func() {
			req, err := http.NewRequestWithContext(context.Background(),
				http.MethodPost, uri, bytes.NewReader(body))
			if err != nil {
				s.logger.Warn("NFStatusNotify: build request failed",
					"subscriptionId", subID, "error", err)
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := s.httpClient.Do(req)
			if err != nil {
				s.logger.Warn("NFStatusNotify: POST failed",
					"procedure", "NFStatusNotify",
					"interface", "Nnrf", "direction", "OUT", "result", "FAILURE",
					"subscriptionId", subID,
					"notificationUri", uri,
					"event", event,
					"nfInstanceId", nfInstanceID,
					"error", err,
					"spec_ref", "TS 29.510 §5.2.2.6",
				)
				metrics.ProcedureTotal.WithLabelValues("NRF", "NFStatusNotify", "FAILURE").Inc()
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode > 299 {
				s.logger.Warn("NFStatusNotify: subscriber answered non-2xx",
					"procedure", "NFStatusNotify",
					"interface", "Nnrf", "direction", "OUT", "result", "FAILURE",
					"subscriptionId", subID,
					"notificationUri", uri,
					"event", event,
					"nfInstanceId", nfInstanceID,
					"status", resp.StatusCode,
					"spec_ref", "TS 29.510 §5.2.2.6",
				)
				metrics.ProcedureTotal.WithLabelValues("NRF", "NFStatusNotify", "FAILURE").Inc()
				return
			}
			metrics.ProcedureTotal.WithLabelValues("NRF", "NFStatusNotify", "OK").Inc()
			s.logger.Info("NFStatusNotify sent",
				append([]any{
					"procedure", "NFStatusNotify",
					"interface", "Nnrf", "direction", "OUT", "result", "OK",
					"subscriptionId", subID,
					"notificationUri", uri,
					"event", event,
					"nfInstanceId", nfInstanceID,
					"nfType", nfType,
					"spec_ref", "TS 29.510 §5.2.2.6",
				}, extra...)...,
			)
		}()
	}
}

// newH2CClient returns an HTTP/2 cleartext client for sending notifications.
func newH2CClient() *http.Client {
	transport := &http2.Transport{
		AllowHTTP: true,
		DialTLS: func(network, addr string, _ *tls.Config) (net.Conn, error) { //nolint:staticcheck // SA1019: h2c dial without TLS; DialTLSContext is not a drop-in with AllowHTTP
			return net.Dial(network, addr)
		},
	}
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}
