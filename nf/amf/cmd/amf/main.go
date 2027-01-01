// Package main is the entry point of the AMF (Access and Mobility Management Function).
// 3GPP TS 29.518 — AMF Services.
// 3GPP TS 38.413 — NG Application Protocol (NGAP).
// 3GPP TS 24.501 — 5GS Non-Access Stratum (NAS) protocol.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"gopkg.in/yaml.v3"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/mgmt"
	nasmsg "github.com/francurieses/claudia-5gc/nf/amf/internal/nas"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/roaming"
	amfsbi "github.com/francurieses/claudia-5gc/nf/amf/internal/sbi"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/store"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/timercfg"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nrf"
	"github.com/francurieses/claudia-5gc/shared/oauth2"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/observability/tracing"
	"github.com/francurieses/claudia-5gc/shared/sbi"
	"github.com/francurieses/claudia-5gc/shared/sbi/features"
	"github.com/francurieses/claudia-5gc/shared/storewait"

	operatorcfg "github.com/francurieses/claudia-5gc/shared/config"
)

const nfName = "AMF"

// The NAS handler releases SM contexts through this interface; a sender that
// stops satisfying it would silently stop releasing them.
var _ nasmsg.SMContextReleaser = (*NGAPSenderWithSMF)(nil)

// Without it a returning UE would silently keep its pending N2 handover.
var _ nasmsg.N2ReattachNotifier = (*NGAPSenderWithSMF)(nil)

// NGAPSenderWithSMF wraps NGAP server and SMF client to implement the Sender interface
// while providing access to SMF for PDU session handling.
type NGAPSenderWithSMF struct {
	ngap *ngap.Server
	smf  *HTTPSMFClient
	// nrfDisc is optional: when set, SMF is discovered per slice via NRF.
	nrfDisc *HTTPNRFClient
}

// SendDownlinkNASTransport delegates to NGAP server.
func (s *NGAPSenderWithSMF) SendDownlinkNASTransport(ue *amfctx.UEContext, nasPDU []byte) error {
	return s.ngap.SendDownlinkNASTransport(ue, nasPDU)
}

// Without it a CONFIGURATION UPDATE COMMAND silently loses the Allowed NSSAI on N2.
var _ nasmsg.AllowedNSSAISender = (*NGAPSenderWithSMF)(nil)

// SendDownlinkNASTransportWithAllowedNSSAI delegates to NGAP server.
// Ref: TS 38.413 §9.2.5.2
func (s *NGAPSenderWithSMF) SendDownlinkNASTransportWithAllowedNSSAI(ue *amfctx.UEContext, nasPDU []byte,
	allowed []amfctx.SNSSAISubscribed) error {
	return s.ngap.SendDownlinkNASTransportWithAllowedNSSAI(ue, nasPDU, allowed)
}

// NGAPSenderWithSMF is the N2 side of the am-data refresh: without this
// assertion a missing method would silently stop the UE-AMBR update.
var _ nasmsg.SubscriptionN2 = (*NGAPSenderWithSMF)(nil)

// SendUEContextModificationRequest delegates to NGAP server.
func (s *NGAPSenderWithSMF) SendUEContextModificationRequest(ue *amfctx.UEContext) error {
	return s.ngap.SendUEContextModificationRequest(ue)
}

// N2HandoverPending delegates to NGAP server.
func (s *NGAPSenderWithSMF) N2HandoverPending(ue *amfctx.UEContext) bool {
	return s.ngap.N2HandoverPending(ue)
}

// N2ReleasePending delegates to NGAP server.
func (s *NGAPSenderWithSMF) N2ReleasePending(ue *amfctx.UEContext) bool {
	return s.ngap.N2ReleasePending(ue)
}

// N2UEReattached delegates to NGAP server.
func (s *NGAPSenderWithSMF) N2UEReattached(ctx context.Context, ue *amfctx.UEContext) {
	s.ngap.N2UEReattached(ctx, ue)
}

// HasN2Association delegates to NGAP server.
func (s *NGAPSenderWithSMF) HasN2Association(ue *amfctx.UEContext) bool {
	return s.ngap.HasN2Association(ue)
}

// SendInitialContextSetupRequest delegates to NGAP server.
func (s *NGAPSenderWithSMF) SendInitialContextSetupRequest(ue *amfctx.UEContext, nasPDU []byte,
	kgnb [32]byte, cipherAlg, integAlg byte,
	encAlgsBitmap, intAlgsBitmap uint16,
	pduSessions []ngap.PDUSessionSetupItemCxtReq) error {
	return s.ngap.SendInitialContextSetupRequest(ue, nasPDU, kgnb, cipherAlg, integAlg, encAlgsBitmap, intAlgsBitmap, pduSessions)
}

// ActivateSMContext asks the SMF for the PDUSessionResourceSetupRequestTransfer
// of an existing session (upCnxState=ACTIVATING) during Service Request UP
// re-activation. Ref: TS 29.502 §5.2.2.3.2.2
func (s *NGAPSenderWithSMF) ActivateSMContext(ctx context.Context, smContextRef string) ([]byte, error) {
	return s.smf.ActivateSMContext(ctx, smContextRef)
}

// SendPDUSessionResourceSetupRequest delegates to NGAP server.
func (s *NGAPSenderWithSMF) SendPDUSessionResourceSetupRequest(ue *amfctx.UEContext,
	pduSessionID uint8, nasPDU []byte, n2SmInfo []byte) error {
	return s.ngap.SendPDUSessionResourceSetupRequest(ue, pduSessionID, nasPDU, n2SmInfo)
}

// SendPDUSessionResourceReleaseCommand delegates to NGAP server.
func (s *NGAPSenderWithSMF) SendPDUSessionResourceReleaseCommand(ue *amfctx.UEContext, pduSessionID uint8, nasPDU []byte) error {
	return s.ngap.SendPDUSessionResourceReleaseCommand(ue, pduSessionID, nasPDU)
}

// CallSMF calls the SMF CreateSMContext API with the resolved S-NSSAI.
// If an NRF discovery client is configured, the SMF address is resolved per slice;
// otherwise falls back to the statically configured SMF address.
func (s *NGAPSenderWithSMF) CallSMF(ctx context.Context, supi, dnn string,
	pduSessionID uint8, n1SmMsg []byte, snssai amfctx.SNSSAISubscribed) (string, []byte, []byte, features.Set, error) {
	smf := s.smf
	if s.nrfDisc != nil {
		addr, err := s.nrfDisc.DiscoverSMFAddress(ctx, snssai)
		if err == nil && addr != "" {
			smf = s.smf.withAddress(addr)
		}
	}
	return smf.CreateSMContext(ctx, supi, dnn, pduSessionID, n1SmMsg, snssai)
}

// ReleaseSMContext calls Nsmf_PDUSession_ReleaseSMContext. Ref: TS 29.502 §5.2.2.4
func (s *NGAPSenderWithSMF) ReleaseSMContext(ctx context.Context, smContextRef string, data nasmsg.SMContextReleaseData) error {
	return s.smf.ReleaseSMContext(ctx, smContextRef, data)
}

// NotifyANRelease notifies SMF that the UE went CM-IDLE.
func (s *NGAPSenderWithSMF) NotifyANRelease(ctx context.Context, smContextRef string) error {
	return s.smf.NotifyANRelease(ctx, smContextRef)
}

// SendPDUSessionResourceModifyRequest delegates to NGAP server.
func (s *NGAPSenderWithSMF) SendPDUSessionResourceModifyRequest(ue *amfctx.UEContext,
	pduSessionID uint8, nasPDU []byte, n2SmInfo []byte) error {
	return s.ngap.SendPDUSessionResourceModifyRequest(ue, pduSessionID, nasPDU, n2SmInfo)
}

// ModifySMContext calls the SMF ModifySMContext API.
func (s *NGAPSenderWithSMF) ModifySMContext(ctx context.Context, smContextRef string, n1SmMsg []byte, pduSessionID uint8) ([]byte, []byte, error) {
	return s.smf.ModifySMContext(ctx, smContextRef, n1SmMsg, pduSessionID)
}

// ModifyQoSSMContext forwards NW-initiated QoS policy update to the SMF.
func (s *NGAPSenderWithSMF) ModifyQoSSMContext(ctx context.Context, smContextRef string, pduSessionID uint8, fiveQI, ambrDLMbps, ambrULMbps int) ([]byte, []byte, error) {
	return s.smf.ModifyQoSSMContext(ctx, smContextRef, pduSessionID, fiveQI, ambrDLMbps, ambrULMbps)
}

// SendUEContextReleaseCommandForUE triggers AMF-initiated UE context release.
func (s *NGAPSenderWithSMF) SendUEContextReleaseCommandForUE(ue *amfctx.UEContext, causePresent int, causeValue int64) error {
	return s.ngap.SendUEContextReleaseCommandForUE(ue, causePresent, causeValue)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: logging.Level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				a.Value = slog.StringValue(time.Now().UTC().Format(time.RFC3339Nano))
			}
			return a
		},
	}))
	logger = logger.With("nf", nfName)
	slog.SetDefault(logger)

	cfg, err := loadConfig(cfgPath())
	if err != nil {
		logger.Error("loading config", "error", err)
		os.Exit(1)
	}
	logger = logger.With("nf_instance_id", cfg.NFInstanceID)
	slog.SetDefault(logger)

	// ---- Release profile (REL19-2.1/2.7) ----------------------------------
	// Gates the wire behaviour of supportedFeatures negotiation: rel17 (the
	// default, also when the release: block is absent) is byte-identical to
	// the pre-negotiation baseline. Ref: TS 29.500 §6.6.2.
	relProfile, err := capability.NewProfile(cfg.Release, nil)
	if err != nil {
		logger.Error("loading release profile", "error", err)
		os.Exit(1)
	}
	capability.SetDefault(relProfile)
	logger.Info("release profile loaded", "release_profile", relProfile.Name())

	// ---- Tracing (OTel → Jaeger) ------------------------------------------
	otlpEndpoint := getEnvDefault("OTEL_EXPORTER_OTLP_ENDPOINT", "http://jaeger:4318")
	tracingCtx := context.Background()
	tp, err := tracing.Init(tracingCtx, nfName, otlpEndpoint)
	if err != nil {
		logger.Warn("tracing init failed, running without traces", "error", err)
	} else {
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := tp.Shutdown(shutCtx); err != nil {
				logger.Warn("tracer shutdown error", "error", err)
			}
		}()
		logger.Info("OTel tracer initialised", "endpoint", otlpEndpoint)
	}

	// ---- Metrics server (Prometheus) --------------------------------------
	metricsAddr := getEnvDefault("METRICS_ADDRESS", cfg.Metrics.Address)
	if metricsAddr == "" {
		metricsAddr = "0.0.0.0:9101"
	}
	metricsSrv := metrics.MetricsServerWithAdmin(metricsAddr, logging.NewLevelAdmin(logging.Level, logger))
	go func() {
		logger.Info("metrics server listening", "addr", metricsAddr)
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server", "error", err)
		}
	}()

	// ---- Build NF clients -------------------------------------------------
	// Use mTLS client when cert/key are configured; fall back to TLS-only.
	var httpClient *http.Client
	if cfg.SBI.TLSCert != "" && cfg.SBI.TLSKey != "" && cfg.SBI.TLSCa != "" {
		httpClient, err = sbi.NewMTLSClient(cfg.SBI.TLSCa, cfg.SBI.TLSCert, cfg.SBI.TLSKey)
	} else {
		httpClient, err = sbi.NewHTTP2Client(cfg.SBI.TLSCa)
	}
	if err != nil {
		logger.Error("building http2 client", "error", err)
		os.Exit(1)
	}
	httpClient.Transport = otelhttp.NewTransport(httpClient.Transport)
	// ES3XX: follow 307/308 (same method/body/headers) for every SBI request
	// and never 301/302/303. Installed before the OAuth2 wrap, which copies
	// CheckRedirect. Ref: TS 29.500 §6.10.9.1, TS 29.502 §6.1.8 feature 8.
	sbi.ApplyRedirectPolicy(httpClient, logger, sbi.WithNF("AMF"))

	// Wrap client with OAuth2 Bearer transport when NRF and secret are configured.
	sbiClient := httpClient
	var nrfBase string
	if cfg.Peers.NRFAddress != "" {
		nrfBase = "https://" + cfg.Peers.NRFAddress
		tokenURL := nrfBase + "/oauth2/v1/token"
		tokenCache := oauth2.NewTokenCache(httpClient, tokenURL, cfg.NFInstanceID, "namf-comm")
		sbiClient = oauth2.NewBearerClient(httpClient, tokenCache)
		logger.Info("OAuth2 Bearer transport enabled",
			"token_url", tokenURL,
			"spec_ref", "TS 33.501 §13.4.1",
		)
	}

	// Roaming over N32 (ROAM-001): nil router = feature off, local peers only.
	// Partners come from ROAMING_PARTNERS_FILE (SEPP-005); a bad file is fatal.
	roamingCfg, err := roaming.ResolveConfig(cfg.Roaming, logger)
	if err == nil {
		cfg.Roaming = roamingCfg
		_, err = roaming.New(cfg.Roaming, cfg.PLMN.MCC, cfg.PLMN.MNC)
	}
	if err != nil {
		logger.Error("AMF: invalid roaming config", "cause", "config_invalid", "error", err)
		os.Exit(1)
	}
	roamingRouter, _ := roaming.New(cfg.Roaming, cfg.PLMN.MCC, cfg.PLMN.MNC)
	if roamingRouter.Enabled() {
		logger.Info("roaming over N32 enabled",
			"sepp_address", cfg.Roaming.SEPPAddress, "home_plmns", len(cfg.Roaming.HomePLMNs),
			"spec_ref", "TS 23.502 §4.2.2.2.2; TS 29.500 §6.1.4.3")
	}

	ausfClient := &HTTPAUSFClient{
		address: cfg.Peers.AUSFAddress,
		client:  sbiClient,
		profile: relProfile,
		logger:  logger,
	}
	udmClient := &HTTPUDMClient{
		address: cfg.Peers.UDMAddress,
		client:  sbiClient,
		profile: relProfile,
		logger:  logger,
	}
	udmClient.router = roamingRouter
	udmClient.SetSelf(cfg.NFInstanceID, ownAPIRoot(cfg.SBI.APIRoot, cfg.SBI.Address),
		cfg.PLMN.MCC, cfg.PLMN.MNC, cfg.AMFRegionID, cfg.AMFSetID, cfg.AMFID)
	smfClient := &HTTPSMFClient{
		address: cfg.Peers.SMFAddress,
		client:  sbiClient,
		profile: relProfile,
		logger:  logger,
	}
	// No SBI listener = no callback to offer (TS 29.502 §6.1.5.2).
	statusAPIRoot := ""
	if cfg.SBI.Address != "" {
		statusAPIRoot = ownAPIRoot(cfg.SBI.APIRoot, cfg.SBI.Address)
	}
	smfClient.SetSelf(statusAPIRoot, cfg.PLMN.MCC, cfg.PLMN.MNC, cfg.AMFRegionID, cfg.AMFSetID, cfg.AMFID)

	// ---- Persistent store (PostgreSQL) + cache (Redis) --------------------
	// Wait for both at startup and exit if one stays down (OPS-002); a
	// SIGTERM during the wait ends the process cleanly.
	storePolicy, err := storewait.PolicyFromEnv()
	if err != nil {
		logger.Error("AMF: invalid store config", "error", err)
		os.Exit(1)
	}
	waitCtx, stopWait := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	var ueStore store.Store
	var ueCache store.Cache
	if dsn := getEnvDefault("DATABASE_URL", cfg.DatabaseURL); dsn != "" {
		opts := storewait.Options{Store: "postgres", Interface: "Postgres", Policy: storePolicy, Logger: logger}
		pg, err := storewait.Open(waitCtx, opts, func(ctx context.Context) (*store.Postgres, error) {
			return store.NewPostgres(ctx, dsn)
		})
		if err != nil {
			if fallback, code := storewait.Decide(waitCtx, opts, err); !fallback {
				os.Exit(code)
			}
			logger.Warn("AMF PostgreSQL unavailable — running in-memory only",
				"error", err, "dsn_hint", "set DATABASE_URL")
		} else {
			ueStore = pg
			defer pg.Close()
			logger.Info("AMF PostgreSQL store connected")
		}
	}
	if redisAddr := getEnvDefault("REDIS_URL", cfg.RedisURL); redisAddr != "" {
		opts := storewait.Options{Store: "redis", Interface: "Redis", Policy: storePolicy, Logger: logger}
		rc, err := storewait.Open(waitCtx, opts, func(ctx context.Context) (*store.RedisCache, error) {
			return store.NewRedisCache(ctx, redisAddr)
		})
		if err != nil {
			if fallback, code := storewait.Decide(waitCtx, opts, err); !fallback {
				os.Exit(code)
			}
			logger.Warn("AMF Redis unavailable — using local TMSI counter",
				"error", err, "addr", redisAddr)
		} else {
			ueCache = rc
			defer rc.Close()
			logger.Info("AMF Redis cache connected", "addr", redisAddr)
		}
	}
	stopWait()

	// ---- AMF context manager ----------------------------------------------
	amfID := amfctx.AMFIdentity{
		MCC:         cfg.PLMN.MCC,
		MNC:         cfg.PLMN.MNC,
		AMFRegionID: cfg.AMFRegionID,
		AMFSetID:    cfg.AMFSetID,
		AMFID:       cfg.AMFID,
	}
	mgr := amfctx.NewManager(amfID, ueStore, ueCache, logger)
	// LoadFromStore purges the previous run's UE contexts; give it a way to release
	// their SM contexts at the SMF first, or every restart orphans an SMF session,
	// a UPF PFCP session and a UE IP per PDU session. Bounded per call: the SMF may
	// still be booting and startup must not block on it.
	// Ref: TS 23.007 §16, TS 29.502 §5.2.2.4.
	mgr.SetSMContextReleaser(func(ctx context.Context, smContextRef string) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return releaseSMContextNoCause(ctx, smfClient, logger, smContextRef)
	})
	if err := mgr.LoadFromStore(context.Background()); err != nil {
		logger.Warn("AMF: LoadFromStore failed — starting with empty context", "error", err)
	}

	// ---- NRF discovery client (optional) -----------------------------------
	var nrfDiscClient *HTTPNRFClient
	if nrfBase != "" {
		// host:port, not nrfBase: the client prepends "https://" itself, and a
		// base URL here made the request host "https" (8 s DNS stall per call).
		nrfDiscClient = NewHTTPNRFClient(cfg.Peers.NRFAddress, sbiClient).WithFeatures(relProfile, logger)
	}

	// ---- Registration handler (procedures) --------------------------------
	regHandler := procedures.NewRegistrationHandler(
		mgr, ausfClient, udmClient, nrfDiscClient,
		cfg.NFInstanceID, cfg.PLMN.MCC, cfg.PLMN.MNC, logger,
	)
	regHandler.WithRoaming(roamingRouter)
	mgr.SetRoamingRouter(roamingRouter)
	if cfg.Peers.NSSFAddress != "" {
		regHandler.WithNSSF(&HTTPNSSFClient{
			address: cfg.Peers.NSSFAddress,
			client:  sbiClient,
		})
		logger.Info("NSSF slice selection enabled",
			"nssf_addr", cfg.Peers.NSSFAddress,
			"spec_ref", "TS 23.502 §4.2.9",
		)
	}
	// PCF client (N15 — Npcf_UEPolicyControl) — optional, non-fatal if absent.
	// Delivers URSP rules to UEs at registration and via on-demand push.
	// URSP delivery can be turned off with URSP_ENABLED=false (or config
	// features.ursp_enabled: false) to run the core without URSP — the AMF then
	// makes no N15 call and sends no UE policy container.
	// Ref: TS 29.525 §4.2.2.1
	urspEnabled := urspEnabledFromEnv(cfg.Features.URSPEnabled)
	var pcfClient *HTTPPCFClient
	if cfg.Peers.PCFAddress != "" && urspEnabled {
		pcfClient = &HTTPPCFClient{
			address: cfg.Peers.PCFAddress,
			client:  sbiClient,
		}
		pcfClient.SetSelf(cfg.NFInstanceID, statusAPIRoot,
			cfg.PLMN.MCC, cfg.PLMN.MNC, cfg.AMFRegionID, cfg.AMFSetID, cfg.AMFID)
		regHandler.WithPCF(pcfClient)
		logger.Info("PCF N15 UE policy delivery enabled",
			"pcf_addr", cfg.Peers.PCFAddress,
			"ursp_enabled", true,
			"spec_ref", "TS 29.525 §4.2.2.1",
		)
	} else {
		logger.Warn("URSP delivery disabled — AMF will not request or deliver UE policies",
			"ursp_enabled", false,
			"reason", urspDisabledReason(cfg.Peers.PCFAddress, urspEnabled),
		)
	}

	// AM Policy Association (Npcf_AMPolicyControl, TS 29.507 §4.2.2).
	// Created at UE registration (step 14c); non-fatal if PCF unavailable.
	if cfg.Peers.PCFAddress != "" {
		amPolicyClient := &HTTPAMPolicyClient{
			address: cfg.Peers.PCFAddress,
			client:  sbiClient,
		}
		regHandler.WithAMPolicy(amPolicyClient)
		logger.Info("PCF AM policy association enabled",
			"pcf_addr", cfg.Peers.PCFAddress,
			"spec_ref", "TS 29.507 §4.2.2",
		)
	}

	// NSSAA (Network Slice-Specific Authentication and Authorization, TS 23.502 §4.2.9).
	// Slices flagged subjectToNssaa in the subscription are EAP-authenticated with the
	// AAA-S, relayed through the AUSF, before being added to the Allowed NSSAI. Enabled
	// whenever the AUSF peer is configured (the AUSF fronts the simulated AAA-S).
	if cfg.Peers.AUSFAddress != "" {
		regHandler.WithNSSAA(&HTTPNSSAAClient{
			address: cfg.Peers.AUSFAddress,
			client:  sbiClient,
			profile: relProfile,
		})
		regHandler.WithNSSAASpecLiteral(features.SpecLiteral(relProfile))
		logger.Info("NSSAA slice authentication enabled",
			"ausf_addr", cfg.Peers.AUSFAddress,
			"spec_ref", "TS 23.502 §4.2.9",
		)
	}

	// Operator default RFSP index included in every NGAP InitialContextSetupRequest.
	// PCF AM policy overrides this per-subscriber when available.
	// Configure via operator.default_rfsp in nf/amf/config/dev.yaml (default 1).
	// Ref: TS 38.413 §9.3.1.27, TS 23.501 §5.3.4.2
	defaultRFSP := cfg.Operator.DefaultRFSP
	if defaultRFSP == 0 {
		defaultRFSP = 1 // always send RFSP=1 unless explicitly disabled (set to -1 in config)
	}
	if defaultRFSP > 0 {
		regHandler.WithDefaultRFSP(defaultRFSP)
		logger.Info("operator default RFSP configured",
			"rfsp", defaultRFSP,
			"spec_ref", "TS 38.413 §9.3.1.27",
		)
	}

	// T3512 Periodic Registration Timer sent to UE in Registration Accept.
	// Configure via timers.t3512_secs in nf/amf/config/dev.yaml.
	// Ref: TS 24.501 §8.2.7.1 (IEI 0x5E), §10.2
	// Runtime store shared with the NGAP server and the O&M timer API: values are
	// read at use time, so PUT /amf/v1/config/timers takes effect without restart.
	timerStore := timercfg.New(timercfg.Values{
		T3512Secs:          cfg.Timers.T3512Secs,
		GuardSecs:          cfg.Timers.MobileReachableGuardSecs,
		ImplicitDetachSecs: cfg.Timers.ImplicitDetachSecs,
		T3550Secs:          cfg.Timers.T3550Secs,
		T3560Secs:          cfg.Timers.T3560Secs,
		T3570Secs:          cfg.Timers.T3570Secs,
		T3555Secs:          cfg.Timers.T3555Secs,
	})
	regHandler.WithTimerStore(timerStore)
	regHandler.WithAMDataSpecLiteral(features.SpecLiteral(relProfile))
	// Registration area (TAI list, IEI 0x54) sent in every Registration Accept.
	// Ref: TS 24.501 §9.11.3.9
	regHandler.WithServedTACs(cfg.ServedTACs)
	logger.Info("AMF served TACs configured",
		"served_tacs", cfg.ServedTACs,
		"spec_ref", "TS 24.501 §9.11.3.9",
	)
	// 5GS network feature support (IEI 0x21): IMS VoPS-3GPP-access bit.
	// Default true unless operator.ims_vops_supported: false in config YAML.
	// Ref: TS 24.501 §9.11.3.5, §8.2.7.1
	imsVoPS := true
	if cfg.Operator.IMSVoPSSupported != nil {
		imsVoPS = *cfg.Operator.IMSVoPSSupported
	}
	regHandler.WithIMSVoPS3GPP(imsVoPS)
	regHandler.WithNetworkFeatureSupportBits(cfg.Operator.NetworkFeatureSupport.Bits())
	logger.Info("IMS VoPS-3GPP-access bit configured",
		"ims_vops_3gpp", imsVoPS,
		"spec_ref", "TS 24.501 §9.11.3.5, §8.2.7.1 (IEI 0x21)",
	)
	if cfg.Security.NullCiphering {
		regHandler.WithNullSecurity(true)
		logger.Warn("NAS null ciphering active: NEA0 (no encryption) + best-available NIA — plain-text NAS — DEBUG ONLY",
			"spec_ref", "TS 33.501 §6.7.2",
		)
	}
	logger.Info("AMF timers configured",
		"t3512_secs", cfg.Timers.T3512Secs,
		"mobile_reachable_secs", cfg.Timers.T3512Secs+cfg.Timers.MobileReachableGuardSecs,
		"implicit_detach_secs", cfg.Timers.ImplicitDetachSecs,
		"pending_removal_watchdog_secs", cfg.Timers.PendingRemovalWatchdogSecs,
		"spec_ref", "TS 23.501 §5.3.2, TS 24.501 §10.2",
	)

	// ---- NGAP server -------------------------------------------------------
	var amfSNSSAIs []amfctx.SNSSAISubscribed
	for _, s := range cfg.SNSSAIs {
		amfSNSSAIs = append(amfSNSSAIs, amfctx.SNSSAISubscribed{SST: s.SST, SD: s.SD})
	}
	ngapSrv := ngap.NewServer(cfg.NGAP.Address, mgr, nil, ngap.AMFConfig{
		Name:     "5GC-AMF",
		MCC:      cfg.PLMN.MCC,
		MNC:      cfg.PLMN.MNC,
		RegionID: cfg.AMFRegionID,
		SetID:    cfg.AMFSetID,
		AMFID:    cfg.AMFID,
		SNSSAIs:  amfSNSSAIs,
		// Served set checked at NG Setup (TS 38.413 §8.7.1.3).
		ServedTACs: cfg.ServedTACs,
	}, logger)
	// Per-gNB release override (already validated in loadConfig).
	rp, err := ngap.NewRANProfiles(cfg.NGAP.RANProfiles)
	if err != nil {
		logger.Error("invalid ngap.ran_profiles", "error", err)
		os.Exit(1)
	}
	ngapSrv.WithRANProfiles(rp)
	// Configure UE lifecycle timer durations.
	// Ref: TS 24.501 §5.3.7, TS 23.501 §5.4.1.1 (Mobile Reachable, Implicit Detach), TS 38.413 §8.3.3
	ngapSrv.WithTimerConfig(ngap.TimerConfig{
		MobileReachable: time.Duration(cfg.Timers.T3512Secs+cfg.Timers.MobileReachableGuardSecs) * time.Second,
		ImplicitDetach:  time.Duration(cfg.Timers.ImplicitDetachSecs) * time.Second,
		PendingRemoval:  time.Duration(cfg.Timers.PendingRemovalWatchdogSecs) * time.Second,
	})
	ngapSrv.WithTimerStore(timerStore)

	// ---- NAS handler -------------------------------------------------------
	// Create wrapper that implements Sender interface with SMF capability
	sender := &NGAPSenderWithSMF{
		ngap:    ngapSrv,
		smf:     smfClient,
		nrfDisc: nrfDiscClient,
	}
	regHandler.WithCipheringOrder(cfg.NASSecurity.cipheringOrderIDs)
	logger.Info("NAS ciphering order configured", "nf", "AMF", "procedure", "NASSecurity",
		"ciphering_order", procedures.CipheringOrderNames(cfg.NASSecurity.cipheringOrderIDs),
		"spec_ref", "TS 33.501 §6.7.1.1")
	if w := procedures.CipheringOrderWarning(cfg.NASSecurity.cipheringOrderIDs); w != "" {
		logger.Warn(w, "nf", "AMF", "procedure", "NASSecurity",
			"ciphering_order", procedures.CipheringOrderNames(cfg.NASSecurity.cipheringOrderIDs),
			"spec_ref", "TS 33.501 §6.7.1.1")
	}
	regHandler.WithIntegrityOrder(cfg.NASSecurity.integrityOrderIDs)
	logger.Info("NAS integrity order configured", "nf", "AMF", "procedure", "NASSecurity",
		"integrity_order", procedures.IntegrityOrderNames(cfg.NASSecurity.integrityOrderIDs),
		"spec_ref", "TS 33.501 §6.7.1.1")
	nasHandler := nasmsg.NewHandler(sender, regHandler, logger)
	nasHandler.WithIntegrityEnforcement(nasmsg.IntegrityEnforcement(cfg.NASSecurity.IntegrityEnforcement))

	// Operator name shown on the handset. Delivered in a Configuration Update
	// Command after Registration Complete. Ref: TS 24.501 §8.2.19
	netFullName, netShortName := networkNamesFromEnv(
		cfg.Operator.NetworkFullName, cfg.Operator.NetworkShortName)
	if netFullName != "" || netShortName != "" {
		nasHandler.WithNetworkName(netFullName, netShortName)
		logger.Info("network name delivery enabled",
			"full_name", netFullName, "short_name", netShortName,
			"spec_ref", "TS 24.501 §8.2.19")
	}

	// SMS over NAS: forward UL NAS Transport SMS containers (PCT=0x02) to the SMSF
	// via Nsmsf_SMService_UplinkSMS. Enabled when the SMSF peer is configured.
	// Ref: TS 23.502 §4.13.3, TS 29.540 §5.2.4
	if cfg.Peers.SMSFAddress != "" {
		nasHandler.WithSMSFClient(&HTTPSMSFClient{
			address: cfg.Peers.SMSFAddress,
			client:  sbiClient,
			profile: relProfile,
		})
		logger.Info("SMS over NAS enabled — UL NAS Transport SMS routed to SMSF",
			"smsf_addr", cfg.Peers.SMSFAddress,
			"spec_ref", "TS 29.540 §5.2.4",
		)
	} else {
		logger.Warn("SMSF peer not configured — UL NAS Transport SMS will be dropped (fail-open)",
			"spec_ref", "TS 29.540 §5.2.4",
		)
	}

	overloadCtl, err := newOverloadControl(cfg, logger)
	if err != nil {
		logger.Error("invalid overload_control", "error", err)
		os.Exit(1)
	}
	ngapSrv.WithOverloadControl(overloadCtl)
	nasHandler.WithOverloadControl(overloadCtl)

	// Wire NAS handler back into NGAP server (circular dep resolved via interface)
	ngapSrv.SetNASHandler(nasHandler)
	// Panic containment on the per-UE serial queue releases the affected UE.
	mgr.SetPanicReleaser(nasHandler.ReleaseAfterPanic)

	// sbiSrv is forward-declared here so the onUEReachable closure below can
	// reference it without a circular init dependency. It is assigned later in
	// the cfg.SBI.Address block. By the time any Service Request arrives (which
	// fires onUEReachable), ngapSrv.Start() has been called, guaranteeing that
	// sbiSrv is already assigned. Ref: TS 23.273 §7.2 steps E2–E7.
	var sbiSrv *amfsbi.Server

	// A UE entering CM-CONNECTED (registration complete, service request,
	// registration update) is reachable: cancel the Mobile Reachable / Implicit
	// Detach watchdogs. The NGAP layer re-arms them on AN Release (CM-IDLE).
	// Also wake any pending paging-then-locate waiter in the SBI server.
	// Ref: TS 23.501 §5.3.2, TS 24.501 §5.3.7, TS 23.273 §7.2 steps E2–E7.
	nasHandler.SetPager(ngapSrv) // CM-IDLE #39 release pages the UE (TS 23.502 §4.3.4.2 step 4)
	nasHandler.SetUEReachableHandler(func(ue *amfctx.UEContext) {
		ngapSrv.StopUETimers(ue)
		// Unblock any Namf_Location paging-then-locate waiter for this UE.
		if s := sbiSrv; s != nil {
			s.NotifyUEReachable(ue.AMFUENGAPId)
		}
		// If the UE was paged for mobile-terminated data, the Service Request that
		// brought it back to CM-CONNECTED re-activates the user plane: clear the flag.
		// Ref: TS 23.502 §4.2.3.3
		ue.Lock()
		paged := ue.PendingN1N2
		ue.PendingN1N2 = false
		supi := ue.SUPI
		ue.Unlock()
		if paged {
			logger.Info("paged UE returned via Service Request — user plane re-activated",
				"procedure", "NetworkTriggeredServiceRequest",
				"supi", supi,
				"result", "OK",
				"spec_ref", "TS 23.502 §4.2.3.3",
			)
		}
	})

	// When gNB confirms PDU session resources, forward the N2SM response transfer
	// to SMF so it can update PFCP with the DL TEID from the gNB.
	// Ref: TS 23.502 §4.3.2.2.1 step 9
	ngapSrv.SetPDUSessionResponseHandler(func(ctx context.Context, smContextRef string, n2SmTransfer []byte) {
		if err := smfClient.UpdateSMContext(ctx, smContextRef, n2SmTransfer); err != nil {
			logger.Error("SMF UpdateSMContext failed",
				"smContextRef", smContextRef, "error", err)
		}
	})

	// When the gNB reports a PDU session in FailedToSetupListSURes, release the
	// SM context at the SMF so the UE IP and PFCP session are freed.
	// Ref: TS 38.413 §8.4.1, TS 23.502 §4.3.2.2.1 step 16
	ngapSrv.SetPDUSessionSetupFailureHandler(func(ctx context.Context, smContextRef string) {
		if err := releaseSMContextNoCause(ctx, smfClient, logger, smContextRef); err != nil {
			logger.Error("SMF DeleteSMContext failed for gNB-rejected PDU session",
				"smContextRef", smContextRef, "error", err)
		}
	})

	// An initial registration rolled back after an ICS failure releases the UDM
	// registration and PCF associations before the context is removed (AMF-034).
	// Ref: TS 23.502 §4.2.2.3.2 step 3
	ngapSrv.SetRegistrationAbortHandler(regHandler.ReleaseUERegistration)

	// PDU Session Resource Setup Unsuccessful Transfers from an ICS Response /
	// Failure go to the SMF as PDU_RES_SETUP_FAIL; the SMF decides (AMF-034).
	// Ref: TS 38.413 §8.3.1.3, TS 23.502 §4.2.3.2 steps 12-15
	ngapSrv.SetPDUSessionSetupFailRelayHandler(smfClient.UpdatePDUSessionSetupFail)

	// When UE Context Release Complete is received (UE → CM-IDLE), notify the SMF
	// for each PDU session so it can deactivate the UPF DL forwarding path.
	// Ref: TS 23.502 §4.2.6, TS 29.502 §5.2.2.3.2
	ngapSrv.SetANReleaseHandler(func(ctx context.Context, ue *amfctx.UEContext) {
		ue.Lock()
		sessions := make(map[uint8]*amfctx.PDUSession, len(ue.PDUSessions))
		for k, v := range ue.PDUSessions {
			sessions[k] = v
		}
		ue.Unlock()

		for _, sess := range sessions {
			if sess.SMFInstanceID == "" {
				continue
			}
			if err := smfClient.NotifyANRelease(ctx, sess.SMFInstanceID); err != nil {
				logger.Error("SMF NotifyANRelease failed",
					"smContextRef", sess.SMFInstanceID,
					"supi", ue.SUPI,
					"error", err,
				)
			}
		}
	})

	// When the SCTP association with a gNB drops abruptly (e.g., container stop),
	// release all PDU sessions at SMF and remove UE contexts for every UE that was
	// CM-CONNECTED on that gNB at the time of the disconnect.
	// Ref: TS 23.502 §4.2.6 (implicit detach on RAN failure)
	ngapSrv.SetGNBDisconnectHandler(func(ctx context.Context, ue *amfctx.UEContext) {
		ue.Lock()
		sessions := make(map[uint8]*amfctx.PDUSession, len(ue.PDUSessions))
		for k, v := range ue.PDUSessions {
			sessions[k] = v
		}
		supi := ue.SUPI
		ue.Unlock()

		for _, sess := range sessions {
			if sess.SMFInstanceID == "" {
				continue
			}
			if err := releaseSMContextNoCause(ctx, smfClient, logger, sess.SMFInstanceID); err != nil {
				logger.Warn("SMF DeleteSMContext failed on gNB disconnect",
					"smContextRef", sess.SMFInstanceID,
					"supi", supi,
					"error", err,
				)
			} else {
				logger.Info("PDU session released on gNB disconnect",
					"procedure", "GNBDisconnect",
					"smContextRef", sess.SMFInstanceID,
					"supi", supi,
					"spec_ref", "TS 23.502 §4.2.6",
				)
			}
		}

		if supi != "" {
			ctx := roaming.WithRoute(ctx, ue.HomeRoute()) // home UDM of a roaming UE
			if ue.HomeRoute() != nil {
				ctx = roaming.WithRoamingRequired(ctx)
			}
			if id := ue.TakeSDMSubscriptionID(); id != "" {
				if err := udmClient.UnsubscribeSDM(ctx, supi, id); err != nil {
					logger.Warn("UDM SDM unsubscribe failed", "supi", supi, "error", err,
						"spec_ref", "TS 29.503 §5.2.2.4")
				}
			}
			if err := udmClient.DeregisterUECM(ctx, supi); err != nil {
				logger.Warn("UDM UECM deregistration failed on gNB disconnect",
					"supi", supi, "error", err)
			}
		}

		mgr.Remove(ctx, ue)
		logger.Info("UE context removed on gNB disconnect",
			"procedure", "GNBDisconnect",
			"supi", supi,
			"spec_ref", "TS 23.502 §4.2.6",
		)
	})

	// When the Implicit Detach Timer fires (UE has been unreachable since Mobile
	// Reachable Timer expired), release all PDU sessions, deregister from UDM,
	// and remove the UE context. Same cleanup path as gNB disconnect.
	// Ref: TS 23.501 §5.3.2
	var removeUEContext func(ctx context.Context, ue *amfctx.UEContext, releaseSM, deregUECM bool)
	localDetach := func(ctx context.Context, ue *amfctx.UEContext) {
		removeUEContext(ctx, ue, true, true)
	}
	removeUEContext = func(ctx context.Context, ue *amfctx.UEContext, releaseSM, deregUECM bool) {
		ue.Lock()
		sessions := make(map[uint8]*amfctx.PDUSession, len(ue.PDUSessions))
		for k, v := range ue.PDUSessions {
			sessions[k] = v
		}
		supi := ue.SUPI
		ue.Unlock()

		for _, sess := range sessions {
			if !releaseSM || sess.SMFInstanceID == "" {
				continue
			}
			if err := releaseSMContextNoCause(ctx, smfClient, logger, sess.SMFInstanceID); err != nil {
				logger.Warn("SMF DeleteSMContext failed on implicit detach",
					"smContextRef", sess.SMFInstanceID,
					"supi", supi,
					"error", err,
				)
			} else {
				logger.Info("PDU session released on implicit detach",
					"procedure", "ImplicitDetach",
					"smContextRef", sess.SMFInstanceID,
					"supi", supi,
					"spec_ref", "TS 23.501 §5.3.2",
				)
			}
		}

		if supi != "" {
			ctx := roaming.WithRoute(ctx, ue.HomeRoute()) // home UDM of a roaming UE
			if ue.HomeRoute() != nil {
				ctx = roaming.WithRoamingRequired(ctx)
			}
			if id := ue.TakeSDMSubscriptionID(); id != "" {
				if err := udmClient.UnsubscribeSDM(ctx, supi, id); err != nil {
					logger.Warn("UDM SDM unsubscribe failed", "supi", supi, "error", err,
						"spec_ref", "TS 29.503 §5.2.2.4")
				}
			}
			if deregUECM {
				if err := udmClient.DeregisterUECM(ctx, supi); err != nil {
					logger.Warn("UDM UECM deregistration failed on implicit detach",
						"supi", supi, "error", err)
				}
			}
		}

		mgr.Remove(ctx, ue)
		logger.Info("UE context removed — implicit detach complete",
			"procedure", "ImplicitDetach",
			"supi", supi,
			"result", "OK",
			"spec_ref", "TS 23.501 §5.3.2",
		)
	}
	ngapSrv.SetImplicitDetachHandler(localDetach)

	// Handover SMF leg (AMF-012): the AMF waits for each Nsmf_PDUSession_UpdateSMContext
	// answer and relays the SMF N2 SM information (wiring only — logic in internal/ngap).
	// Xn: PATH_SWITCH_REQ per switched PSI, PATH_SWITCH_SETUP_FAIL per failed-to-setup PSI,
	// upCnxState=DEACTIVATED for PSIs in neither list. N2: PREPARING (HANDOVER_REQUIRED ->
	// PDU_RES_SETUP_REQ) at HANDOVER REQUIRED; HANDOVER_REQ_ACK -> HANDOVER_CMD and
	// HANDOVER_RES_ALLOC_FAIL at HANDOVER REQUEST ACKNOWLEDGE; hoState COMPLETED after
	// HANDOVER NOTIFY; hoState CANCELLED when the handover is aborted.
	// Ref: TS 23.502 §4.9.1.2.2 steps 2-7, §4.9.1.3.2 steps 3-12, §4.9.1.3.3
	ngapSrv.SetPathSwitchHandler(smfClient.UpdatePathSwitch)
	ngapSrv.SetPathSwitchSetupFailHandler(smfClient.UpdatePathSwitchSetupFail)
	ngapSrv.SetUPDeactivateHandler(smfClient.NotifyANRelease)
	ngapSrv.SetHandoverRequiredHandler(smfClient.PrepareHandoverRequired)
	ngapSrv.SetHandoverRequestAckHandler(smfClient.PrepareHandover)
	ngapSrv.SetHandoverResAllocFailHandler(smfClient.HandoverResourceAllocationFailed)
	ngapSrv.SetHandoverCompleteHandler(smfClient.CompleteHandover)
	ngapSrv.SetHandoverCancelHandler(smfClient.CancelHandover)

	// ---- Start servers -----------------------------------------------------
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// ---- NRF registration + heartbeat ------------------------------------
	if nrfBase != "" {
		nrfClient := nrf.New(nrfBase, httpClient, logger)
		profile := amfsbi.BuildNFProfile(cfg.NFInstanceID, relProfile, amfsbi.NamfCommunicationCatalog())
		// Advertise the sbi.api_root address so consumers can reach namf-comm.
		if err := amfsbi.ApplyAPIRootIdentity(profile, cfg.SBI.APIRoot, cfg.PLMN.MCC, cfg.PLMN.MNC); err != nil {
			logger.Error("invalid sbi.api_root: registering without an address",
				"api_root", cfg.SBI.APIRoot, "error", err,
				"spec_ref", "TS 29.510 §6.1.6.2.2",
			)
		}
		if err := nrfClient.RegisterAndStartHeartbeat(ctx, profile, 45*time.Second); err != nil {
			logger.Warn("NRF registration failed (continuing without NRF)",
				"nrf_addr", nrfBase, "error", err,
				"spec_ref", "TS 29.510 §5.2.2.2.2",
			)
		}
	}

	// ---- Inbound SBI server (namf-comm — UEContextTransfer) ----------------
	// First AMF inbound SBI server. Serves Namf_Communication_UEContextTransfer
	// so a new AMF can retrieve the UE MM/security context + PDU sessions during
	// Registration with AMF change. Ref: TS 29.518 §5.3.2, TS 23.502 §4.2.2.2.3.
	if cfg.SBI.Address != "" {
		var err error
		sbiSrv, err = amfsbi.New(amfsbi.Config{
			Address:  cfg.SBI.Address,
			CertFile: cfg.SBI.TLSCert,
			KeyFile:  cfg.SBI.TLSKey,
			CAFile:   cfg.SBI.TLSCa,
		}, mgr, logger)
		if err != nil {
			logger.Error("building AMF inbound SBI server", "error", err)
			os.Exit(1)
		}
		// Wire NGAP paging trigger for N1N2MessageTransfer (CN paging of CM-IDLE UEs).
		// Ref: TS 23.502 §4.2.3.3 step 4b, TS 38.413 §8.5.1 / §9.2.4.1.
		sbiSrv.SetPager(ngapSrv)
		// UE policy delivery: N1 delivery, notifications to the PCF (mTLS) and
		// the uplink relay. Ref: TS 23.502 §4.2.4.3; TS 29.518 §5.2.2.3.
		sbiSrv.SetUEPolicyDeliverer(nasHandler)
		sbiSrv.SetCallbackClient(sbiClient)
		nasHandler.SetUEPolicyNotifier(sbiSrv)
		// SM context released by the SMF on its own (TS 29.502 §5.2.2.5.1).
		sbiSrv.SetSMContextStatusHandler(nasHandler.HandleSMContextStatusNotify)
		// UDM DeregistrationNotification -> same local deregistration as the
		// implicit-detach path. Ref: TS 29.503 §5.3.2.2; TS 23.502 §4.2.2.3.3.
		// The UDM has already removed this AMF's registration, so no UECM DELETE
		// is sent back (it could remove the new serving AMF's registration).
		// SM contexts are released only when the UE re-registered from scratch or
		// the subscription was withdrawn; on an AMF change (UE_REGISTRATION_AREA_CHANGE
		// and similar) the PDU sessions move to the new AMF and must survive.
		// Ref: TS 23.502 §4.2.2.2.2 step 14d, §4.2.2.3.3; TS 29.503 §6.2.6.3.x DeregistrationReason.
		sbiSrv.SetDeregistrationHandler(func(ctx context.Context, ue *amfctx.UEContext, deregReason, accessType string) error {
			// AMF-037: SUBSCRIPTION_WITHDRAWN / REREGISTRATION_REQUIRED / 5GS_TO_EPS_*
			// and NON_3GPP_ACCESS are dispatched in internal/nas (explicit or implicit
			// de-registration); every other reason keeps the local removal below.
			if nasHandler.HandleUDMDeregistration(ctx, ue, deregReason, accessType) {
				return nil
			}
			releaseSM := deregReason == "UE_INITIAL_REGISTRATION" || deregReason == "SUBSCRIPTION_WITHDRAWN"
			removeUEContext(ctx, ue, releaseSM, false)
			return nil
		})
		// Nudm_SDM ModificationNotification (am-data), rel19 only.
		// Ref: TS 23.502 §4.5.1; TS 29.503 §5.2.2.5
		sbiSrv.SetSDMChangeHandler(nasHandler.HandleSDMChange)
		// Release profile gating supportedFeatures answers. Ref: TS 29.500 §6.6.2.
		sbiSrv.SetProfile(relProfile)
		// Wire NGAP location trigger for Namf_Location_ProvideLocationInfo.
		// The NGAP server sends LocationReportingControl and delivers the LocationReport
		// via a channel keyed by AMF-UE-NGAP-ID.
		// Ref: TS 29.518 §5.2.2.6; TS 38.413 §8.17.1; TS 23.273 §7.2.
		sbiSrv.SetLocator(ngapSrv)
		// Wire NGAP NRPPa relay for Namf_Location dl-nrppa-info.
		// The NGAP server sends DownlinkUEAssociatedNRPPaTransport and delivers the
		// matching UplinkUEAssociatedNRPPaTransport via a channel keyed by AMF-UE-NGAP-ID.
		// Ref: TS 38.413 §8.17.3; TS 23.273 §7.2 step C.
		sbiSrv.SetNRPPaRelay(ngapSrv)
		// Wire the NAS LPP relay for Namf_Location dl-lpp-info (LMF-005).
		// nasHandler sends the DL NAS Transport (payload container type 0x03) and
		// delivers the matching UL NAS Transport LPP container via a channel keyed
		// by AMF-UE-NGAP-ID. Ref: TS 24.501 §8.7.4; TS 23.273 §7.2.
		sbiSrv.SetLPPRelay(nasHandler)
		go func() {
			if err := sbiSrv.Start(ctx); err != nil {
				logger.Error("AMF inbound SBI server", "error", err)
			}
		}()
	}

	// ---- Management HTTP server (NW-initiated operations) -------------------
	// Exposes admin endpoints for operator-triggered actions.
	// DELETE /amf/v1/ue-contexts/{supi}                        → NW-initiated Deregistration (§4.2.2.3.3)
	// DELETE /amf/v1/ue-contexts/{supi}/pdu-sessions/{psi}     → NW-initiated PDU Session Release (§4.3.4.3)
	// POST   /amf/v1/ue-contexts/{supi}/push-policies          → Trigger UCU with fresh URSP from PCF (TS 23.502 §4.2.4)
	// GET    /amf/v1/ran/gnbs                                  → gNBs connected over N2 + recently disconnected (TS 38.413 §8.7.1)
	mgmtAddr := getEnvDefault("MANAGEMENT_ADDRESS", "0.0.0.0:9002")
	mgmtMux := http.NewServeMux()

	mgmtMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// GET /amf/v1/ran/gnbs — gNB registry (read-only). Consumed by the portal
	// gNBs page and the MCP ran_gnb_list tool.
	mgmtMux.Handle("GET /amf/v1/ran/gnbs", mgmt.GNBListHandler(ngapSrv, mgmt.AMFInfo{
		Name:     "5GC-AMF",
		MCC:      cfg.PLMN.MCC,
		MNC:      cfg.PLMN.MNC,
		RegionID: uint(cfg.AMFRegionID),
		SetID:    uint(cfg.AMFSetID),
		AMFID:    uint(cfg.AMFID),
	}, logger))

	// GET /amf/v1/ue-contexts — list all active UE context snapshots (read-only).
	// Consumed by the MCP server's ue_list tool.
	mgmtMux.HandleFunc("GET /amf/v1/ue-contexts", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mgr.ListContexts())
	})

	// GET /amf/v1/ue-contexts/{supi} — single UE context snapshot (read-only).
	// Consumed by the MCP server's ue_context_get / gmm_state_get tools.
	mgmtMux.HandleFunc("GET /amf/v1/ue-contexts/{supi}", func(w http.ResponseWriter, r *http.Request) {
		supi := r.PathValue("supi")
		ue, ok := mgr.GetBySUPI(supi)
		if !ok {
			http.Error(w, "UE not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ue.Snapshot())
	})

	// POST /amf/v1/ue-contexts/{supi}/push-policies — trigger UCU for a registered UE.
	// Creates a new UE policy association; the policy goes to the UE in DL NAS
	// TRANSPORT (forwarded from the 201, or pushed by the PCF).
	// Returns 204 on success, 409 if the UE is CM-IDLE (delivery deferred).
	// Ref: TS 23.502 §4.2.4.3, TS 29.525 §4.2.2.1
	var pushPCF procedures.PCFClient // stays a nil interface when there is no PCF
	if pcfClient != nil {
		pushPCF = pcfClient
	}
	pushUnavailable := "PCF not configured"
	if !urspEnabled {
		pushUnavailable = "URSP delivery is disabled (URSP_ENABLED=false)"
	}
	mgmtMux.Handle("POST /amf/v1/ue-contexts/{supi}/push-policies", mgmt.PushPoliciesHandler(
		mgr.GetBySUPI, pushPCF, nasHandler.SendUEPolicyContainerSerial,
		cfg.PLMN.MCC+cfg.PLMN.MNC, pushUnavailable, logger))

	// POST /amf/v1/ue-contexts/{supi}/nssaa/{reauth|revoke} — AAA-initiated NSSAA.
	// Simulates the Nnssaaf re-auth / revocation notification from the AAA-S. Body:
	// {"sst": int, "sd": "hexstr"}. Ref: TS 23.502 §4.2.9.3 (re-auth) / §4.2.9.4 (revoke).
	nssaaTrigger := func(w http.ResponseWriter, r *http.Request, revoke bool) {
		supi := r.PathValue("supi")
		var req struct {
			SST uint8  `json:"sst"`
			SD  string `json:"sd"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		ue, found := mgr.GetBySUPI(supi)
		if !found {
			http.Error(w, "UE not found", http.StatusNotFound)
			return
		}
		var ok bool
		if revoke {
			ok = nasHandler.RevokeNSSAASlice(r.Context(), ue, req.SST, req.SD)
		} else {
			ok = nasHandler.ReauthNSSAASlice(r.Context(), ue, req.SST, req.SD)
		}
		if !ok {
			http.Error(w, "slice not in Allowed NSSAI for this UE", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	mgmtMux.HandleFunc("POST /amf/v1/ue-contexts/{supi}/nssaa/revoke", func(w http.ResponseWriter, r *http.Request) {
		nssaaTrigger(w, r, true)
	})
	mgmtMux.HandleFunc("POST /amf/v1/ue-contexts/{supi}/nssaa/reauth", func(w http.ResponseWriter, r *http.Request) {
		nssaaTrigger(w, r, false)
	})

	// PATCH /amf/v1/ue-contexts/{supi}/pdu-sessions/{psi}/qos — NW-initiated QoS modification.
	// Body: {"5qi": int, "ambr_dl_mbps": int, "ambr_ul_mbps": int}
	// Flow: PCF override already set by caller → trigger SMF policy-update → forward N1SM+N2SM to gNB.
	// Ref: TS 23.502 §4.3.3.2
	mgmtMux.HandleFunc("PATCH /amf/v1/ue-contexts/{supi}/pdu-sessions/{psi}/qos", func(w http.ResponseWriter, r *http.Request) {
		supi := r.PathValue("supi")
		psiStr := r.PathValue("psi")
		if supi == "" || psiStr == "" {
			http.Error(w, "supi and psi required", http.StatusBadRequest)
			return
		}
		psi64, err := strconv.ParseUint(psiStr, 10, 8)
		if err != nil {
			http.Error(w, "invalid pdu session id", http.StatusBadRequest)
			return
		}
		psi := uint8(psi64)

		var req struct {
			FiveQI     int `json:"5qi"`
			AMBRDLMbps int `json:"ambr_dl_mbps"`
			AMBRULMbps int `json:"ambr_ul_mbps"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		if req.FiveQI <= 0 || req.FiveQI > 86 {
			http.Error(w, "5qi must be 1-86", http.StatusBadRequest)
			return
		}
		if req.AMBRDLMbps <= 0 {
			req.AMBRDLMbps = 100
		}
		if req.AMBRULMbps <= 0 {
			req.AMBRULMbps = 100
		}

		ue, found := mgr.GetBySUPI(supi)
		if !found {
			http.Error(w, "UE not found", http.StatusNotFound)
			return
		}

		if err := nasHandler.InitiateNetworkQoSModification(r.Context(), ue, psi, req.FiveQI, req.AMBRDLMbps, req.AMBRULMbps); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		logger.Info("NW-initiated QoS Modification triggered",
			"supi", supi, "pdu_session_id", psi,
			"5qi", req.FiveQI, "ambr_dl_mbps", req.AMBRDLMbps, "ambr_ul_mbps", req.AMBRULMbps,
			"procedure", "NetworkQoSModification",
			"spec_ref", "TS 23.502 §4.3.3.2",
		)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accepted":       true,
			"supi":           supi,
			"pdu_session_id": psi,
			"5qi":            req.FiveQI,
			"ambr_dl_mbps":   req.AMBRDLMbps,
			"ambr_ul_mbps":   req.AMBRULMbps,
		})
	})

	// ---- Public Warning System (PWS) — TS 38.413 §8.9 ----------------------
	// The management portal plays the CBC role over this internal mgmt API;
	// there is no standardized 3GPP CBC↔AMF wire protocol for 5GC (SBc-AP is
	// EPC-only). Only the AMF↔gNB hop is spec-encoded NGAP.
	// Ref: docs/procedures/PublicWarningSystem.md

	// POST /amf/v1/pws/broadcast — CBC submits a Write-Replace Warning broadcast.
	// Any omitted IE is filled with a 3GPP-legal MVP default (TS 23.041 §9.4).
	// Returns 202 even with zero connected gNBs (TS 38.413 §8.9.1 note).
	mgmtMux.HandleFunc("POST /amf/v1/pws/broadcast", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MessageIdentifier   *uint16 `json:"messageIdentifier"`
			SerialNumber        *uint16 `json:"serialNumber"`
			RepetitionPeriod    *int64  `json:"repetitionPeriod"`
			NumberOfBroadcasts  *int64  `json:"numberOfBroadcastsRequested"`
			WarningType         string  `json:"warningType"`         // 4 hex chars (2 octets), e.g. "1000"
			WarningSecurityInfo string  `json:"warningSecurityInfo"` // 100 hex chars (50 octets); omitted ⇒ zero-filled
			DataCodingScheme    *int    `json:"dataCodingScheme"`
			Language            string  `json:"language"` // 2-char ISO 639 code for the UCS2 language-indication prefix (DCS 0x11); ignored for GSM7 coding-group DCS
			MessageText         string  `json:"messageText"`
			WarningAreaTACs     []int   `json:"warningAreaTacs"` // omitted ⇒ AMF's configured ServedTACs
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}

		params := ngap.WriteReplaceWarningParams{
			RepetitionPeriod:       ngap.DefaultRepetitionPeriod,
			NumberOfBroadcasts:     ngap.DefaultNumberOfBroadcasts,
			LanguageISO639:         req.Language,
			WarningMessageContents: []byte(req.MessageText),
		}
		if req.MessageIdentifier != nil {
			params.MessageIdentifier = *req.MessageIdentifier
		} else {
			// TS 23.041 §9.4.1.2.2: ETWS primary-notification-scoped default.
			params.MessageIdentifier = 0x1112
		}
		if req.SerialNumber != nil {
			params.SerialNumber = *req.SerialNumber
		} else {
			params.SerialNumber = 1
		}
		if req.RepetitionPeriod != nil {
			params.RepetitionPeriod = *req.RepetitionPeriod
		}
		if req.NumberOfBroadcasts != nil {
			params.NumberOfBroadcasts = *req.NumberOfBroadcasts
		}
		if b, err := hex.DecodeString(req.WarningType); err == nil && len(b) == ngap.WarningTypeLength {
			copy(params.WarningType[:], b)
		} else {
			// ETWS "Other" test value + emergency-user-alert/popup bits. TS 23.041 §9.4.1.2.6.
			params.WarningType = [ngap.WarningTypeLength]byte{0x10, 0x00}
		}
		if b, err := hex.DecodeString(req.WarningSecurityInfo); err == nil && len(b) == ngap.WarningSecurityInfoLength {
			copy(params.WarningSecurityInfo[:], b)
		} // else leave zero-filled — dev placeholder, not a real signature (TS 23.041 §9.4.1.2.7)
		if req.DataCodingScheme != nil {
			params.DataCodingScheme = byte(*req.DataCodingScheme)
		} else {
			// TS 23.038 §5 Table 5: 0x00 means language "German", not
			// unspecified — 0x0F (bits3-0=1111) is the "language unspecified"
			// codepoint in the GSM7 language-indication coding group.
			params.DataCodingScheme = 0x0F
		}
		if len(params.WarningMessageContents) == 0 {
			params.WarningMessageContents = []byte("Emergency alert")
		}

		tacs := req.WarningAreaTACs
		if len(tacs) == 0 {
			for _, tac := range cfg.ServedTACs {
				tacs = append(tacs, int(tac))
			}
		}
		plmn := ngap.PLMNFromMCCMNC(cfg.PLMN.MCC, cfg.PLMN.MNC)
		for _, tac := range tacs {
			params.TAIs = append(params.TAIs, ngap.TAIForPaging{PLMN: plmn, TAC: uint32(tac)})
		}

		targeted, err := ngapSrv.SendWriteReplaceWarning(r.Context(), params)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		logger.Info("Write-Replace Warning broadcast submitted",
			"message_identifier", params.MessageIdentifier,
			"serial_number", params.SerialNumber,
			"gnbs_targeted", targeted,
			"procedure", "PublicWarningSystem",
			"spec_ref", "TS 38.413 §8.9.1",
		)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"messageIdentifier": params.MessageIdentifier,
			"serialNumber":      params.SerialNumber,
			"gnbs_targeted":     targeted,
		})
	})

	// POST /amf/v1/pws/cancel — CBC stops an active broadcast.
	// 202 if the (messageIdentifier, serialNumber) is known; 404 if unknown/
	// already-completed (TS 23.041 §9.3.2 correlation failure).
	mgmtMux.HandleFunc("POST /amf/v1/pws/cancel", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MessageIdentifier        uint16 `json:"messageIdentifier"`
			SerialNumber             uint16 `json:"serialNumber"`
			CancelAllWarningMessages bool   `json:"cancelAllWarningMessages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		targeted, err := ngapSrv.SendPWSCancel(r.Context(), req.MessageIdentifier, req.SerialNumber, req.CancelAllWarningMessages)
		if errors.Is(err, ngap.ErrPWSBroadcastNotFound) {
			http.Error(w, "unknown or already-completed broadcast", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		logger.Info("PWS Cancel submitted",
			"message_identifier", req.MessageIdentifier,
			"serial_number", req.SerialNumber,
			"gnbs_targeted", targeted,
			"procedure", "PublicWarningSystem",
			"spec_ref", "TS 38.413 §8.9.2",
		)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"messageIdentifier": req.MessageIdentifier,
			"serialNumber":      req.SerialNumber,
			"gnbs_targeted":     targeted,
		})
	})

	// GET /amf/v1/pws/broadcast — list every PWS broadcast the AMF has recorded.
	mgmtMux.HandleFunc("GET /amf/v1/pws/broadcast", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ngapSrv.PWSList())
	})

	// GET /amf/v1/pws/broadcast/{messageId}/{serialNumber} — poll one broadcast's
	// per-gNB completion status.
	mgmtMux.HandleFunc("GET /amf/v1/pws/broadcast/{messageId}/{serialNumber}", func(w http.ResponseWriter, r *http.Request) {
		msgID, err1 := strconv.ParseUint(r.PathValue("messageId"), 10, 16)
		serial, err2 := strconv.ParseUint(r.PathValue("serialNumber"), 10, 16)
		if err1 != nil || err2 != nil {
			http.Error(w, "invalid messageId/serialNumber", http.StatusBadRequest)
			return
		}
		status, ok := ngapSrv.PWSStatus(uint16(msgID), uint16(serial))
		if !ok {
			http.Error(w, "unknown broadcast", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	})

	// O&M-triggered AN release: POST /amf/v1/ue-contexts/{supi}/an-release
	// (+ method-less 405 pattern so non-POST never reaches the catch-all below).
	// Ref: TS 23.502 §4.2.6, TS 38.413 §8.3.3
	mgmt.RegisterANRelease(mgmtMux, mgr, ngapSrv, logger)

	// Runtime timer configuration: GET/PUT /amf/v1/config/timers (T3512, guard,
	// implicit detach; runtime only). Ref: TS 24.501 §5.3.7, §10.2.
	mgmt.RegisterTimerConfig(mgmtMux, timerStore, logger)

	// Subtree of /amf/v1/ue-contexts/: GET list on the trailing slash (Go's
	// ServeMux redirects the no-slash form there), DELETE {supi} (NW-initiated
	// deregistration) and DELETE {supi}/pdu-sessions/{psi} (TS 23.502 §4.3.4.2);
	// any other sub-path is 404.
	mgmt.RegisterUESubtree(mgmtMux, mgr, nasHandler, logger)
	// Dev-only NAS key export, off unless security.expose_nas_keys is set.
	mgmt.RegisterNASKeys(mgmtMux, mgr, cfg.Security.exposeNASKeys, logger)

	mgmtSrv := &http.Server{Addr: mgmtAddr, Handler: mgmtMux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		logger.Info("management server listening", "addr", mgmtAddr)
		if err := mgmtSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("management server", "error", err)
		}
	}()

	// Background goroutine: publish UE gauges every 10 s
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				metrics.UERegistered.WithLabelValues(nfName).Set(float64(mgr.RegisteredCount()))
				metrics.UEConnected.WithLabelValues(nfName).Set(float64(mgr.ConnectedCount()))
				// Per-slice UE counts: reset and re-publish on each tick.
				sliceCounts := mgr.CountBySlice()
				metrics.UERegisteredBySlice.Reset()
				for k, cnt := range sliceCounts {
					metrics.UERegisteredBySlice.WithLabelValues(
						nfName, fmt.Sprintf("%d", k.SST), k.SD,
					).Set(float64(cnt))
				}
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		if err := ngapSrv.Start(ctx); err != nil {
			errCh <- fmt.Errorf("ngap: %w", err)
		}
	}()

	logger.Info("AMF ready",
		"ngap_addr", cfg.NGAP.Address,
		"plmn", fmt.Sprintf("%s/%s", cfg.PLMN.MCC, cfg.PLMN.MNC),
		"spec_ref", "TS 23.501 §6.2.1",
	)

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		logger.Error("server error", "error", err)
		os.Exit(1)
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = metricsSrv.Shutdown(shutCtx)
	_ = mgmtSrv.Shutdown(shutCtx)

	logger.Info("AMF stopped cleanly")
}

// ---- Config ---------------------------------------------------------------

type Config struct {
	// Release selects the release profile (rel17 default | rel19) and the
	// per-feature enable map. Ref: REL19-2.1; TS 29.500 §6.6.2.
	Release      capability.ReleaseConfig `yaml:"release"`
	NFInstanceID string                   `yaml:"nf_instance_id"`
	PLMN         struct {
		MCC string `yaml:"mcc"`
		MNC string `yaml:"mnc"`
	} `yaml:"plmn"`
	AMFRegionID uint8  `yaml:"amf_region_id"`
	AMFSetID    uint16 `yaml:"amf_set_id"`
	AMFID       uint8  `yaml:"amf_id"`
	// ServedTACs is the registration area (TAI list) advertised to every UE in
	// Registration Accept (IEI 0x54). The UE's current TAC is always added even
	// if missing here. Defaults to [1] (matches config/ueransim/gnb.yaml tac: 1).
	// Ref: TS 24.501 §9.11.3.9, TS 23.501 §5.3.2.3
	ServedTACs []uint32 `yaml:"served_tacs"`
	// Persistence — overridden by DATABASE_URL / REDIS_URL env vars.
	DatabaseURL string `yaml:"database_url"`
	RedisURL    string `yaml:"redis_url"`
	NGAP        struct {
		Address string `yaml:"address"` // host:port (38412)
		// RANProfiles caps the per-gNB release capability inferred at NG Setup
		// (REL19-4.8); validated by ngap.NewRANProfiles in loadConfig.
		RANProfiles []ngap.RANProfileConfig `yaml:"ran_profiles"`
	} `yaml:"ngap"`
	SBI struct {
		Address string `yaml:"address"` // SBI HTTP/2 port
		TLSCert string `yaml:"cert_file"`
		TLSKey  string `yaml:"key_file"`
		TLSCa   string `yaml:"ca_file"`
		// APIRoot is the AMF's own SBI apiRoot (scheme://host:port) used to
		// build the UDM callback URIs; empty = https://<os hostname>:<port of
		// Address>. Ref: TS 29.503 §6.2.6.2.2 deregCallbackUri
		APIRoot string `yaml:"api_root"`
	} `yaml:"sbi"`
	// Roaming configures roaming over N32 (local AMF -> SEPP -> partner SEPP -> hAUSF/hUDM);
	// absent or enabled: false = local AUSF/UDM only. Ref: ROAM-001,
	// docs/procedures/RoamingRegistration.md §7.4
	Roaming roaming.Config `yaml:"roaming"`
	Peers   struct {
		NRFAddress  string `yaml:"nrf"`
		AUSFAddress string `yaml:"ausf"`
		UDMAddress  string `yaml:"udm"`
		SMFAddress  string `yaml:"smf"`
		NSSFAddress string `yaml:"nssf"`
		PCFAddress  string `yaml:"pcf"`
		SMSFAddress string `yaml:"smsf"`
	} `yaml:"peers"`
	// SNSSAIs is the list of slices served by this AMF (advertised in NG Setup Response).
	SNSSAIs []struct {
		SST uint8  `yaml:"sst"`
		SD  string `yaml:"sd"`
	} `yaml:"snssais"`
	Metrics struct {
		Address string `yaml:"address"`
	} `yaml:"metrics"`
	// NASSecurity configures uplink NAS integrity enforcement (AMF-033/AMF-024).
	// IntegrityEnforcement: strict (default, TS 24.501 §4.4.4.3) | relaxed (debug
	// only: log and process). Env AMF_NAS_INTEGRITY_ENFORCEMENT overrides it.
	NASSecurity struct {
		IntegrityEnforcement string `yaml:"integrity_enforcement"`
		// CipheringOrder: ordered NEA priority list (SEC-006, TS 33.501 §6.7.1.1),
		// comma separated; default "NEA2, NEA1, NEA3, NEA0". Env AMF_NAS_CIPHERING_ORDER.
		CipheringOrder    string `yaml:"ciphering_order"`
		cipheringOrderIDs []byte `yaml:"-"`
		// IntegrityOrder: ordered NIA priority list (SEC-007, TS 33.501 §6.7.1.1),
		// comma separated, NIA1..NIA3 (NIA0 rejected); default "NIA2, NIA1, NIA3".
		// Env AMF_NAS_INTEGRITY_ORDER.
		IntegrityOrder    string `yaml:"integrity_order"`
		integrityOrderIDs []byte `yaml:"-"`
	} `yaml:"nas_security"`
	// Timers configures UE lifecycle timers. All values in seconds.
	// Ref: TS 23.501 §5.3.2 (Mobile Reachable / Implicit Detach),
	//      TS 24.501 §10.2 (T3512), TS 38.413 §8.3.3 (PendingRemoval watchdog).
	// To change: edit nf/amf/config/dev.yaml section "timers:" and restart the AMF.
	Timers struct {
		T3512Secs                  int `yaml:"t3512_secs"`
		MobileReachableGuardSecs   int `yaml:"mobile_reachable_guard_secs"`
		ImplicitDetachSecs         int `yaml:"implicit_detach_secs"`
		PendingRemovalWatchdogSecs int `yaml:"pending_removal_watchdog_secs"`
		// NAS common-procedure supervision timers (0 = TS 24.501 §10.2 default, 6 s;
		// range timercfg.MinNASTimerSecs..MaxNASTimerSecs).
		T3550Secs int `yaml:"t3550_secs"` // REGISTRATION ACCEPT
		T3560Secs int `yaml:"t3560_secs"` // AUTHENTICATION REQUEST / SECURITY MODE COMMAND
		T3570Secs int `yaml:"t3570_secs"` // IDENTITY REQUEST
		T3555Secs int `yaml:"t3555_secs"` // CONFIGURATION UPDATE COMMAND
	} `yaml:"timers"`
	// OverloadControl is AMF overload control: OVERLOAD START/STOP and the NAS
	// congestion back-off. Off unless start_threshold > 0.
	// Ref: TS 23.501 §5.19.5; docs/procedures/OverloadControl.md §8
	OverloadControl overload.Config `yaml:"overload_control"`
	// Security overrides — for dev/debug only.
	// null_ciphering: true selects NEA0 (if the UE offers EA0; real NIA kept) so NAS PDUs travel in plain text.
	// NEVER set in production. Ref: TS 33.501 §6.7.2
	Security struct {
		NullCiphering bool `yaml:"null_ciphering"`
		// ExposeNASKeys enables GET /amf/v1/ue-contexts/{supi}/nas-keys on the
		// unauthenticated mgmt port; a boolean, default false. Env
		// AMF_EXPOSE_NAS_KEYS overrides it. Never set in production.
		ExposeNASKeys string `yaml:"expose_nas_keys"`
		exposeNASKeys bool   `yaml:"-"`
	} `yaml:"security"`
	// Features toggles optional behaviours. Overridable by environment variables.
	Features struct {
		// URSPEnabled controls whether the AMF requests URSP from the PCF (N15)
		// and delivers a UE policy container to the UE. nil = default (enabled).
		// Overridden by the URSP_ENABLED environment variable.
		URSPEnabled *bool `yaml:"ursp_enabled"`
	} `yaml:"features"`
	// Operator holds operator-wide policy defaults applied to every UE.
	Operator struct {
		// DefaultRFSP is the Radio Frequency Selection Priority index (1-256)
		// included in every NGAP InitialContextSetupRequest (IE id=31) when PCF
		// does not provide a per-subscriber value. 0 = use built-in default (1).
		// Set to -1 to omit the IE entirely (not recommended).
		// Ref: TS 38.413 §9.3.1.27, TS 23.501 §5.3.4.2
		DefaultRFSP int `yaml:"default_rfsp"`
		// IMSVoPSSupported sets the IMS VoPS-3GPP-access bit in the "5GS network
		// feature support" IE (IEI 0x21) of every Registration Accept. nil =
		// default true (ClaudIA's SMF advertises an "ims" DNN). Set false if no
		// IMS DNN is actually reachable, matching Open5GS's no_ims config knob.
		// Ref: TS 24.501 §9.11.3.5, §8.2.7.1 (IEI 0x21)
		IMSVoPSSupported *bool `yaml:"ims_vops_supported"`
		// NetworkFeatureSupport enables the optional Rel-17..19 bits of the same
		// IE (REL19-5.5). Absent = none (legacy bytes). Post-Rel-17 bits also
		// need release.features.NAS-NFS-EXT; every bit also needs the UE's
		// matching 5GMM capability bit. See procedures.NetworkFeatureSupportConfig.
		NetworkFeatureSupport *procedures.NetworkFeatureSupportConfig `yaml:"network_feature_support"`
		// NetworkFullName is the operator name pushed to every UE in a
		// Configuration Update Command once registration completes, as the
		// "Full name for network" IE (IEI 0x43). Empty = push nothing.
		// Overridden by the NETWORK_NAME environment variable.
		// Ref: TS 24.501 §8.2.19, §9.11.3.35
		NetworkFullName string `yaml:"network_full_name"`
		// NetworkShortName is the abbreviated form, sent as the "Short name for
		// network" IE (IEI 0x45). Empty = fall back to NetworkFullName.
		// Overridden by the NETWORK_SHORT_NAME environment variable.
		// Ref: TS 24.501 §8.2.19, §9.11.3.36
		NetworkShortName string `yaml:"network_short_name"`
	} `yaml:"operator"`
}

// urspEnabledFromEnv resolves the effective URSP toggle. Precedence:
// URSP_ENABLED env var → config features.ursp_enabled → default (enabled).
func urspEnabledFromEnv(configVal *bool) bool {
	if v := os.Getenv("URSP_ENABLED"); v != "" {
		switch v {
		case "0", "false", "no", "off", "FALSE", "False":
			return false
		default:
			return true
		}
	}
	if configVal != nil {
		return *configVal
	}
	return true
}

// networkNamesFromEnv resolves the operator name pushed to UEs. Precedence for
// each half: the environment variable, then the config file, then empty (push
// nothing). A configured full name with no short name reuses the full name, so
// a handset that only reads the short one still gets something.
// Ref: TS 24.501 §9.11.3.35, §9.11.3.36
func networkNamesFromEnv(cfgFull, cfgShort string) (full, short string) {
	full = getEnvDefault("NETWORK_NAME", cfgFull)
	short = getEnvDefault("NETWORK_SHORT_NAME", cfgShort)
	if short == "" {
		short = full
	}
	return full, short
}

// urspDisabledReason explains why URSP delivery is off, for the startup log.
func urspDisabledReason(pcfAddr string, urspEnabled bool) string {
	if pcfAddr == "" {
		return "no PCF peer configured"
	}
	if !urspEnabled {
		return "URSP_ENABLED=false"
	}
	return "unknown"
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	// Seed PLMN + slices from operator config before per-NF YAML overwrites.
	var c Config
	if op, err := operatorcfg.LoadOperator(""); err != nil {
		return nil, fmt.Errorf("operator config: %w", err)
	} else if op != nil {
		c.PLMN.MCC = op.PLMN.MCC
		c.PLMN.MNC = op.PLMN.MNC
		for _, s := range op.Slices() {
			c.SNSSAIs = append(c.SNSSAIs, struct {
				SST uint8  `yaml:"sst"`
				SD  string `yaml:"sd"`
			}{SST: uint8(s.SST), SD: s.SD})
		}
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if c.NFInstanceID == "" {
		c.NFInstanceID = "00000000-0000-4001-8000-000000000001"
	}
	if c.NGAP.Address == "" {
		c.NGAP.Address = "0.0.0.0:38412"
	}
	if _, err := roaming.New(c.Roaming, c.PLMN.MCC, c.PLMN.MNC); err != nil {
		return nil, err
	}
	if _, err := ngap.NewRANProfiles(c.NGAP.RANProfiles); err != nil {
		return nil, fmt.Errorf("amf: ngap config: %w", err)
	}
	// Apply timer defaults (dev-friendly values; override in config YAML for prod).
	if c.Timers.T3512Secs == 0 {
		c.Timers.T3512Secs = 60
	}
	if c.Timers.MobileReachableGuardSecs == 0 {
		c.Timers.MobileReachableGuardSecs = 120
	}
	if c.Timers.ImplicitDetachSecs == 0 {
		c.Timers.ImplicitDetachSecs = 60
	}
	if c.Timers.PendingRemovalWatchdogSecs == 0 {
		c.Timers.PendingRemovalWatchdogSecs = 30
	}
	// NAS common-procedure timers: TS 24.501 §10.2 Table 10.2.2 defaults (6 s).
	for _, t := range []struct {
		name string
		v    *int
		def  int
	}{
		{"t3550_secs", &c.Timers.T3550Secs, timercfg.DefaultT3550Secs},
		{"t3560_secs", &c.Timers.T3560Secs, timercfg.DefaultT3560Secs},
		{"t3570_secs", &c.Timers.T3570Secs, timercfg.DefaultT3570Secs},
		{"t3555_secs", &c.Timers.T3555Secs, timercfg.DefaultT3555Secs},
	} {
		if *t.v == 0 {
			*t.v = t.def
		}
		if *t.v < timercfg.MinNASTimerSecs || *t.v > timercfg.MaxNASTimerSecs {
			return nil, fmt.Errorf("amf: timers.%s %d out of range %d..%d", t.name, *t.v,
				timercfg.MinNASTimerSecs, timercfg.MaxNASTimerSecs)
		}
	}
	if len(c.ServedTACs) == 0 {
		c.ServedTACs = []uint32{1}
	}
	if err := c.OverloadControl.Validate(); err != nil {
		return nil, err
	}
	mode, err := nasmsg.ResolveIntegrityEnforcement(c.NASSecurity.IntegrityEnforcement)
	if err != nil {
		return nil, err
	}
	c.NASSecurity.IntegrityEnforcement = string(mode)
	order, err := procedures.ResolveCipheringOrder(c.NASSecurity.CipheringOrder)
	if err != nil {
		return nil, err
	}
	c.NASSecurity.cipheringOrderIDs = order
	integOrder, err := procedures.ResolveIntegrityOrder(c.NASSecurity.IntegrityOrder)
	if err != nil {
		return nil, err
	}
	c.NASSecurity.integrityOrderIDs = integOrder
	expose, err := mgmt.ResolveExposeNASKeys(c.Security.ExposeNASKeys)
	if err != nil {
		return nil, err
	}
	c.Security.exposeNASKeys = expose
	return &c, nil
}

func cfgPath() string {
	if p := os.Getenv("CONFIG_PATH"); p != "" {
		return p
	}
	return "/etc/5gc/config.yaml"
}

func getEnvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func healthcheck() int {
	addr := os.Getenv("HEALTHCHECK_ADDR")
	if addr == "" {
		addr = "http://127.0.0.1:8001/healthz"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(addr)
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// ownAPIRoot returns the AMF's own SBI apiRoot: the configured value, else
// https://<hostname>:<port of the listen address> (the container hostname is
// the DNS name peers resolve; nothing is hardcoded).
func ownAPIRoot(configured, listen string) string {
	if configured != "" {
		return strings.TrimRight(configured, "/")
	}
	host, _ := os.Hostname()
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		port = "8001"
	}
	return "https://" + net.JoinHostPort(host, port)
}
