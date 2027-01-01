package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/config"
	pcfsbi "github.com/francurieses/claudia-5gc/nf/pcf/internal/sbi"
	"github.com/francurieses/claudia-5gc/nf/pcf/internal/server"
	"github.com/francurieses/claudia-5gc/shared/capability"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nrf"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
	"github.com/francurieses/claudia-5gc/shared/observability/tracing"
	"github.com/francurieses/claudia-5gc/shared/sbi"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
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
	// "nf" is added exactly once here; server.New does not add it again.
	logger = logger.With("nf", "PCF", "nf_instance_id", cfg.NFInstanceID)
	slog.SetDefault(logger)

	tp, err := tracing.Init(context.Background(), "PCF", os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if err != nil {
		logger.Error("tracing init failed", "error", err)
	}
	if tp != nil {
		defer func() { _ = tp.Shutdown(context.Background()) }()
	}

	// ---- Release profile (REL19-2.1/2.7) ----------------------------------------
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

	logger.Info("PCF starting", "instance_id", cfg.NFInstanceID)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	metricsSrv := metrics.MetricsServerWithAdmin(cfg.Metrics.Address, logging.NewLevelAdmin(logging.Level, logger))
	go func() {
		logger.Info("metrics server listening", "addr", cfg.Metrics.Address)
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server error", "error", err)
		}
	}()

	sbiSrv, err := server.New(cfg, logger)
	if err != nil {
		logger.Error("SBI server creation failed", "error", err)
		os.Exit(1)
	}
	sbiSrv.SetProfile(relProfile)

	// ---- UDR client (N36 — per-subscriber URSP policy lookup) -----------
	var httpClient *http.Client
	if cfg.SBI.TLS.CertFile != "" && cfg.SBI.TLS.KeyFile != "" {
		httpClient, err = sbi.NewMTLSClient(cfg.SBI.TLS.CAFile, cfg.SBI.TLS.CertFile, cfg.SBI.TLS.KeyFile)
	} else {
		httpClient, err = sbi.NewHTTP2Client(cfg.SBI.TLS.CAFile)
	}
	if err != nil {
		logger.Warn("building http2 client", "error", err)
	} else {
		if cfg.Peers.UDR != "" {
			udrBaseURL := "https://" + cfg.Peers.UDR
			sbiSrv.WithUDRClient(server.NewHTTPUDRClient(udrBaseURL, httpClient).WithFeatures(relProfile, logger))
			logger.Info("UDR client configured", "udr", udrBaseURL, "interface", "N36")
		}
		// ---- BSF client (Nbsf_Management — PCF binding register/deregister) ---
		// Only constructed when cfg.Peers.BSF is configured; absent = fail-open (disabled).
		// Ref: TS 29.521 §5, TS 23.501 §6.2.16
		if cfg.Peers.BSF != "" {
			bsfBaseURL := "https://" + cfg.Peers.BSF
			sbiSrv.WithBSFClient(&server.HTTPBSFClient{
				BaseURL: bsfBaseURL,
				Client:  httpClient,
				Logger:  logger,
				PcfFqdn: cfg.SBI.FQDN,
				PcfId:   cfg.NFInstanceID,
			})
			logger.Info("BSF client configured",
				"bsf", bsfBaseURL, "interface", "Nbsf",
				"spec_ref", "TS 29.521 §5",
			)
		}
	}

	// ---- NRF client, registration + heartbeat ----------------------------
	register := func() {}
	if cfg.Peers.NRF != "" {
		nrfAddr := "https://" + cfg.Peers.NRF
		nrfHTTPClient := httpClient
		if nrfHTTPClient == nil {
			if cfg.SBI.TLS.CertFile != "" && cfg.SBI.TLS.KeyFile != "" {
				nrfHTTPClient, _ = sbi.NewMTLSClient(cfg.SBI.TLS.CAFile, cfg.SBI.TLS.CertFile, cfg.SBI.TLS.KeyFile)
			} else {
				nrfHTTPClient, _ = sbi.NewHTTP2Client(cfg.SBI.TLS.CAFile)
			}
		}
		if nrfHTTPClient != nil {
			nrfClient := nrf.New(nrfAddr, nrfHTTPClient, logger)
			// UE policy push: the serving AMF is found through the NRF and
			// reached over mTLS. Ref: TS 29.525 §4.2.2.1.
			sbiSrv.WithAMFDiscovery(nrfClient, nrfHTTPClient)
			register = func() {
				profile := pcfsbi.BuildNFProfile(cfg.NFInstanceID, relProfile,
					pcfsbi.NpcfSMPolicyControlCatalog(), pcfsbi.NpcfUEPolicyControlCatalog(),
					pcfsbi.NpcfAMPolicyControlCatalog(), pcfsbi.NpcfPolicyAuthorizationCatalog())
				if err := nrfClient.RegisterAndStartHeartbeat(ctx, profile, 45*time.Second); err != nil {
					logger.Warn("NRF registration failed (continuing without NRF)",
						"nrf_addr", nrfAddr, "error", err,
						"spec_ref", "TS 29.510 §5.2.2.2.2",
					)
				}
			}
		}
	}

	go func() {
		if err := sbiSrv.Start(ctx); err != nil {
			logger.Error("SBI server error", "error", err)
		}
	}()

	register()

	logger.Info("PCF ready")

	<-sigCh
	logger.Info("shutdown signal received")
	cancel()

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = metricsSrv.Shutdown(shutCtx)

	logger.Info("PCF shutdown complete")
}
