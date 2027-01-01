// Wiring of AMF overload control (docs/procedures/OverloadControl.md §8).

package main

import (
	"log/slog"

	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
)

// newOverloadControl builds the controller and logs the effective settings. It
// returns nil, and logs nothing, when the feature is off.
func newOverloadControl(cfg *Config, logger *slog.Logger) (*overload.Controller, error) {
	c, err := overload.New(cfg.OverloadControl)
	if err != nil || c == nil {
		return nil, err
	}
	s := c.Settings()
	log := logger.With("nf", nfName, "procedure", "OverloadControl", "correlation_id", "startup",
		"interface", "N2", "direction", "OUT", "spec_ref", "TS 23.501 §5.19.5; TS 38.413 §8.7.7")
	log.Info("AMF overload control enabled",
		"start_threshold", s.StartThreshold, "stop_threshold", s.StopThreshold,
		"window", s.Window.String(), "stop_hold", s.StopHold.String(), "overload_action", s.Action,
		"traffic_load_reduction_percent", s.ReductionPercent,
		"t3346_min", s.T3346Min.String(), "t3346_max", s.T3346Max.String())
	switch s.Action {
	case overload.ActionPermitEmergencyAndMT:
		log.Warn("overload_action blocks high priority access (MPS/MCS) at the gNB", "overload_action", s.Action)
	case overload.ActionPermitHighPriorityAndMT:
		log.Warn("overload_action blocks emergency sessions at the gNB", "overload_action", s.Action)
	}
	if nfs := cfg.Operator.NetworkFeatureSupport; nfs != nil && nfs.UNPER {
		log.Warn("network_feature_support.un_per is advertised: the Unavailability information IE is not evaluated, " +
			"so such a registration update can be rejected for congestion")
	}
	return c, nil
}
