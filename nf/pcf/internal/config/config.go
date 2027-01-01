package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/francurieses/claudia-5gc/shared/capability"
	operatorcfg "github.com/francurieses/claudia-5gc/shared/config"
)

// SMPolicyDefaults holds operator-configurable defaults for SM Policy responses.
// All values come from config YAML — no hardcoding in handler code.
// Ref: TS 29.512 §5.2.2.2 (SmPolicyControl_Create response)
type SMPolicyDefaults struct {
	SessionAMBRUplink   string `yaml:"session_ambr_uplink"`
	SessionAMBRDownlink string `yaml:"session_ambr_downlink"`
	FiveQI              int    `yaml:"5qi"`
	ARPPriorityLevel    int    `yaml:"arp_priority_level"`
	ARPPreemptCap       string `yaml:"arp_preempt_cap"`
	ARPPreemptVuln      string `yaml:"arp_preempt_vuln"`
	FlowDescription     string `yaml:"flow_description"`
	FlowPrecedence      int    `yaml:"flow_precedence"`
	// Authorized5QI is the set of 5QI values the PCF permits on an SM Policy
	// Association Update (TS 29.512 §5.2.2.3). Empty ⇒ any standardised/operator
	// 5QI is allowed. Ref: TS 23.501 Table 5.7.4-1.
	Authorized5QI []int `yaml:"authorized_5qi"`
	// MaxSessionAMBRMbps caps the Session-AMBR (UL or DL, in Mbps) a modification
	// may request. 0 ⇒ no ceiling. Ref: TS 29.512 §5.2.2.3.
	MaxSessionAMBRMbps int `yaml:"max_session_ambr_mbps"`
}

// URSPRouteDescriptorConfig is a single Route Selection Descriptor within a default URSP rule.
type URSPRouteDescriptorConfig struct {
	Precedence uint8  `yaml:"precedence"`
	SSCMode    *uint8 `yaml:"ssc_mode,omitempty"`
	SNSSAI     *struct {
		SST uint8  `yaml:"sst"`
		SD  string `yaml:"sd"`
	} `yaml:"snssai,omitempty"`
	DNN            *string `yaml:"dnn,omitempty"`
	PDUSessionType *uint8  `yaml:"pdu_session_type,omitempty"`
}

// URSPPortRangeConfig is an inclusive remote port range of a traffic descriptor.
type URSPPortRangeConfig struct {
	Low  uint16 `yaml:"low"`
	High uint16 `yaml:"high"`
}

// URSPRuleConfig is a single URSP rule in the PCF default policy config.
type URSPRuleConfig struct {
	Precedence        uint8 `yaml:"precedence"`
	TrafficDescriptor struct {
		MatchAll    bool     `yaml:"match_all,omitempty"`
		DNNs        []string `yaml:"dnns,omitempty"`
		FQDNs       []string `yaml:"fqdns,omitempty"`
		IPv4Addrs   []string `yaml:"ipv4_addrs,omitempty"`
		ProtocolIDs []uint8  `yaml:"protocol_ids,omitempty"`

		PortRanges       []URSPPortRangeConfig `yaml:"port_ranges,omitempty"`
		ConnCapabilities []uint8               `yaml:"conn_capabilities,omitempty"`
	} `yaml:"traffic_descriptor"`
	RouteDescriptors []URSPRouteDescriptorConfig `yaml:"route_descriptors"`
}

// UE policy delivery defaults (ue_policy_delivery section).
const (
	// DefaultT3501 is the PCF supervision timer of MANAGE UE POLICY COMMAND.
	// Its value is network dependent (TS 24.501 §D.2.1.2, Table D.7.1) and must
	// stay longer than the AMF paging guard (30 s).
	DefaultT3501 = 35 * time.Second
	// DefaultUEPolicyRetryLimit bounds the retries of a failed Namf request
	// (subscribe or transfer). Ref: TS 29.525 §4.2.2.2.1.0.
	DefaultUEPolicyRetryLimit = 3
	// DefaultUEPolicyRetryBackoff is the minimum wait before a retry; a longer
	// errInfo.retryAfter wins. Ref: TS 29.518 §5.2.2.3.1.2.
	DefaultUEPolicyRetryBackoff = 2 * time.Second
	// DefaultUEPolicyBusyRetryBudget is how long a transfer rejected because
	// the AMF is busy with the UE (409 TEMPORARY_REJECT_REGISTRATION_ONGOING,
	// TEMPORARY_REJECT_HANDOVER_ONGOING, HIGHER_PRIORITY_REQUEST_ONGOING) is
	// repeated. It outlasts a Registration whose Accept is repeated on T3550
	// (TS 24.501 §5.5.1.2.8, 6 s per attempt). Ref: TS 29.518 §5.2.2.3.1.2.
	DefaultUEPolicyBusyRetryBudget = 60 * time.Second
	// DefaultMaxUEPolicySize is the largest MANAGE UE POLICY COMMAND, in
	// octets, the PCF sends: NAS messages must fit the NG-RAN PDCP limit.
	// Ref: TS 29.525 §4.2.2.2.1.0; TS 23.502 §4.2.4.3 NOTE 1.
	DefaultMaxUEPolicySize = 8188
)

// UEPolicyDeliveryConfig configures the push of the UE policy through the AMF.
// Zero values select the defaults above. Ref: TS 24.501 Annex D.
type UEPolicyDeliveryConfig struct {
	T3501        time.Duration `yaml:"t3501"`
	RetryLimit   int           `yaml:"retry_limit"`
	RetryBackoff time.Duration `yaml:"retry_backoff"`
	// BusyRetryBudget bounds by time the retries of a busy AMF.
	BusyRetryBudget time.Duration `yaml:"busy_retry_budget"`
	// MaxPolicySize is the size limit of the UE policy container in octets.
	MaxPolicySize int `yaml:"max_policy_size"`
}

type Config struct {
	NFInstanceID string `yaml:"nf_instance_id"`
	PLMN         struct {
		MCC string `yaml:"mcc"`
		MNC string `yaml:"mnc"`
	} `yaml:"plmn"`
	SBI struct {
		Address string `yaml:"address"`
		// FQDN is the PCF's own SBI FQDN reported in PcfBinding to the BSF so that
		// consumers (NEF/AF) can reach this PCF by name. Optional; defaults to "".
		// Ref: TS 29.521 §6.2.6 (pcfFqdn).
		FQDN string `yaml:"fqdn"`
		TLS  struct {
			CertFile string `yaml:"cert_file"`
			KeyFile  string `yaml:"key_file"`
			CAFile   string `yaml:"ca_file"`
		} `yaml:"tls"`
	} `yaml:"sbi"`
	Peers struct {
		NRF string `yaml:"nrf"`
		UDR string `yaml:"udr"`
		// BSF is the host:port of the Binding Support Function (Nbsf_Management).
		// Empty string disables BSF integration (fail-open behaviour).
		// Ref: TS 29.521 §5, TS 23.501 §6.2.16.
		BSF string `yaml:"bsf"`
	} `yaml:"peers"`
	Metrics struct {
		Address string `yaml:"address"`
	} `yaml:"metrics"`
	DefaultSMPolicy SMPolicyDefaults `yaml:"default_sm_policy"`
	DefaultURSP     struct {
		Rules []URSPRuleConfig `yaml:"rules"`
	} `yaml:"default_ursp"`

	// UEPolicyDelivery tunes the Namf push of the UE policy (TS 23.502 §4.2.4.3).
	UEPolicyDelivery UEPolicyDeliveryConfig `yaml:"ue_policy_delivery"`

	// Release selects the release profile (rel17 default, rel19) that gates
	// supportedFeatures wire behaviour; NF_RELEASE_PROFILE overrides.
	// Ref: TS 29.500 §6.6.2.
	Release capability.ReleaseConfig `yaml:"release"`
}

func Load() (*Config, error) {
	cfgPath := os.Getenv("CONFIG_PATH")
	if cfgPath == "" {
		cfgPath = "/etc/5gc/config.yaml"
	}

	cfg := &Config{
		NFInstanceID: "00000000-0000-4006-8000-000000000001",
	}
	cfg.PLMN.MCC = "001"
	cfg.PLMN.MNC = "01"
	cfg.SBI.Address = "0.0.0.0:8006"
	cfg.Metrics.Address = "0.0.0.0:9106"
	cfg.SBI.TLS.CAFile = "/etc/5gc/pki/ca.crt"
	cfg.SBI.TLS.CertFile = "/etc/5gc/pki/pcf.crt"
	cfg.SBI.TLS.KeyFile = "/etc/5gc/pki/pcf.key"
	cfg.Peers.NRF = "nrf:8000"
	cfg.Peers.UDR = "udr:8005"

	// Layer operator PLMN between Go defaults and per-NF YAML.
	if op, err := operatorcfg.LoadOperator(""); err != nil {
		return nil, fmt.Errorf("config: operator config: %w", err)
	} else if op != nil {
		op.ApplyToPLMN(&cfg.PLMN.MCC, &cfg.PLMN.MNC)
	}

	cfg.DefaultSMPolicy = SMPolicyDefaults{
		SessionAMBRUplink:   "100 Mbps",
		SessionAMBRDownlink: "100 Mbps",
		FiveQI:              9,
		ARPPriorityLevel:    8,
		ARPPreemptCap:       "NOT_PREEMPT",
		ARPPreemptVuln:      "NOT_PREEMPTABLE",
		FlowDescription:     "permit out ip from any to assigned",
		FlowPrecedence:      100,
	}

	data, err := os.ReadFile(cfgPath)
	if err == nil {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("config: parse YAML: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("config: read file: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Validate checks the default_sm_policy ARP enumerations (TS 29.571 §5.4.4.7
// PreemptionCapability / PreemptionVulnerability). Empty values are allowed and
// resolve to NOT_PREEMPT / NOT_PREEMPTABLE at decision time.
func (c *Config) Validate() error {
	switch c.DefaultSMPolicy.ARPPreemptCap {
	case "", "NOT_PREEMPT", "MAY_PREEMPT":
	default:
		return fmt.Errorf("config: default_sm_policy.arp_preempt_cap %q invalid (want NOT_PREEMPT or MAY_PREEMPT)", c.DefaultSMPolicy.ARPPreemptCap)
	}
	switch c.DefaultSMPolicy.ARPPreemptVuln {
	case "", "NOT_PREEMPTABLE", "PREEMPTABLE":
	default:
		return fmt.Errorf("config: default_sm_policy.arp_preempt_vuln %q invalid (want NOT_PREEMPTABLE or PREEMPTABLE)", c.DefaultSMPolicy.ARPPreemptVuln)
	}
	return nil
}
