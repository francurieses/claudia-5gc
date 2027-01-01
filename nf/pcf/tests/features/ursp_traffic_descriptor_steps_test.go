//go:build functional

// Step definitions of ursp_traffic_descriptor.feature. The world and the mocks
// are those of ursp_steps_test.go. The UE policy container is decoded here from
// its length fields, independently of the PCF encoder.
//
// Ref: TS 24.501 Annex D, TS 24.526 §5.2 Table 5.2.1, TS 23.003 §9.1.
package features_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"

	"github.com/cucumber/godog"
	"gopkg.in/yaml.v3"

	"github.com/francurieses/claudia-5gc/nf/pcf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/types"
)

// ---- container parser -------------------------------------------------------

// ueLVE splits b into the value of its leading 2-octet length and the rest.
func ueLVE(b []byte, what string) (value, rest []byte, err error) {
	if len(b) < 2 {
		return nil, nil, fmt.Errorf("%s: %d octets left, no length field", what, len(b))
	}
	n := int(binary.BigEndian.Uint16(b))
	if n > len(b)-2 {
		return nil, nil, fmt.Errorf("%s: length %d, only %d octets left", what, n, len(b)-2)
	}
	return b[2 : 2+n], b[2+n:], nil
}

// ueOnly is ueLVE for a field that must fill b exactly.
func ueOnly(b []byte, what string) ([]byte, error) {
	v, rest, err := ueLVE(b, what)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%s: %d octets after it", what, len(rest))
	}
	return v, nil
}

type ueDecodedRule struct {
	precedence int
	td         []byte
}

// ueDecodeRules returns the URSP rules of a MANAGE UE POLICY COMMAND that holds
// one sublist of PLMN 001/01 with one instruction and one URSP part.
func ueDecodeRules(b []byte) ([]ueDecodedRule, error) {
	if len(b) < 2 || b[1] != 0x01 {
		return nil, fmt.Errorf("not a MANAGE UE POLICY COMMAND: %x", b)
	}
	list, err := ueOnly(b[2:], "section management list")
	if err != nil {
		return nil, err
	}
	sublist, err := ueOnly(list, "sublist")
	if err != nil {
		return nil, err
	}
	if len(sublist) < 3 || !bytes.Equal(sublist[:3], []byte{0x00, 0xF1, 0x10}) {
		return nil, fmt.Errorf("sublist PLMN is not 001/01: %x", sublist)
	}
	instruction, err := ueOnly(sublist[3:], "instruction")
	if err != nil {
		return nil, err
	}
	if len(instruction) < 2 {
		return nil, errors.New("instruction without UPSC")
	}
	part, err := ueOnly(instruction[2:], "UE policy part")
	if err != nil {
		return nil, err
	}
	if len(part) < 1 || part[0] != 0x01 {
		return nil, fmt.Errorf("UE policy part is not of type URSP: %x", part)
	}
	var out []ueDecodedRule
	for rest := part[1:]; len(rest) > 0; {
		var rule []byte
		if rule, rest, err = ueLVE(rest, "URSP rule"); err != nil {
			return nil, err
		}
		if len(rule) < 1 {
			return nil, errors.New("empty URSP rule")
		}
		td, after, err := ueLVE(rule[1:], "traffic descriptor")
		if err != nil {
			return nil, err
		}
		rsds, err := ueOnly(after, "route selection descriptor list")
		if err != nil {
			return nil, err
		}
		if len(td) == 0 || len(rsds) == 0 {
			return nil, fmt.Errorf("URSP rule without traffic or route descriptor: %x", rule)
		}
		out = append(out, ueDecodedRule{precedence: int(rule[0]), td: td})
	}
	return out, nil
}

// uePushedRules decodes the container of the first Transfer.
func (w *world) uePushedRules() ([]ueDecodedRule, error) {
	tr, err := w.ueWaitTransfers(1)
	if err != nil {
		return nil, err
	}
	return ueDecodeRules(tr[0].nas)
}

// ue201Rules decodes the uePolicy of the 201.
func (w *world) ue201Rules() ([]ueDecodedRule, error) {
	s, ok := w.obj["uePolicy"].(string)
	if !ok {
		return nil, fmt.Errorf("201 body has no uePolicy: %s", w.body)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("uePolicy is not base64: %w", err)
	}
	return ueDecodeRules(raw)
}

func ueCheckPrecedences(rules []ueDecodedRule, want string) error {
	got := make([]string, 0, len(rules))
	for _, r := range rules {
		got = append(got, strconv.Itoa(r.precedence))
	}
	if strings.Join(got, ",") != want {
		return fmt.Errorf("URSP rules have precedence %q, want %q", strings.Join(got, ","), want)
	}
	return nil
}

func ueCheckDescriptor(rules []ueDecodedRule, precedence int, want string) error {
	for _, r := range rules {
		if r.precedence == precedence {
			if got := hex.EncodeToString(r.td); got != want {
				return fmt.Errorf("traffic descriptor of precedence %d is %s, want %s", precedence, got, want)
			}
			return nil
		}
	}
	return fmt.Errorf("no URSP rule of precedence %d", precedence)
}

// ---- configuration and UDR override -----------------------------------------

// ueParseDescriptor reads a descriptor as the PCF reads its configuration.
func ueParseDescriptor(precedence int, descriptor string) (config.URSPRuleConfig, error) {
	var rule config.URSPRuleConfig
	dec := yaml.NewDecoder(strings.NewReader("traffic_descriptor: " + descriptor))
	dec.KnownFields(true)
	if err := dec.Decode(&rule); err != nil {
		return rule, fmt.Errorf("traffic descriptor %q: %w", descriptor, err)
	}
	dnn := "internet"
	rule.Precedence = uint8(precedence)
	rule.RouteDescriptors = []config.URSPRouteDescriptorConfig{{Precedence: 1, DNN: &dnn}}
	return rule, nil
}

// ueAddRule adds a configured rule; the list is kept in precedence order.
func (w *world) ueAddRule(precedence int, descriptor string) error {
	rule, err := ueParseDescriptor(precedence, descriptor)
	if err != nil {
		return err
	}
	rules := w.cfg.DefaultURSP.Rules
	i := slices.IndexFunc(rules, func(r config.URSPRuleConfig) bool { return r.Precedence > rule.Precedence })
	if i < 0 {
		i = len(rules)
	}
	w.cfg.DefaultURSP.Rules = slices.Insert(rules, i, rule)
	return nil
}

// ueUDRRule replaces the mock UDR by one whose override is a single rule with
// the given traffic descriptor, in the types.URSPRule JSON form.
func (w *world) ueUDRRule(precedence int, descriptor string) error {
	var td map[string]any
	if err := yaml.Unmarshal([]byte(descriptor), &td); err != nil {
		return fmt.Errorf("traffic descriptor %q: %w", descriptor, err)
	}
	raw, err := json.Marshal(map[string]any{
		"precedence":            precedence,
		"traffic_descriptor":    td,
		"route_sel_descriptors": []any{map[string]any{"precedence": 1, "dnn": "ims"}},
	})
	if err != nil {
		return err
	}
	var rule types.URSPRule
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rule); err != nil {
		return fmt.Errorf("URSP rule %s: %w", raw, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /nudr-dr/v2/policy-data/ues/{ueId}/ue-policy-set",
		func(rw http.ResponseWriter, r *http.Request) {
			if r.PathValue("ueId") != testSUPI {
				udrProblem(rw, http.StatusNotFound, "DATA_NOT_FOUND")
				return
			}
			udrJSON(rw, types.PolicySubscription{ID: "ue-set", SUPI: testSUPI, Rules: []types.URSPRule{rule}})
		})
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	w.udr.close()
	w.udr = &udrMock{srv: srv, supi: testSUPI}
	return nil
}

// ---- logs -------------------------------------------------------------------

func (w *world) ueWarnRuleLeftOut(precedence int) error {
	return ueEventually(ueWait, func() error {
		recs, err := w.logRecords()
		if err != nil {
			return err
		}
		for _, r := range recs {
			reason, _ := r["reason"].(string)
			if r["level"] == "WARN" && r["result"] == "REJECT" &&
				r["precedence"] == float64(precedence) && reason != "" {
				return nil
			}
		}
		return fmt.Errorf("no WARN REJECT with a reason for the URSP rule of precedence %d", precedence)
	})
}

// ---- registration -----------------------------------------------------------

func registerURSPTrafficDescriptorSteps(sc *godog.ScenarioContext, w *world) {
	sc.Step(`^the configured URSP rules also hold precedence (\d+) with traffic descriptor '(.*)'$`, w.ueAddRule)
	sc.Step(`^the mock UDR holds a URSP override for the SUPI whose only rule has precedence (\d+) and traffic descriptor '(.*)'$`, w.ueUDRRule)
	sc.Step(`^the pushed UE policy holds URSP rules with precedence "([^"]*)" in this order$`, func(want string) error {
		rules, err := w.uePushedRules()
		if err != nil {
			return err
		}
		return ueCheckPrecedences(rules, want)
	})
	sc.Step(`^the pushed URSP rule of precedence (\d+) has traffic descriptor "([0-9a-f]+)"$`, func(precedence int, want string) error {
		rules, err := w.uePushedRules()
		if err != nil {
			return err
		}
		return ueCheckDescriptor(rules, precedence, want)
	})
	sc.Step(`^the 201 uePolicy holds URSP rules with precedence "([^"]*)" in this order$`, func(want string) error {
		rules, err := w.ue201Rules()
		if err != nil {
			return err
		}
		return ueCheckPrecedences(rules, want)
	})
	sc.Step(`^the 201 uePolicy URSP rule of precedence (\d+) has traffic descriptor "([0-9a-f]+)"$`, func(precedence int, want string) error {
		rules, err := w.ue201Rules()
		if err != nil {
			return err
		}
		return ueCheckDescriptor(rules, precedence, want)
	})
	sc.Step(`^the PCF logs a WARN with result "REJECT" and a reason for the URSP rule of precedence (\d+)$`, w.ueWarnRuleLeftOut)
}
