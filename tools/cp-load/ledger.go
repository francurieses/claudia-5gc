package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// ledger rebuilds the contexts held by NFs that expose no gauge (PCF, UDM) from their own
// "created" and "deleted" log lines, by context identity.
type ledger struct {
	created map[string]int
	open    map[string]map[string]string // kind -> id -> SUPI (may be empty)
	bad     int
}

type ledgerLine struct {
	Msg    string `json:"msg"`
	SUPI   string `json:"supi"`
	SMPol  string `json:"smPolicyId"`
	AMPol  string `json:"pol_asso_id"`
	SDM    string `json:"subscription_id"`
	Result string `json:"result"`
}

// ledgerKinds are the context kinds a run must have seen created.
var ledgerKinds = []string{"pcf_sm_policy", "pcf_am_policy", "udm_sdm_subscription", "udm_amf_registration"}

// readLedger reads log lines; contexts of a SUPI outside prefix are ignored (the lab's own UEs).
func readLedger(r io.Reader, prefix string) (*ledger, error) {
	l := &ledger{created: map[string]int{}, open: map[string]map[string]string{}}
	for _, k := range ledgerKinds {
		l.open[k] = map[string]string{}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e ledgerLine
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			l.bad++
			continue
		}
		if e.SUPI != "" && !strings.HasPrefix(e.SUPI, prefix) {
			continue
		}
		switch e.Msg {
		case "SmPolicyControl_Create responded":
			if e.Result == "OK" {
				l.add("pcf_sm_policy", e.SMPol, e.SUPI)
			}
		case "SmPolicyControl_Delete":
			delete(l.open["pcf_sm_policy"], e.SMPol)
		case "AM policy association created":
			l.add("pcf_am_policy", e.AMPol, e.SUPI)
		case "AM policy association deleted":
			delete(l.open["pcf_am_policy"], e.AMPol)
		case "SDM subscription created":
			l.add("udm_sdm_subscription", e.SDM, e.SUPI)
		case "SDM subscription deleted":
			delete(l.open["udm_sdm_subscription"], e.SDM)
		case "AMF registered at UDM":
			l.add("udm_amf_registration", e.SUPI, e.SUPI)
		case "AMF deregistered at UDM":
			delete(l.open["udm_amf_registration"], e.SUPI)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cp-load: ledger: %w", err)
	}
	return l, nil
}

func (l *ledger) add(kind, id, supi string) {
	if id == "" {
		l.bad++
		return
	}
	l.created[kind]++
	l.open[kind][id] = supi
}

func readLedgerFile(path, prefix string) (*ledger, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("cp-load: ledger: %w", err)
	}
	defer func() { _ = f.Close() }()
	return readLedger(f, prefix)
}
