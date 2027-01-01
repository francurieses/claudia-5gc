package nasmsg

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/procedures"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

// TestNASKeysNeverLogged captures every log line, at DEBUG, of registration
// through authentication and security mode control: no key field name and no
// key value may appear. Ref: TS 33.501 §6.2.
func TestNASKeysNeverLogged(t *testing.T) {
	var logs bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	prev := slog.Default()
	slog.SetDefault(lg)
	t.Cleanup(func() { slog.SetDefault(prev) })

	mgr := amfctx.NewManager(amfctx.AMFIdentity{MCC: "001", MNC: "01", AMFRegionID: 2, AMFID: 1}, nil, nil, lg)
	reg := procedures.NewRegistrationHandler(mgr, &regTmrAUSF{},
		regAudUDM{allowed: []amfctx.SNSSAISubscribed{{SST: 1}}}, nil, "nf", "001", "01", lg)
	s := &regTmrSender{}
	h := NewHandler(s, reg, lg)
	h.SetTimerSchedulerForTest((&fakeClock{}).after)
	ue := mgr.AllocateUEContext(1)
	ue.RANUENGAPId = 1
	ue.CMState = amfctx.CMConnected
	e := &regTmrEnv{h: h, mgr: mgr, ue: ue, s: s}
	e.toSMC(t)
	e.send(t, buildULSecuredPDU(t, ue, nas.MsgTypeSecurityModeComplete, nil))

	out := strings.ToLower(logs.String())
	if !strings.Contains(out, "securitymodecommand") {
		t.Fatal("log capture did not see the security mode procedure")
	}
	for _, field := range []string{"k_nasenc", "k_nasint", "kamf_hex", "nas keys derived"} {
		if strings.Contains(out, field) {
			t.Errorf("logs contain %q", field)
		}
	}
	for name, key := range map[string][]byte{"K_NASenc": ue.SecurityCtx.KNASenc,
		"K_NASint": ue.SecurityCtx.KNASint, "K_AMF": ue.SecurityCtx.KAMF} {
		if len(key) == 0 {
			t.Fatalf("%s not derived", name)
		}
		// slog's JSON handler writes a raw []byte as base64.
		if strings.Contains(out, hex.EncodeToString(key)) ||
			strings.Contains(logs.String(), base64.RawStdEncoding.EncodeToString(key)) {
			t.Errorf("logs contain the value of %s", name)
		}
	}
}
