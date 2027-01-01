package nasmsg

// Congestion back-off for REGISTRATION REQUEST during AMF overload.
// Ref: TS 24.501 §5.3.9, §5.5.1.2.5, §5.5.1.3.5; docs/procedures/OverloadControl.md
// §9 (T7-T12).

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/nf/amf/internal/overload"
	"github.com/francurieses/claudia-5gc/shared/nas"
	"github.com/francurieses/claudia-5gc/shared/observability/metrics"
)

type ovlSender struct {
	regAudSender
	released []int64 // NGAP cause values of UE CONTEXT RELEASE COMMAND
	failDL   bool
}

func (s *ovlSender) SendDownlinkNASTransport(ue *amfctx.UEContext, pdu []byte) error {
	if s.failDL {
		return errors.New("downlink failed")
	}
	return s.regAudSender.SendDownlinkNASTransport(ue, pdu)
}

func (s *ovlSender) SendUEContextReleaseCommandForUE(_ *amfctx.UEContext, _ int, v int64) error {
	s.released = append(s.released, v)
	return nil
}

type ovlNASEnv struct {
	h    *Handler
	mgr  *amfctx.Manager
	ue   *amfctx.UEContext // registered context with an active security context
	s    *ovlSender
	ausf *regAudAUSF
}

func newOvlNASEnv(t *testing.T, active bool) *ovlNASEnv {
	t.Helper()
	ausf := &regAudAUSF{}
	_, reg, mgr, ue, _ := newRegAudHandler(t, ausf, regAudUDM{})
	s := &ovlSender{}
	h := NewHandler(s, reg, newTestHandler(&fakeSender{}).logger)
	c, err := overload.New(overload.Config{StartThreshold: 10, StopThreshold: 4},
		overload.WithRandom(func(int) int { return 0 }))
	if err != nil {
		t.Fatal(err)
	}
	if active {
		for range 10 {
			c.Observe()
		}
	}
	h.WithOverloadControl(c)
	return &ovlNASEnv{h: h, mgr: mgr, ue: ue, s: s, ausf: ausf}
}

func (e *ovlNASEnv) fresh() *amfctx.UEContext {
	ue := e.mgr.AllocateUEContext(2)
	ue.GNBAddr = "10.0.0.1:38412"
	return ue
}

// deliver handles pdu as if it arrived in an INITIAL UE MESSAGE with cause.
func (e *ovlNASEnv) deliver(ue *amfctx.UEContext, pdu []byte, cause *int64) {
	ue.NASInitialUEMessage = &amfctx.InitialUEMessageInfo{RRCCause: cause}
	_ = e.h.HandleNASMessage(context.Background(), ue, pdu)
	ue.NASInitialUEMessage = nil
}

func (e *ovlNASEnv) registered() {
	e.ue.TransitionTo(amfctx.GMMRegistered)
}

// protected builds an integrity protected and ciphered REGISTRATION REQUEST.
func protected(t *testing.T, ue *amfctx.UEContext, regType byte) []byte {
	t.Helper()
	return buildULSecuredPDU(t, ue, nas.MsgTypeRegistrationRequest, regReqWithCap(t, regType, "")[3:])
}

func rejected22(pdu []byte) bool {
	return len(pdu) >= 4 && pdu[1] == 0 && pdu[2] == byte(nas.MsgTypeRegistrationReject) && pdu[3] == 22
}

func cause(v int64) *int64 { return &v }

// T7: SUCI registration while overloaded: plain #22 + T3346, no AUSF call, N2
// released, context removed.
func TestOverloadRejectSUCI(t *testing.T) {
	e := newOvlNASEnv(t, true)
	ue := e.fresh()
	m := metrics.ProcedureTotal.WithLabelValues("AMF", "InitialRegistration", "REJECT")
	c := metrics.AMFOverloadRejectsTotal.WithLabelValues("InitialRegistration")
	before, beforeC := testutil.ToFloat64(m), testutil.ToFloat64(c)
	e.deliver(ue, regTmrSUCIRegRequest(), cause(3))
	want := []byte{0x7e, 0x00, 0x44, 0x16, 0x5f, 0x01, 0x2f} // 15 min
	if len(e.s.dl) != 1 || string(e.s.dl[0]) != string(want) {
		t.Fatalf("DL = %x, want %x", e.s.dl, want)
	}
	if len(e.ausf.ids) != 0 {
		t.Error("AUSF contacted")
	}
	if len(e.s.released) != 1 || e.s.released[0] != ngapCauseNasNormalRelease || !ue.PendingRemoval {
		t.Errorf("release = %v, pending removal = %v", e.s.released, ue.PendingRemoval)
	}
	if got := testutil.ToFloat64(m) - before; got != 1 {
		t.Errorf("REJECT counted %v times", got)
	}
	if got := testutil.ToFloat64(c) - beforeC; got != 1 {
		t.Errorf("congestion reject counted %v times", got)
	}
}

// T8: verified periodic / mobility / initial GUTI registration: protected #22,
// context kept, mobile reachable hint set.
func TestOverloadRejectVerifiedKeepsContext(t *testing.T) {
	for name, regType := range map[string]byte{"initial": 1, "mobility": 2, "periodic": 3} {
		t.Run(name, func(t *testing.T) {
			e := newOvlNASEnv(t, true)
			e.registered()
			keys := string(e.ue.SecurityCtx.KNASint)
			e.deliver(e.ue, protected(t, e.ue, regType), nil)
			if len(e.s.dl) != 1 || e.s.dl[0][1] != byte(nas.SecurityHeaderIntegrityProtectedAndCiphered) {
				t.Fatalf("DL = %x, want one protected message", e.s.dl)
			}
			plain := decipherDLPDU(t, e.ue, 0, e.s.dl[0])
			if !rejected22(plain) {
				t.Fatalf("inner = %x", plain)
			}
			if e.ue.PendingRemoval || len(e.s.released) != 1 {
				t.Errorf("context not kept: pending=%v released=%v", e.ue.PendingRemoval, e.s.released)
			}
			if e.ue.State != amfctx.GMMRegistered || !e.ue.SecurityCtx.Active || string(e.ue.SecurityCtx.KNASint) != keys {
				t.Error("context changed")
			}
			if e.ue.OverloadBackoff != 15*time.Minute {
				t.Errorf("hint = %s", e.ue.OverloadBackoff)
			}
			if len(e.ausf.ids) != 0 {
				t.Error("AUSF contacted")
			}
		})
	}
}

// T9: integrity failure on a REGISTERED context: plain #22, context and hint
// unchanged.
func TestOverloadRejectIntegrityFailureKeepsContext(t *testing.T) {
	e := newOvlNASEnv(t, true)
	e.registered()
	e.ue.OverloadBackoff = 20 * time.Minute
	pdu := protected(t, e.ue, 3)
	pdu[2] ^= 0xff // break the MAC
	// Force an integrity-only header so that the body stays readable.
	plainReq := regReqWithCap(t, 3, "")
	pdu = append([]byte{0x7e, 0x01, 1, 2, 3, 4, 0}, plainReq...)
	before := e.ue.SecurityCtx
	sent := e.ue.T3512SentSecs
	e.deliver(e.ue, pdu, nil)
	if len(e.s.dl) != 1 || !rejected22(e.s.dl[0]) {
		t.Fatalf("DL = %x, want plain #22", e.s.dl)
	}
	if e.ue.PendingRemoval || e.ue.State != amfctx.GMMRegistered || e.ue.OverloadBackoff != 20*time.Minute ||
		e.ue.SecurityCtx.UplinkCount != before.UplinkCount || e.ue.SecurityCtx.DownlinkCount != before.DownlinkCount ||
		e.ue.T3512SentSecs != sent || e.ue.RegStage() != amfctx.RegStageNone {
		t.Errorf("context changed: %+v", e.ue.SecurityCtx)
	}
}

// T10: exemptions of TS 24.501 §5.3.9, and the causes that are rejected.
func TestOverloadExemptions(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cause   *int64
		regType byte
		reject  bool
	}{
		{"emergency cause", cause(0), 1, false},
		{"highPriorityAccess", cause(1), 1, false},
		{"mt-Access", cause(2), 1, false},
		{"mps", cause(8), 1, false},
		{"mcs", cause(9), 1, false},
		{"emergency registration", cause(3), 4, false},
		{"mo-Signalling", cause(3), 1, true},
		{"mo-Data", cause(4), 1, true},
		{"notAvailable", cause(10), 1, true},
		{"mo-ExceptionData", cause(11), 1, true},
		{"absent", nil, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newOvlNASEnv(t, true)
			pdu := regTmrSUCIRegRequest()
			pdu[3] = 0x70 | tc.regType
			e.deliver(e.fresh(), pdu, tc.cause)
			got := len(e.s.dl) > 0 && rejected22(e.s.dl[0])
			if got != tc.reject {
				t.Fatalf("rejected = %v, want %v (DL %x)", got, tc.reject, e.s.dl)
			}
			// Exempt means processed (AUSF called), not silently dropped.
			if processed := len(e.ausf.ids) == 1; processed == tc.reject {
				t.Fatalf("processed = %v, want %v (DL %x)", processed, !tc.reject, e.s.dl)
			}
		})
	}
}

// T10 / T11: existing N1 connection, registration in progress, not overloaded.
func TestOverloadNotApplied(t *testing.T) {
	ctx := context.Background()
	t.Run("existing N1 connection", func(t *testing.T) {
		e := newOvlNASEnv(t, true)
		_ = e.h.HandleNASMessage(ctx, e.fresh(), regTmrSUCIRegRequest())
		if len(e.ausf.ids) != 1 {
			t.Fatalf("not processed: DL %x", e.s.dl)
		}
	})
	// TS 23.501 §5.19.7.2: a mobility update of a CM-CONNECTED UE is not rejected.
	t.Run("CM-CONNECTED mobility update", func(t *testing.T) {
		e := newOvlNASEnv(t, true)
		e.registered()
		_ = e.h.HandleNASMessage(ctx, e.ue, protected(t, e.ue, 2))
		if len(e.s.dl) != 1 {
			t.Fatalf("DL = %x, want one message", e.s.dl)
		}
		if plain := decipherDLPDU(t, e.ue, 0, e.s.dl[0]); plain[2] != byte(nas.MsgTypeRegistrationAccept) {
			t.Fatalf("inner = %x, want REGISTRATION ACCEPT", plain)
		}
	})
	t.Run("registration in progress", func(t *testing.T) {
		e := newOvlNASEnv(t, true)
		ue := e.fresh()
		ue.SetRegStage(amfctx.RegStageAuth)
		e.deliver(ue, regTmrSUCIRegRequest(), nil)
		if len(e.ausf.ids) != 1 || (len(e.s.dl) > 0 && rejected22(e.s.dl[0])) {
			t.Fatalf("not processed: AUSF %v, DL %x", e.ausf.ids, e.s.dl)
		}
	})
	t.Run("common procedure initiated", func(t *testing.T) {
		e := newOvlNASEnv(t, true)
		ue := e.fresh()
		ue.TransitionTo(amfctx.GMMCommonProcedureInitiated)
		e.deliver(ue, regTmrSUCIRegRequest(), nil)
		if len(e.ausf.ids) != 1 || (len(e.s.dl) > 0 && rejected22(e.s.dl[0])) {
			t.Fatalf("not processed: AUSF %v, DL %x", e.ausf.ids, e.s.dl)
		}
	})
	t.Run("not overloaded", func(t *testing.T) {
		e := newOvlNASEnv(t, false)
		e.deliver(e.fresh(), regTmrSUCIRegRequest(), nil)
		if len(e.ausf.ids) != 1 {
			t.Fatalf("not processed: DL %x", e.s.dl)
		}
	})
}

// A verified message on a returning UE clears the mobile reachable hint.
func TestOverloadHintClearedWhenUEReturns(t *testing.T) {
	e := newOvlNASEnv(t, false)
	e.registered()
	e.ue.OverloadBackoff = 15 * time.Minute
	e.deliver(e.ue, protected(t, e.ue, 3), nil)
	if e.ue.OverloadBackoff != 0 {
		t.Fatalf("hint = %s", e.ue.OverloadBackoff)
	}
}

// T11: SERVICE REQUEST and DEREGISTRATION REQUEST are not rejected (design D10).
func TestOverloadOtherMessagesNotRejected(t *testing.T) {
	for name, tc := range map[string]struct {
		mt   nas.MessageType
		body []byte
		want nas.MessageType
	}{
		"service request": {nas.MsgTypeServiceRequest,
			[]byte{0x00, 0x00, 0x07, 0xf4, 0x00, 0x41, 0x00, 0x00, 0x00, 0x01}, nas.MsgTypeServiceAccept},
		"deregistration": {nas.MsgTypeDeregistrationRequestUE, []byte{0x01, 0x00, 0x0b, 0xf2,
			0x00, 0xf1, 0x10, 0x02, 0x00, 0x41, 0x00, 0x00, 0x00, 0x01}, nas.MsgTypeDeregistrationAcceptUE},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOvlNASEnv(t, true)
			e.registered()
			e.deliver(e.ue, buildULSecuredPDU(t, e.ue, tc.mt, tc.body), nil)
			if len(e.s.dl) != 1 {
				t.Fatalf("DL = %x", e.s.dl)
			}
			plain := decipherDLPDU(t, e.ue, 0, e.s.dl[0])
			if plain[2] != byte(tc.want) {
				t.Fatalf("inner = %x, want message type %#x", plain, tc.want)
			}
		})
	}
}

// A failed downlink send still releases N2 (and removes a context that is not
// kept) and returns the error.
func TestOverloadRejectSendFailureStillReleases(t *testing.T) {
	for _, registered := range []bool{false, true} {
		e := newOvlNASEnv(t, true)
		e.s.failDL = true
		ue := e.fresh()
		pdu := regTmrSUCIRegRequest()
		if registered {
			e.registered()
			ue, pdu = e.ue, protected(t, e.ue, 3)
		}
		ue.NASInitialUEMessage = &amfctx.InitialUEMessageInfo{}
		if err := e.h.HandleNASMessage(context.Background(), ue, pdu); err == nil {
			t.Errorf("registered=%v: send error not returned", registered)
		}
		if len(e.s.released) != 1 || ue.PendingRemoval == registered {
			t.Errorf("registered=%v: released=%v pending removal=%v", registered, e.s.released, ue.PendingRemoval)
		}
		if ue.OverloadBackoff != 0 {
			t.Errorf("registered=%v: back-off hint set for an unsent reject", registered)
		}
	}
}

func TestOverloadRejectLogHasCorrelationID(t *testing.T) {
	e := newOvlNASEnv(t, true)
	var buf bytes.Buffer
	e.h.logger = slog.New(slog.NewJSONHandler(&buf, nil))
	ue := e.fresh()
	e.deliver(ue, regTmrSUCIRegRequest(), nil)
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, "congestion: sending REGISTRATION REJECT") {
			if !strings.Contains(line, `"correlation_id":"init-reg-2"`) {
				t.Errorf("log = %s", line)
			}
			return
		}
	}
	t.Fatalf("no reject log in %s", buf.String())
}
