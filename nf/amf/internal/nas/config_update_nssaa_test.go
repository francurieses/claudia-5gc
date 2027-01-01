package nasmsg

// config_update_nssaa_test.go - NSSAA after a subscribed NSSAI change: the UE
// capability, and Pending NSSAI of the ACCEPT against the slices authenticated
// after REGISTRATION COMPLETE.
// Ref: TS 23.501 §5.15.10; TS 24.501 §5.4.7.1, §5.5.1.3.4

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

func subjectToNSSAA(s amfctx.SNSSAISubscribed) amfctx.SNSSAISubscribed {
	s.SubjectToNSSAA = true
	return s
}

func newNSSAAEnv(t *testing.T, capable bool, subscribed ...amfctx.SNSSAISubscribed) *cucEnv {
	t.Helper()
	e := newCUCEnv(t, amfctx.CMConnected, true, subscribed...)
	e.h.reg.WithNSSAA(&nssaaScript{})
	e.ue.Capability5GMM = &nas.FiveGMMCapability{NSSAA: capable}
	return e
}

// update sends a mobility update: optional 5GMM capability value and optional
// Requested NSSAI (SST 1, the given SDs).
func (e *cucEnv) update(t *testing.T, capability []byte, sds ...byte) {
	t.Helper()
	tmsi := e.ue.GUTI.TMSI
	body := []byte{0x12, 0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0x02, 0x00, 0x01,
		byte(tmsi >> 24), byte(tmsi >> 16), byte(tmsi >> 8), byte(tmsi)}
	if capability != nil {
		body = append(append(body, 0x10, byte(len(capability))), capability...)
	}
	body = append(body, 0x2e, 0x02, 0xe0, 0x60)
	if len(sds) > 0 {
		body = append(body, 0x2f, byte(5*len(sds)))
		for _, sd := range sds {
			body = append(body, 0x04, 0x01, 0x00, 0x00, sd)
		}
	}
	e.uplink(t, nas.MsgTypeRegistrationRequest, body...)
}

// nssaiHex renders the NSSAI of SST 1 slices with the given SDs.
func nssaiHex(n *nas.NSSAI) string {
	if n == nil {
		return ""
	}
	var s string
	for _, x := range n.SNSSAIs {
		s += fmt.Sprintf("%02x%06x", x.SST, x.SD)
	}
	return s
}

func (e *cucEnv) commands(t *testing.T) int {
	t.Helper()
	return len(e.next(t, nas.MsgTypeNetworkSliceSpecificAuthCommand))
}

// allCommands counts every NSSAA COMMAND sent so far (next() consumes them).
func (e *cucEnv) allCommands(t *testing.T) int {
	t.Helper()
	seen := e.seen
	e.seen = 0
	n := e.commands(t)
	e.seen = seen
	return n
}

// assertAccept checks Allowed, Pending, rejected NSSAI and the "NSSAA to be
// performed" indicator, then completes and counts the NSSAA COMMANDs.
func (e *cucEnv) assertAccept(t *testing.T, ra *nas.RegistrationAccept, allowed, pending, rejected string) {
	t.Helper()
	indicator := allowed == "" && pending != ""
	if got := nssaiHex(ra.AllowedNSSAI); got != allowed {
		t.Errorf("allowed=%q want %q", got, allowed)
	}
	if got := nssaiHex(ra.PendingNSSAI); got != pending {
		t.Errorf("pending=%q want %q", got, pending)
	}
	if got := hex.EncodeToString(ra.RejectedNSSAI); got != rejected {
		t.Errorf("rejected=%q want %q", got, rejected)
	}
	if got := ra.RegistrationResult&0x10 != 0; got != indicator {
		t.Errorf("NSSAA to be performed=%v want %v", got, indicator)
	}
	if n := e.allCommands(t); n != 0 {
		t.Errorf("%d NSSAA COMMAND before REGISTRATION COMPLETE", n)
	}
	e.uplink(t, nas.MsgTypeRegistrationComplete)
	cmds := e.next(t, nas.MsgTypeNetworkSliceSpecificAuthCommand)
	if want := map[bool]int{true: 1, false: 0}[pending != ""]; len(cmds) != want {
		t.Errorf("%d NSSAA COMMAND after COMPLETE, want %d", len(cmds), want)
	}
	// The COMMAND authenticates the first announced slice: S-NSSAI as LV.
	for _, c := range cmds {
		if got := hex.EncodeToString(c); pending != "" && !strings.HasPrefix(got, "04"+pending[:8]) {
			t.Errorf("COMMAND=%s want S-NSSAI %s", got, pending[:8])
		}
	}
}

const (
	s1Hex, s2Hex, s3Hex = "01000001", "01000002", "01000003"
)

func TestNoNSSAACommandForIncapableUE(t *testing.T) {
	t.Run("CONFIGURATION UPDATE COMPLETE", func(t *testing.T) {
		for _, capable := range []bool{true, false} {
			e := newNSSAAEnv(t, capable, slice1, subjectToNSSAA(slice2))
			e.change()
			e.uplink(t, nas.MsgTypeConfigurationUpdateComplete)
			want := map[bool]int{true: 1, false: 0}[capable]
			if n := e.commands(t); n != want || len(e.ue.PendingNSSAA) != want {
				t.Errorf("capable=%v: %d COMMAND, pending=%v", capable, n, e.ue.PendingNSSAA)
			}
			if !slices.Equal(e.s.n2Release, []uint8{2}) {
				t.Errorf("capable=%v: release=%v", capable, e.s.n2Release)
			}
		}
	})
	t.Run("periodic update", func(t *testing.T) {
		e := newNSSAAEnv(t, false, slice1, subjectToNSSAA(slice2))
		e.change()
		e.next(t, nas.MsgTypeRegistrationAccept)
		e.registration(t, 2)
		e.assertAccept(t, e.accept(t), s1Hex, "", "")
	})
	// Requested NSSAA slice: rejected "not available in the current PLMN or SNPN".
	for _, tc := range []struct {
		name string
		sds  []byte
	}{{"requested with an allowed slice", []byte{1, 3}}, {"requested alone", []byte{3}}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNSSAAEnv(t, false, slice1, subjectToNSSAA(slice3))
			e.change()
			e.next(t, nas.MsgTypeRegistrationAccept)
			e.update(t, nil, tc.sds...)
			e.assertAccept(t, e.accept(t), s1Hex, "", "40"+s3Hex)
		})
	}
	t.Run("ER-NSSAI", func(t *testing.T) {
		e := newNSSAAEnv(t, false, slice1, subjectToNSSAA(slice3))
		e.change()
		e.next(t, nas.MsgTypeRegistrationAccept)
		e.update(t, []byte{0x00, 0x00, 0x10}, 1, 3)
		ra := e.accept(t)
		want := nas.ExtendedRejectedNSSAIFromList([]nas.RejectedSNSSAI{{
			Cause: nas.RejectedCauseNotAvailableInPLMN, SNSSAI: nas.SNSSAI{SST: 1, SD: 3}}})
		if !reflect.DeepEqual(ra.ExtendedRejectedNSSAI, want) {
			t.Errorf("extended rejected=%+v", ra.ExtendedRejectedNSSAI)
		}
		e.assertAccept(t, ra, s1Hex, "", "")
	})
}

func TestUpdateAcceptAnnouncesPendingNSSAA(t *testing.T) {
	for _, tc := range []struct {
		name      string
		slice     amfctx.SNSSAISubscribed // NSSAA-subject, besides slice1
		sds       []byte
		announced string
	}{
		{"periodic, slice now subject to NSSAA", slice2, nil, s2Hex},
		{"requested, slice now subject to NSSAA", slice2, []byte{1, 2}, s2Hex},
		{"not requested but removed for NSSAA", slice2, []byte{1}, s2Hex},
		{"requested, never allowed before", slice3, []byte{1, 3}, s3Hex},
		{"never allowed, not requested", slice3, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNSSAAEnv(t, true, slice1, subjectToNSSAA(tc.slice))
			e.change()
			e.next(t, nas.MsgTypeRegistrationAccept)
			e.update(t, nil, tc.sds...)
			e.assertAccept(t, e.accept(t), s1Hex, tc.announced, "")
		})
	}
}

// An EAP-failed slice is neither pending nor authenticated again.
func TestUpdateDoesNotRequeueFailedNSSAA(t *testing.T) {
	e := newNSSAAEnv(t, true, slice1, subjectToNSSAA(slice2))
	e.ue.RejectedNSSAI = []amfctx.SNSSAISubscribed{slice2}
	e.change()
	e.next(t, nas.MsgTypeRegistrationAccept)
	e.update(t, nil, 1, 2)
	e.assertAccept(t, e.accept(t), s1Hex, "", "42"+s2Hex)
}

// A slice PENDING after an AAA failure is retried only after the COMPLETE.
func TestUpdateRetriesPendingNSSAAAfterComplete(t *testing.T) {
	e := newNSSAAEnv(t, true, slice1, subjectToNSSAA(slice2))
	e.change()
	e.ue.NSSAAPendingStatus = []amfctx.SNSSAISubscribed{subjectToNSSAA(slice2)}
	e.next(t, nas.MsgTypeRegistrationAccept)
	e.registration(t, 2)
	e.assertAccept(t, e.accept(t), s1Hex, s2Hex, "")
}

// reauthenticate answers the SECURITY MODE COMMAND of a re-authenticated
// registration with a pending update.
func (e *cucEnv) reauthenticate(t *testing.T, isUpdate bool) *nas.RegistrationAccept {
	t.Helper()
	e.ue.StopUCUTimer()
	e.ue.SetLastRegRequest([]byte{1}, isUpdate)
	e.ue.SetRegStage(amfctx.RegStageSMC)
	e.next(t, nas.MsgTypeRegistrationAccept)
	e.uplink(t, nas.MsgTypeSecurityModeComplete)
	return e.accept(t)
}

func TestReauthenticationAnnouncesPendingNSSAA(t *testing.T) {
	for _, tc := range []struct {
		name     string
		isUpdate bool
		capable  bool
		pending  string
	}{
		{"update", true, true, s2Hex},
		{"update, incapable UE", true, false, ""},
		// Initial registration: only what the initial selection produced.
		{"initial registration", false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newNSSAAEnv(t, tc.capable, slice1, subjectToNSSAA(slice2))
			e.udm.sub.DefaultNSSAI = []amfctx.SNSSAISubscribed{slice1}
			e.change()
			e.ue.RequestedNSSAI = nil
			e.assertAccept(t, e.reauthenticate(t, tc.isUpdate), s1Hex, tc.pending, "")
		})
	}
}
