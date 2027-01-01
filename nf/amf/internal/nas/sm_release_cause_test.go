package nasmsg

// sm_release_cause_test.go - the Cause of Nsmf_PDUSession_ReleaseSMContext per
// AMF trigger, one row per case of docs/procedures/PduSessionRelease.md §6
// (e4-e7 are wired in cmd/amf and tested there).
// Ref: TS 29.502 Table 6.1.6.3.8-1.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

type smRelCall struct {
	ref  string
	data SMContextReleaseData
}

// smCauseSender records every release; sendErr breaks the DL NAS send.
type smCauseSender struct {
	restartSender
	calls   chan smRelCall
	relErr  error
	sendErr error
}

func (s *smCauseSender) ReleaseSMContext(_ context.Context, ref string, data SMContextReleaseData) error {
	s.calls <- smRelCall{ref, data}
	return s.relErr
}

func (s *smCauseSender) SendDownlinkNASTransport(ue *amfctx.UEContext, pdu []byte) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	return s.restartSender.SendDownlinkNASTransport(ue, pdu)
}

func smCauseSetup(t *testing.T) (*Handler, *amfctx.UEContext, *smCauseSender) {
	t.Helper()
	h, ue, _ := upHandler(t)
	delete(ue.PDUSessions, 2)
	s := &smCauseSender{calls: make(chan smRelCall, 4)}
	h.sender = s
	h.SetPager(s)
	h.SetReleaseGuardsForTest(time.Hour, time.Hour)
	return h, ue, s
}

func ulSession(t *testing.T, h *Handler, ue *amfctx.UEContext, psi uint8, mt nas.MessageType) {
	t.Helper()
	msg := &nas.Message{Body: &nas.ULNASTransport{
		PayloadContainerType: nas.PayloadContainerTypeN1SM,
		PayloadContainer:     []byte{nas.PDGroupSessionManagement, psi, 0x01, byte(mt), 0xFF, 0xFF},
		PDUSessionID:         &psi,
	}}
	// The establishment leg after the release has no SMF create client here.
	_ = h.handleULNASTransport(context.Background(), ue, msg)
}

func networkRelease(t *testing.T, h *Handler, ue *amfctx.UEContext, cause uint8) {
	t.Helper()
	if err := h.InitiateNetworkPDUSessionRelease(context.Background(), ue, 1, cause); err != nil {
		t.Fatalf("InitiateNetworkPDUSessionRelease: %v", err)
	}
}

func oneRelease(t *testing.T, s *smCauseSender, wantCause string) {
	t.Helper()
	select {
	case c := <-s.calls:
		if c.ref != "sm-ctx-1" || c.data.Cause != wantCause {
			t.Errorf("release = %q cause %q, want sm-ctx-1 cause %q", c.ref, c.data.Cause, wantCause)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no SM context release")
	}
	select {
	case c := <-s.calls:
		t.Errorf("second release: %q cause %q", c.ref, c.data.Cause)
	case <-time.After(50 * time.Millisecond): // bounded window for async callers
	}
}

func TestSMContextReleaseCausePerCaller(t *testing.T) {
	const (
		mismatch = SMReleaseCausePDUSessionStatusMismatch
		react    = SMReleaseCauseReactivation
	)
	none := uint16(0)
	ctx := context.Background()
	nwReq := nas.Cause5GSMReactivationRequested
	regular := nas.Cause5GSMRegularDeactivation

	cases := []struct {
		name string
		run  func(t *testing.T, h *Handler, ue *amfctx.UEContext, s *smCauseSender)
		want string
	}{
		{"a1 UE reports PSI inactive", func(_ *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.releaseInactivePDUSessions(ctx, ue, &none)
		}, mismatch},
		{"a2 inactive wins over in-flight #39", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			networkRelease(t, h, ue, nwReq)
			h.releaseInactivePDUSessions(ctx, ue, &none)
		}, mismatch},
		{"b duplicate PDU session ID", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			ulSession(t, h, ue, 1, nas.MsgTypePDUSessionEstablishmentRequest)
		}, SMReleaseCauseDuplicateSessionID},
		{"c1 #39 Release Complete", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			networkRelease(t, h, ue, nwReq)
			sendReleaseComplete(t, h, ue, 1)
		}, react},
		{"c1 #39 T3592 expiry", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.SetReleaseGuardsForTest(time.Hour, time.Millisecond)
			networkRelease(t, h, ue, nwReq)
		}, react},
		{"c1 #39 paging expiry", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.SetReleaseGuardsForTest(time.Millisecond, time.Hour)
			ue.SetCMState(amfctx.CMIdle)
			networkRelease(t, h, ue, nwReq)
		}, react},
		{"c1 #39 command not sent", func(_ *testing.T, h *Handler, ue *amfctx.UEContext, s *smCauseSender) {
			s.sendErr = errors.New("no N2 association")
			h.sendQueuedRelease(ctx, ue, amfctx.PendingSMRelease{PSI: 1, Cause: nwReq})
		}, react},
		{"c1 #39 paged, queued and sent", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			ue.SetCMState(amfctx.CMIdle)
			networkRelease(t, h, ue, nwReq)
			ue.SetCMState(amfctx.CMConnected)
			h.deliverPendingSMReleases(ctx, ue)
			barrier(ue)
			sendReleaseComplete(t, h, ue, 1)
		}, react},
		{"c2 #36 Release Complete", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			networkRelease(t, h, ue, regular)
			sendReleaseComplete(t, h, ue, 1)
		}, ""},
		{"c2 #36 CM-IDLE local release", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			ue.SetCMState(amfctx.CMIdle)
			networkRelease(t, h, ue, regular)
		}, ""},
		{"d1 UDM subscription withdrawn", func(_ *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.releaseSMContexts(ctx, ue, h.logger, "UDM deregistration",
				udmSMReleaseData(DeregReasonSubscriptionWithdrawn))
		}, SMReleaseCauseSubscriptionChange},
		{"d2 UDM re-registration required", func(_ *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.releaseSMContexts(ctx, ue, h.logger, "UDM deregistration",
				udmSMReleaseData(DeregReasonReregistrationRequired))
		}, ""},
		{"d3 NW deregistration complete", func(_ *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.completeNWDeregistration(ctx, ue, h.logger)
		}, ""},
		{"e1 UE deregistration", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			msg := &nas.Message{Body: &nas.DeregistrationRequest{SwitchOff: true}}
			if err := h.handleDeregistration(ctx, ue, msg); err != nil {
				t.Fatalf("handleDeregistration: %v", err)
			}
		}, ""},
		{"e2 UE-initiated PDU session release", func(t *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			sendRelease(t, h, ue, releaseRequest(1, 1))
		}, ""},
		{"e3 displaced context", func(_ *testing.T, h *Handler, ue *amfctx.UEContext, _ *smCauseSender) {
			h.releaseDisplacedContext(ctx, ue)
		}, ""},
	}
	for _, tc := range cases {
		// An unknown SM context must be tolerated by every caller.
		for _, relErr := range []error{nil, fmt.Errorf("smf: status 404: %w", ErrSMContextNotFound)} {
			t.Run(fmt.Sprintf("%s/notFound=%v", tc.name, relErr != nil), func(t *testing.T) {
				h, ue, s := smCauseSetup(t)
				s.relErr = relErr
				tc.run(t, h, ue, s)
				oneRelease(t, s, tc.want)
			})
		}
	}
}

// The UDM-triggered de-registration carries its reason down to the release.
func TestUDMDeregistrationReleaseCause(t *testing.T) {
	for reason, want := range map[string]string{
		DeregReasonSubscriptionWithdrawn:  SMReleaseCauseSubscriptionChange,
		DeregReasonReregistrationRequired: "",
	} {
		for _, cm := range []amfctx.CMState{amfctx.CMConnected, amfctx.CMIdle} {
			e := newUDMDeregEnv(t, true, cm)
			s := &udmCauseSender{udmDeregSender: e.s}
			e.h.sender = s
			e.notify(t, reason, "3GPP_ACCESS")
			if len(s.data) != 1 || s.data[0].Cause != want {
				t.Errorf("%s cm=%v: releases = %+v, want one with cause %q", reason, cm, s.data, want)
			}
		}
	}
}

// A withdrawn subscription joining a de-registration already in flight
// (udm_dereg.go, 5GMM-DEREGISTERED-INITIATED) and the explicit one both release
// with the subscription change Cause.
func TestUDMWithdrawnCauseConnectedPaths(t *testing.T) {
	for name, state := range map[string]amfctx.GMM5State{
		"join in-flight": amfctx.GMMDeregisteredInitiated,
		"explicit":       amfctx.GMMRegistered,
	} {
		t.Run(name, func(t *testing.T) {
			e := newUDMDeregEnv(t, true, amfctx.CMConnected)
			e.ue.State = state
			s := &udmCauseSender{udmDeregSender: e.s}
			e.h.sender = s
			e.notify(t, DeregReasonSubscriptionWithdrawn, "3GPP_ACCESS")
			if len(s.data) != 1 || s.data[0].Cause != SMReleaseCauseSubscriptionChange {
				t.Errorf("releases = %+v, want one with %q", s.data, SMReleaseCauseSubscriptionChange)
			}
		})
	}
}

// The "already released" line of every caller has each JSON key once.
func TestSMContextAlreadyReleasedLogKeys(t *testing.T) {
	ctx := logging.WithCorrelationID(context.Background(), "corr-1")
	cases := map[string]func(t *testing.T, h *Handler, ue *amfctx.UEContext){
		"deregistration": func(t *testing.T, h *Handler, ue *amfctx.UEContext) {
			msg := &nas.Message{Body: &nas.DeregistrationRequest{SwitchOff: true}}
			if err := h.handleDeregistration(ctx, ue, msg); err != nil {
				t.Fatal(err)
			}
		},
		"duplicate PSI": func(t *testing.T, h *Handler, ue *amfctx.UEContext) {
			ulSession(t, h, ue, 1, nas.MsgTypePDUSessionEstablishmentRequest)
		},
		"UE release": func(t *testing.T, h *Handler, ue *amfctx.UEContext) {
			sendRelease(t, h, ue, releaseRequest(1, 1))
		},
		"displaced": func(_ *testing.T, h *Handler, ue *amfctx.UEContext) {
			h.releaseDisplacedContext(ctx, ue)
		},
		"UDM": func(_ *testing.T, h *Handler, ue *amfctx.UEContext) {
			h.releaseSMContexts(ctx, ue, h.udmDeregLogger(ue, "x", ""), "UDM deregistration",
				SMContextReleaseData{})
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			h, ue, s := smCauseSetup(t)
			s.relErr = ErrSMContextNotFound
			found := make(chan string, 4)
			base := slog.New(slog.NewJSONHandler(lineWriter{found}, nil)).With("nf", "AMF")
			h.logger = base.With("component", "nas-handler")
			run(t, h, ue)
			select {
			case line := <-found:
				assertUniqueKeys(t, line)
				for _, want := range []string{`"nf":"AMF"`, `"cause":"ALREADY_RELEASED"`,
					`"direction":"OUT"`, `"pdu_session_id":1`, `"spec_ref":"TS 29.502 §5.2.2.4"`} {
					if !strings.Contains(line, want) {
						t.Errorf("missing %s in %s", want, line)
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no already-released log line")
			}
		})
	}
}

// lineWriter forwards the already-released lines; slog writes one per call.
type lineWriter struct{ ch chan string }

func (w lineWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "SM context already released") {
		w.ch <- string(p)
	}
	return len(p), nil
}

func assertUniqueKeys(t *testing.T, line string) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	seen := map[string]bool{}
	if _, err := dec.Token(); err != nil {
		t.Fatalf("%v: %s", err, line)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			t.Fatalf("%v: %s", err, line)
		}
		if seen[key.(string)] {
			t.Errorf("duplicate key %q in %s", key, line)
		}
		seen[key.(string)] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%v: %s", err, line)
		}
	}
}

type udmCauseSender struct {
	*udmDeregSender
	data []SMContextReleaseData
}

func (s *udmCauseSender) ReleaseSMContext(_ context.Context, _ string, data SMContextReleaseData) error {
	s.data = append(s.data, data)
	return nil
}
