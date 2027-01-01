package nasmsg

// uepolicy_test.go - delivery of a stored UE policy container and the
// "registration ongoing" state (TS 23.502 §4.2.4.3; TS 29.518 §5.2.2.3.1.2).

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

var uepTestContainer = []byte{0x80, 0x01, 0xde, 0xad}

// drainSerial waits for the work queued so far on the UE serial queue.
func drainSerial(t *testing.T, ue *amfctx.UEContext) {
	t.Helper()
	done := make(chan struct{})
	ue.EnqueueSerial(func() { close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serial queue blocked")
	}
}

type uepPager struct{ n int }

func (p *uepPager) SendPaging(*amfctx.UEContext) error { p.n++; return nil }

func TestDeliverUEPolicy_IdleBeforeSendIsStoredAndDeliveredOnce(t *testing.T) {
	s := &recSender{}
	h := NewHandler(s, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p := &uepPager{}
	h.SetPager(p)
	ue := newTestUE(t)
	ue.State = amfctx.GMMRegistered
	ue.SetCMState(amfctx.CMIdle) // turned idle after the 200

	h.DeliverUEPolicy(context.Background(), ue, uepTestContainer, nil)
	drainSerial(t, ue)
	if s.n() != 0 || p.n != 1 || !ue.HasStoredUEPolicy() {
		t.Fatalf("sent=%d paged=%d stored=%v, want 0/1/true", s.n(), p.n, ue.HasStoredUEPolicy())
	}
	ue.SetCMState(amfctx.CMConnected)
	h.notifyUEReachable(ue)
	h.notifyUEReachable(ue)
	drainSerial(t, ue)
	if s.n() != 1 || ue.HasStoredUEPolicy() {
		t.Fatalf("sent=%d stored=%v, want exactly one delivery", s.n(), ue.HasStoredUEPolicy())
	}
	inner := decipherDLPDU(t, ue, 0, s.pdus[0])
	if nas.MessageType(inner[2]) != nas.MsgTypeDLNASTransport || !bytes.Contains(inner, uepTestContainer) {
		t.Errorf("DL PDU = %x", inner)
	}
}

// TestUEPolicyStored_SentAfterRegistrationComplete: a registration is ongoing up
// to the REGISTRATION COMPLETE; the stored container follows it.
func TestUEPolicyStored_SentAfterRegistrationComplete(t *testing.T) {
	for _, abort := range []bool{false, true} {
		e := newRegTmrEnv(t, regAudUDM{allowed: []amfctx.SNSSAISubscribed{{SST: 1}}})
		e.toSMC(t)
		if !e.ue.RegistrationOngoing() {
			t.Fatal("not ongoing during security mode")
		}
		e.send(t, buildULSecuredPDU(t, e.ue, nas.MsgTypeSecurityModeComplete, nil))
		if !e.ue.RegistrationOngoing() {
			t.Fatal("not ongoing while the REGISTRATION COMPLETE is awaited")
		}
		e.ue.StoreUEPolicy(&amfctx.StoredUEPolicy{Container: uepTestContainer}, time.Minute)
		e.h.DeliverStoredUEPolicy(e.ue)
		drainSerial(t, e.ue)
		before := len(e.s.dl)
		if !e.ue.HasStoredUEPolicy() {
			t.Fatal("sent during the registration")
		}
		if abort { // T3550: the fifth expiry ends the registration
			for i := 0; i <= RegProcMaxRetransmissions; i++ {
				e.fireLast()
			}
			before += RegProcMaxRetransmissions
		} else {
			e.send(t, buildULSecuredPDU(t, e.ue, nas.MsgTypeRegistrationComplete, nil))
		}
		drainSerial(t, e.ue)
		if e.ue.RegistrationOngoing() || e.ue.HasStoredUEPolicy() || len(e.s.dl) != before+1 {
			t.Fatalf("abort=%v ongoing=%v stored=%v dl=%d want %d", abort,
				e.ue.RegistrationOngoing(), e.ue.HasStoredUEPolicy(), len(e.s.dl), before+1)
		}
	}
}

// TestRegistrationOngoing_EndsOnAbortAndReject: a failed or aborted
// registration does not stay ongoing.
func TestRegistrationOngoing_EndsOnAbortAndReject(t *testing.T) {
	e := newRegTmrEnv(t, regAudUDM{})
	e.toSMC(t)
	for i := 0; i <= RegProcMaxRetransmissions; i++ {
		e.fireLast()
	}
	if e.ue.RegistrationOngoing() {
		t.Error("ongoing after the T3560 abort")
	}
	e = newRegTmrEnv(t, regTmrUDMFail{})
	e.toSMC(t)
	_ = e.h.HandleNASMessage(context.Background(), e.ue,
		buildULSecuredPDU(t, e.ue, nas.MsgTypeSecurityModeComplete, nil))
	if e.ue.RegistrationOngoing() {
		t.Error("ongoing after a failed Phase3")
	}
}

type uepNotifier struct{ got [][]byte }

func (n *uepNotifier) NotifyUEPolicy(_ context.Context, _ *amfctx.UEContext, c []byte) bool {
	n.got = append(n.got, c)
	return true
}

// TestUEPolicyUplink_EveryContainerIsNotified: COMPLETE, REJECT, unknown type
// and a short container go unchanged to the notifier.
func TestUEPolicyUplink_EveryContainerIsNotified(t *testing.T) {
	h := newTestHandler(&fakeSender{})
	n := &uepNotifier{}
	h.SetUEPolicyNotifier(n)
	in := [][]byte{{0x80, 0x02}, {0x80, 0x03, 0x00, 0x00}, {0x80, 0x7f, 0x01}, {0x80}}
	for _, c := range in {
		if err := h.handleUEPolicyDelivery(context.Background(), newTestUE(t), c); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.got) != len(in) {
		t.Fatalf("notified %d, want %d", len(n.got), len(in))
	}
	for i := range in {
		if !bytes.Equal(n.got[i], in[i]) {
			t.Errorf("container %d = %x, want %x", i, n.got[i], in[i])
		}
	}
}
