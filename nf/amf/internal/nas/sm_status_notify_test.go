package nasmsg

import (
	"context"
	"sync"
	"testing"
	"time"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

const statusRef = "sm-ctx-ref-3"

func newStatusTestHandler(t *testing.T) (*Handler, *amfctx.UEContext, *releaseSender) {
	t.Helper()
	sender := newReleaseSender()
	h, ue := newReleaseTestHandler(t, sender)
	ue.PDUSessions[3].NotifyID = "n3"
	ue.PDUSessions[4] = &amfctx.PDUSession{PDUSessionID: 4, SMFInstanceID: "sm-ctx-ref-4", NotifyID: "n4"}
	return h, ue, sender
}

func hasSession(ue *amfctx.UEContext, psi uint8) bool {
	ue.Lock()
	defer ue.Unlock()
	_, ok := ue.PDUSessions[psi]
	return ok
}

func TestSMContextStatusNotify_Matching(t *testing.T) {
	cases := []struct {
		name, notifyID, status string
		psi                    uint8
		found, kept            bool
	}{
		{"released", "n3", "RELEASED", 3, true, false},
		{"other status", "n3", "UPDATED", 3, true, true},
		{"stale notifyId", "old", "RELEASED", 3, false, true},
		{"notifyId of another PSI", "n4", "RELEASED", 3, false, true},
		{"empty notifyId", "", "RELEASED", 3, false, true},
		{"unknown PSI", "n3", "RELEASED", 9, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, ue, sender := newStatusTestHandler(t)
			if got := h.HandleSMContextStatusNotify(context.Background(), ue, tc.psi, tc.notifyID, tc.status); got != tc.found {
				t.Fatalf("found = %v, want %v", got, tc.found)
			}
			if hasSession(ue, 3) != tc.kept || !hasSession(ue, 4) {
				t.Fatalf("sessions: 3=%v (want %v) 4=%v", hasSession(ue, 3), tc.kept, hasSession(ue, 4))
			}
			if refs, _ := sender.calls(); len(refs) != 0 {
				t.Fatalf("SMF called: %v", refs)
			}
		})
	}
}

// A session stored without a notifyId (rel17) is never matched.
func TestSMContextStatusNotify_NoSubscription(t *testing.T) {
	h, ue, _ := newStatusTestHandler(t)
	ue.PDUSessions[3].NotifyID = ""
	if h.HandleSMContextStatusNotify(context.Background(), ue, 3, "", "RELEASED") || !hasSession(ue, 3) {
		t.Fatal("session without subscription must not be released")
	}
}

func TestSMContextStatusNotify_StopsGuardsOfThatPSIOnly(t *testing.T) {
	h, ue, sender := newStatusTestHandler(t)
	h.t3592GuardOverride = 100 * time.Millisecond
	ctx := context.Background()
	for _, psi := range []uint8{3, 4} {
		if err := h.InitiateNetworkPDUSessionRelease(ctx, ue, psi, nas.Cause5GSMRegularDeactivation); err != nil {
			t.Fatal(err)
		}
	}
	ue.AddPendingSMRelease(3, nas.Cause5GSMReactivationRequested)
	ue.AddPendingSMRelease(4, nas.Cause5GSMReactivationRequested)
	if !h.HandleSMContextStatusNotify(ctx, ue, 3, "n3", "RELEASED") {
		t.Fatal("not found")
	}
	if _, ok := h.pendingRelease.Load(pendingReleaseKey(ue.AMFUENGAPId, 3)); ok {
		t.Error("in-flight release of PSI 3 still recorded")
	}
	if _, ok := ue.PendingSMReleaseCause(3); ok {
		t.Error("pending release of PSI 3 still recorded")
	}
	if _, ok := ue.PendingSMReleaseCause(4); !ok {
		t.Error("pending release of PSI 4 dropped")
	}
	// PSI 4's guard fires, PSI 3's never does.
	select {
	case <-sender.deleteCh:
	case <-time.After(5 * time.Second):
		t.Fatal("guard of PSI 4 did not fire")
	}
	time.Sleep(200 * time.Millisecond)
	if refs, _ := sender.calls(); len(refs) != 1 || refs[0] != "sm-ctx-ref-4" {
		t.Fatalf("ReleaseSMContext calls = %v, want only PSI 4", refs)
	}
}

func TestSMContextStatusNotify_LateCompletionKeepsNewSession(t *testing.T) {
	h, ue, _ := newStatusTestHandler(t)
	ctx := context.Background()
	if err := h.InitiateNetworkPDUSessionRelease(ctx, ue, 3, nas.Cause5GSMRegularDeactivation); err != nil {
		t.Fatal(err)
	}
	ue.Lock()
	ue.PDUSessions[3] = &amfctx.PDUSession{PDUSessionID: 3, SMFInstanceID: "new-ref", NotifyID: "new"}
	ue.Unlock()
	ue.AddPendingSMRelease(3, nas.Cause5GSMReactivationRequested)
	h.completeNetworkPDUSessionRelease(ctx, ue, 3, "RELEASE_COMPLETE")
	if !hasSession(ue, 3) {
		t.Fatal("new session deleted by the completion of the old release")
	}
	if _, ok := ue.PendingSMReleaseCause(3); !ok {
		t.Error("pending entry of the new session cleared")
	}
}

// Notification, late completion and a second notification race on one session.
func TestSMContextStatusNotify_Race(t *testing.T) {
	for range 50 {
		h, ue, _ := newStatusTestHandler(t)
		ctx := context.Background()
		h.pendingRelease.Store(pendingReleaseKey(ue.AMFUENGAPId, 3), &pendingReleaseState{smContextRef: statusRef})
		var wg sync.WaitGroup
		var mu sync.Mutex
		matched := 0
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if h.HandleSMContextStatusNotify(ctx, ue, 3, "n3", "RELEASED") {
					mu.Lock()
					matched++
					mu.Unlock()
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.completeNetworkPDUSessionRelease(ctx, ue, 3, "T3592_EXPIRY")
		}()
		wg.Wait()
		if matched > 1 || hasSession(ue, 3) || !hasSession(ue, 4) {
			t.Fatalf("matched=%d 3=%v 4=%v", matched, hasSession(ue, 3), hasSession(ue, 4))
		}
	}
}

// cmdSender counts the N2 PDU Session Resource Release Commands.
type cmdSender struct {
	*releaseSender
	commands int
}

func (c *cmdSender) SendPDUSessionResourceReleaseCommand(*amfctx.UEContext, uint8, []byte) error {
	c.commands++
	return nil
}

// Replacing a duplicate PDU session ID drops the release state of the old SM
// context: the new session can be released and the old guard never fires on it.
func TestDuplicatePSIReplacement_DropsOldReleaseState(t *testing.T) {
	const guard = 100 * time.Millisecond
	sender := &cmdSender{releaseSender: newReleaseSender()}
	h, ue := newReleaseTestHandler(t, sender.releaseSender)
	h.sender = sender
	h.t3592GuardOverride = guard
	ctx := context.Background()
	if err := h.InitiateNetworkPDUSessionRelease(ctx, ue, 3, nas.Cause5GSMRegularDeactivation); err != nil {
		t.Fatal(err)
	}
	ue.AddPendingSMRelease(3, nas.Cause5GSMReactivationRequested)

	ulSession(t, h, ue, 3, nas.MsgTypePDUSessionEstablishmentRequest)
	if _, ok := h.pendingRelease.Load(pendingReleaseKey(ue.AMFUENGAPId, 3)); ok {
		t.Fatal("release of the replaced context still in flight")
	}
	if _, ok := ue.PendingSMReleaseCause(3); ok {
		t.Fatal("paging release of the replaced context still pending")
	}

	ue.Lock()
	ue.PDUSessions[3] = &amfctx.PDUSession{PDUSessionID: 3, SMFInstanceID: "sm-ctx-new"}
	ue.Unlock()
	h.t3592GuardOverride = time.Hour
	if err := h.InitiateNetworkPDUSessionRelease(ctx, ue, 3, nas.Cause5GSMRegularDeactivation); err != nil {
		t.Fatal(err)
	}
	if sender.commands != 2 {
		t.Fatalf("release commands = %d, want 2", sender.commands)
	}
	time.Sleep(3 * guard)
	if !hasSession(ue, 3) {
		t.Fatal("old guard released the new session")
	}
	if refs, _ := sender.calls(); len(refs) != 1 || refs[0] != statusRef {
		t.Fatalf("SM context releases = %v, want only the replaced one", refs)
	}
	h.dropPendingReleases(ue, []uint8{3})
}
