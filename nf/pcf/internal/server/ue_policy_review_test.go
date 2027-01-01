// Tests of the failure, adoption and limit cases of the UE policy delivery.
// Ref: TS 29.525 §4.2.2.2.1.0; TS 29.518 §5.2.2.3; TS 24.501 §D.2.1.

package server

import (
	"bytes"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// dummyURI is the n1n2MsgDataUri of a transfer answered 200 (TS 29.518 §6.1.6.2.30).
const dummyURI = "http:"

func TestUEPolicyDelivery_DummyURIFailure(t *testing.T) {
	p := newPushPCF(t, tShort*2)
	before := deliveryCount("FAILURE")
	p.create()
	tr := p.transfer()
	p.fail(tr.failureURI, dummyURI)
	p.waitState("undelivered")
	p.noTransfer(tShort * 5)
	if got := deliveryCount("FAILURE") - before; got != 1 {
		t.Fatalf("FAILURE count %v", got)
	}
}

func TestUEPolicyDelivery_LateDummyURIOfOlderDelivery(t *testing.T) {
	p := newPushPCF(t, tLong)
	p.create()
	old := p.transfer()
	p.s.cfg.DefaultURSP.Rules[0].Precedence = 10
	p.create()
	next := p.transfer()
	p.fail(old.failureURI, dummyURI)
	p.waitState("in progress")
	if !p.logged(`"level":"WARN"`, `"cause":"NO_MATCHING_DELIVERY"`, `"result":"FAILURE"`) {
		t.Fatalf("no WARN: %s", p.logs.bytes())
	}
	p.fail(next.failureURI, dummyURI)
	p.waitState("undelivered")
}

func TestUEPolicyDelivery_AdoptAfter202(t *testing.T) {
	p := newPushPCF(t, tLong)
	const loc = "https://amf/m/1"
	p.amf.setReply(func(n int) amfReply {
		if n == 1 {
			return amfReply{status: 202, location: loc}
		}
		return amfReply{status: 200}
	})
	p.create()
	old := p.transfer()
	p.waitLog("UE policy transferred")
	p.create()
	if again := p.transfer(); !bytes.Equal(again.body, old.body) {
		t.Fatal("content or PTI changed")
	}
	p.fail(old.failureURI, loc)
	p.fail(old.failureURI, dummyURI)
	p.waitState("in progress")
	// The Location of the replaced association is forgotten.
	_, failureURI := uePolicyCallbackURIs("https://pcf:8006", tSUPI, p.polAssoID())
	p.fail(failureURI, loc)
	p.waitState("in progress")
}

func TestUEPolicyDelivery_AdoptWithInFlight200(t *testing.T) {
	p := newPushPCF(t, tShort*4)
	hold := make(chan struct{})
	p.amf.setReply(func(n int) amfReply {
		if n == 1 {
			return amfReply{status: 200, hold: hold}
		}
		return amfReply{status: 200}
	})
	p.create()
	old := p.transfer()
	p.create()
	close(hold)
	p.noTransfer(tShort * 2) // the command reached the UE, T3501 covers it
	p.waitState("in progress")
	if again := p.transfer(); !bytes.Equal(again.body, old.body) {
		t.Fatal("content or PTI changed")
	}
}

func TestUEPolicyDelivery_StaleAnswerRetryAfter(t *testing.T) {
	for name, status := range map[string]int{"retried status": 429, "final status": 504} {
		t.Run(name, func(t *testing.T) {
			p := newPushPCF(t, tLong)
			hold := make(chan struct{})
			p.amf.setReply(func(n int) amfReply {
				if n == 1 {
					return amfReply{status: status, retryAfter: 1, hold: hold}
				}
				return amfReply{status: 200}
			})
			p.create()
			p.transfer()
			p.create()
			at := time.Now()
			close(hold)
			if gap := p.transfer().at.Sub(at); gap < time.Second {
				t.Fatalf("transferred again after %v", gap)
			}
		})
	}
}

func TestUEPolicyDelivery_BusyBudgetRestartsAfterOtherFailure(t *testing.T) {
	const backoff, budget = 150 * time.Millisecond, 200 * time.Millisecond
	busy := amfReply{status: 409, cause: "TEMPORARY_REJECT_HANDOVER_ONGOING"}
	other := amfReply{status: 503}
	setup := func(t *testing.T, reply func(int) amfReply) *pushPCF {
		p := newPushPCF(t, tLong)
		p.s.cfg.UEPolicyDelivery.RetryBackoff = backoff
		p.s.cfg.UEPolicyDelivery.BusyRetryBudget = budget
		p.amf.setReply(reply)
		p.create()
		return p
	}
	t.Run("busy again", func(t *testing.T) {
		p := setup(t, func(n int) amfReply {
			switch n {
			case 1, 3:
				return busy
			case 2:
				return other
			}
			return amfReply{status: 200}
		})
		for i := 0; i < 4; i++ {
			p.transfer()
		}
		p.waitState("in progress")
	})
	t.Run("alternating stays bounded", func(t *testing.T) {
		p := setup(t, func(n int) amfReply {
			if n%2 == 1 {
				return busy
			}
			return other
		})
		for i := 0; i < 6; i++ { // the third other failure exceeds the limit of 2
			p.transfer()
		}
		p.waitState("undelivered")
		p.noTransfer(backoff * 2)
	})
}

func TestUEPolicyDelivery_AdoptWithStaleInFlightResult(t *testing.T) {
	p := newPushPCF(t, tLong)
	hold := make(chan struct{})
	p.amf.setReply(func(n int) amfReply {
		if n == 1 {
			return amfReply{status: 404, hold: hold}
		}
		return amfReply{status: 200}
	})
	p.create()
	old := p.transfer()
	p.create()
	close(hold)
	if again := p.transfer(); !bytes.Equal(again.body, old.body) {
		t.Fatal("content or PTI changed")
	}
	p.waitState("in progress")
}

// The subscription of a superseded delivery that is answered before the live
// one has subscribed is recorded, so that Delete removes it.
func TestUEPolicyDelivery_SubscribeRace(t *testing.T) {
	p := newPushPCF(t, tLong)
	holds := []chan struct{}{make(chan struct{}), make(chan struct{})}
	p.amf.subHold = func(n int) chan struct{} { return holds[n-1] }
	p.create()
	p.sub()
	p.s.cfg.DefaultURSP.Rules[0].Precedence = 10
	id := p.create()
	p.sub()
	close(holds[0])
	time.Sleep(tShort) // the first answer is processed while the second is held
	if w := serve(p.s, http.MethodDelete, "/npcf-ue-policy-control/v1/policies/"+id, ""); w.Code != 204 {
		t.Fatalf("delete: %d", w.Code)
	}
	close(holds[1])
	got := map[string]bool{}
	for len(got) < 2 {
		select {
		case u := <-p.amf.unsubs:
			got[u] = true
		case <-time.After(tWait):
			t.Fatalf("unsubscribed only %v", got)
		}
	}
}

func TestUEPolicyDelivery_BusyAMFHasTimeBudget(t *testing.T) {
	for _, cause := range []string{"TEMPORARY_REJECT_REGISTRATION_ONGOING",
		"TEMPORARY_REJECT_HANDOVER_ONGOING", "HIGHER_PRIORITY_REQUEST_ONGOING"} {
		t.Run(cause, func(t *testing.T) {
			p := newPushPCF(t, tLong)
			p.amf.setReply(func(n int) amfReply {
				if n <= 6 { // more than the retry limit of 2
					return amfReply{status: 409, cause: cause}
				}
				return amfReply{status: 200}
			})
			p.create()
			for i := 0; i < 7; i++ {
				p.transfer()
			}
			p.waitState("in progress")
		})
	}
	t.Run("budget exhausted", func(t *testing.T) {
		p := newPushPCF(t, tLong)
		p.s.cfg.UEPolicyDelivery.BusyRetryBudget = tShort
		p.amf.setReply(func(int) amfReply {
			return amfReply{status: 409, cause: "TEMPORARY_REJECT_HANDOVER_ONGOING"}
		})
		go func() {
			for range p.amf.transfers {
			}
		}()
		p.create()
		p.waitState("undelivered")
	})
}

func TestUEPolicyDelivery_FailureNotificationRetryAfter(t *testing.T) {
	p := newPushPCF(t, tLong)
	p.create()
	tr := p.transfer()
	at := time.Now()
	body := `{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"` + dummyURI + `","retryAfter":1}`
	if code := p.callback(tr.failureURI, "application/json", []byte(body)); code != 204 {
		t.Fatalf("notification: %d", code)
	}
	p.waitState("undelivered")
	p.create()
	p.waitState("in progress")
	if gap := p.transfer().at.Sub(at); gap < time.Second {
		t.Fatalf("new delivery after %v", gap)
	}
}

func TestUEPolicyDelivery_PTIStart(t *testing.T) {
	p := newPushPCF(t, tLong)
	p.s.uePolicy.ptiStart = func() byte { return 0xFE }
	p.create()
	if pti := p.transfer().body[0]; pti != 0xFE {
		t.Fatalf("PTI %#x", pti)
	}
	p.s.cfg.DefaultURSP.Rules[0].Precedence = 10
	p.create()
	if pti := p.transfer().body[0]; pti != 0x80 {
		t.Fatalf("PTI after wrap %#x", pti)
	}

	seen := map[byte]bool{}
	for i := 0; i < 8; i++ { // a restart does not repeat the first PTI
		v := newUEPolicyEngine(p.s).ptiStart
		if v == nil {
			t.Fatal("no PTI start")
		}
		pti := v()
		if pti < ptiFirst || pti > ptiLast {
			t.Fatalf("start %s", strconv.Itoa(int(pti)))
		}
		seen[pti] = true
	}
	if len(seen) < 2 {
		t.Fatalf("start not random: %v", seen)
	}
}

func TestUEPolicyDelivery_SizeLimit(t *testing.T) {
	p := newPushPCF(t, tShort)
	p.s.cfg.UEPolicyDelivery.MaxPolicySize = 8
	before := deliveryCount("FAILURE")
	p.create()
	p.waitState("undelivered")
	p.noTransfer(tShort)
	if got := deliveryCount("FAILURE") - before; got != 1 {
		t.Fatalf("FAILURE count %v", got)
	}
	if !p.logged(`"level":"WARN"`, `"cause":"UE_POLICY_TOO_LARGE"`, `"result":"FAILURE"`) {
		t.Fatalf("no WARN: %s", p.logs.bytes())
	}
}

func TestUEPolicyDelivery_ShutdownCountsActiveDelivery(t *testing.T) {
	p := newPushPCF(t, tLong)
	before := deliveryCount("FAILURE")
	p.create()
	p.transfer()
	p.s.CloseUEPolicyDelivery()
	p.s.CloseUEPolicyDelivery()
	if got := deliveryCount("FAILURE") - before; got != 1 {
		t.Fatalf("FAILURE count %v", got)
	}
	if !p.logged(`"supi":"`+tSUPI+`"`, `"cause":"PCF_SHUTDOWN"`, `"result":"FAILURE"`) {
		t.Fatalf("no shutdown log: %s", p.logs.bytes())
	}
	p.create() // accepted after Close, counted once
	p.waitState("undelivered")
	if got := deliveryCount("FAILURE") - before; got != 2 {
		t.Fatalf("FAILURE count after Close %v", got)
	}
}

// polAssoID returns the association of the latest delivery.
func (p *pushPCF) polAssoID() string {
	st, _ := p.s.UEPolicyDeliveryStatus(tSUPI)
	return st.PolAssoID
}

func (p *pushPCF) waitLog(substr string) {
	p.t.Helper()
	for deadline := time.Now().Add(tWait); !p.logged(substr); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			p.t.Fatalf("no log %q", substr)
		}
	}
}
