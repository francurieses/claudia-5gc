package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/francurieses/claudia-5gc/shared/crypto/eap"
)

// blockingDNAAA answers EAP-Success only once release is closed.
type blockingDNAAA struct{ entered, release chan struct{} }

func (b *blockingDNAAA) Authenticate(context.Context, string, []byte) ([]byte, error) {
	close(b.entered)
	<-b.release
	return eap.BuildSuccess(1), nil
}

type pushLog struct {
	mu sync.Mutex
	n  int
}

func (p *pushLog) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }

func newPendingEnv(t *testing.T) (*Server, *notifyAMF, *pushLog) {
	t.Helper()
	s, a := newCreateNotifyServer(t, true)
	p := &pushLog{}
	s.n1n2Push = func(context.Context, string, uint8, []byte, []byte, string) (string, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.n++
		return "", nil
	}
	return s, a, p
}

func pendingRef(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var rsp struct {
		Ref string `json:"smContextRef"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rsp); err != nil || w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s %v", w.Code, w.Body, err)
	}
	return rsp.Ref
}

// Case g against a context still waiting for secondary authentication (TS 29.502 §5.2.2.2.1).
func TestStalePendingAuth_Replaced(t *testing.T) {
	for _, tt := range []struct {
		name, old, next string
		want            int
	}{
		{"different URI", "old", "new", 1},
		{"new has no URI", "old", "absent", 1},
		{"same URI", "old", "old", 0},
		{"old has no URI", "absent", "new", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, a, pushes := newPendingEnv(t)
			uri := func(k string) string {
				if k == "absent" {
					return k
				}
				return a.uri(k)
			}
			oldRef := pendingRef(t, createWithURI(t, s, uri(tt.old)))
			newRef := pendingRef(t, createWithURI(t, s, uri(tt.next)))
			s.WaitStatusNotifications()
			if s.getPendingAuth(oldRef) != nil || s.getPendingAuth(newRef) == nil {
				t.Fatal("old pending context must be replaced by the new one")
			}
			if got := allocatedIn(s, "internet"); got != 1 {
				t.Fatalf("allocated = %d, want 1", got)
			}
			if pushes.count() != 2 { // two AUTH COMMANDs, no REJECT
				t.Fatalf("pushes = %d, want 2", pushes.count())
			}
			if len(a.seen()) != tt.want {
				t.Fatalf("notifications = %+v, want %d", a.seen(), tt.want)
			}
			if tt.want == 1 {
				assertOneNotify(t, a, "old", causeRelDueToDuplicateSessionID)
			}
			// Late AUTHENTICATION COMPLETE for the replaced reference.
			w := sendAuthComplete(t, s, oldRef, 5, 1, eap.BuildIdentityResponse(1, "user"))
			if w.Code != http.StatusNotFound || len(s.sessions) != 0 || allocatedIn(s, "internet") != 1 {
				t.Fatalf("late AUTH COMPLETE: %d, sessions = %d", w.Code, len(s.sessions))
			}
		})
	}
}

func TestStalePendingAuth_IPv6PrefixFreed(t *testing.T) {
	s, _, _ := newPendingEnv(t)
	pool, err := NewIPv6Pool("2001:db8::/56")
	if err != nil {
		t.Fatal(err)
	}
	v6, _, err := pool.Allocate()
	if err != nil {
		t.Fatal(err)
	}
	s.ipv6Pools["internet"] = pool
	s.storePendingAuth(&pendingSecondaryAuth{SmContextRef: "old", SUPI: "imsi-1", PDUSessionID: 5,
		DNN: "internet", PoolDNN: "internet", V6Prefix: v6})
	s.releaseStaleSessions(context.Background(), s.logger, "imsi-1", 5, "", "c1")
	if s.getPendingAuth("old") != nil {
		t.Fatal("pending context not removed")
	}
	again, _, err := pool.Allocate()
	if err != nil || again.String() != v6.String() {
		t.Fatalf("prefix not returned to the pool: %v %v, want %v", again, err, v6)
	}
}

// A colliding CreateSMContext arrives while the DN-AAA is being waited for.
func TestStalePendingAuth_RaceAwaitingAAA(t *testing.T) {
	s, a, pushes := newPendingEnv(t)
	aaa := &blockingDNAAA{entered: make(chan struct{}), release: make(chan struct{})}
	s.dnAAA = aaa
	oldRef := pendingRef(t, createWithURI(t, s, a.uri("old")))
	done := make(chan int, 1)
	go func() {
		done <- sendAuthComplete(t, s, oldRef, 5, 1, eap.BuildIdentityResponse(1, "user")).Code
	}()
	<-aaa.entered
	newRef := pendingRef(t, createWithURI(t, s, a.uri("new")))
	close(aaa.release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("AUTH COMPLETE = %d", code)
	}
	s.WaitStatusNotifications()
	assertOneNotify(t, a, "old", causeRelDueToDuplicateSessionID)
	if len(s.sessions) != 0 || s.getPendingAuth(newRef) == nil || allocatedIn(s, "internet") != 1 ||
		pushes.count() != 2 {
		t.Fatalf("sessions = %d, allocated = %d, pushes = %d", len(s.sessions), allocatedIn(s, "internet"), pushes.count())
	}
}

// The authorization waits for the establishment lock, so a colliding CreateSMContext holding it sees the
// pending entry.
func TestStalePendingAuth_CompleteTakesEstablishmentLock(t *testing.T) {
	s, a, _ := newPendingEnv(t)
	ref := pendingRef(t, createWithURI(t, s, a.uri("old")))
	pending := s.getPendingAuth(ref)
	unlock := s.lockEstablishment(pending.SUPI, pending.PDUSessionID)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.completeSecondaryAuth(context.Background(), pending, eap.BuildSuccess(1), s.logger)
	}()
	select {
	case <-done:
		t.Fatal("completed without the establishment lock")
	case <-time.After(100 * time.Millisecond):
	}
	s.releaseStaleSessions(context.Background(), s.logger, pending.SUPI, pending.PDUSessionID,
		strings.Replace(pending.SMContextStatusURI, "old", "new", 1), "c1")
	unlock()
	<-done
	s.WaitStatusNotifications()
	if len(s.sessions) != 0 || allocatedIn(s, "internet") != 0 {
		t.Fatalf("sessions = %d, allocated = %d", len(s.sessions), allocatedIn(s, "internet"))
	}
}

// §5.2.2.5.1: after a 307 the retries go to the redirect target.
func TestNotify_RetriesUseRedirectTarget(t *testing.T) {
	e, a := newNotifyEnv(t, 500)
	a.answer = func(n int, w http.ResponseWriter, _ *http.Request) {
		switch n {
		case 1:
			w.Header().Set("Location", a.uri("target"))
			w.WriteHeader(http.StatusTemporaryRedirect)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
	e.s.startStatusNotify(smStatusNotice{uri: a.uri("d"), corrID: "c1"})
	e.s.WaitStatusNotifications()
	got := a.seen()
	if len(got) != 3 || !strings.HasSuffix(got[0].path, "/d") || !strings.HasSuffix(got[1].path, "target") ||
		!strings.HasSuffix(got[2].path, "target") || got[2].body != got[0].body {
		t.Fatalf("posts = %+v", got)
	}
}
