// SMF-014: long UPF outage (rules L1-L5 of docs/procedures/PfcpNodeLevelRecovery.md).
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	pfcpmsg "github.com/wmnsk/go-pfcp/message"

	"github.com/francurieses/claudia-5gc/nf/smf/internal/config"
	"github.com/francurieses/claudia-5gc/shared/crypto/eap"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

// failUPF associates, seeds two sessions and silences the UPF until they are held.
func failUPF(t *testing.T) (*nodeTestEnv, []*Session) {
	t.Helper()
	e := newNodeEnv(t, rtsT0, http.StatusAccepted)
	e.startSupervisor(t)
	e.waitState(t, assocAssociated)
	sessions := []*Session{
		e.addSession(t, "ref-1", "imsi-001010000000001", 1, 11, rtsT0),
		e.addSession(t, "ref-2", "imsi-001010000000002", 1, 12, rtsT0),
	}
	e.upf.set(func() { e.upf.hbMode = "drop"; e.upf.dropAssoc = 1 << 20 })
	eventually(t, 5*time.Second, "failure detected", func() bool {
		return e.s.PFCPAssociation().State == assocSetupPending
	})
	return e, sessions
}

func recoverUPF(e *nodeTestEnv) { e.upf.set(func() { e.upf.hbMode = "ok"; e.upf.dropAssoc = 0 }) }

// L3, L5: a held session deleted during the outage gets no AMF call and no N4;
// the other one is released once, also across a second failure.
func TestPFCPHold_DeletedWhileHeldAndSecondFailure(t *testing.T) {
	e, sessions := failUPF(t)
	if !e.s.releaseSessionLocal(t.Context(), "ref-1", sessions[0], true) {
		t.Fatal("delete of held session failed")
	}
	recoverUPF(e)
	eventually(t, 5*time.Second, "release of ref-2", func() bool { return e.amf.count(pathSupi2) == 1 })
	e.s.WaitPFCPRelease()

	e.upf.set(func() { e.upf.hbMode = "drop"; e.upf.dropAssoc = 1 << 20 })
	eventually(t, 5*time.Second, "second failure", func() bool {
		return e.s.PFCPAssociation().State == assocSetupPending
	})
	recoverUPF(e)
	e.waitState(t, assocAssociated)
	e.s.WaitPFCPRelease()
	if e.amf.count(pathSupi1) != 0 || e.amf.count(pathSupi2) != 1 {
		t.Errorf("AMF calls: %+v", e.amf.snapshot())
	}
	if n := len(e.upf.msgs(pfcpmsg.MsgTypeSessionDeletionRequest)); n != 0 {
		t.Errorf("%d PFCP Session Deletions for held sessions", n)
	}
}

// L4: nothing is stored while not associated, whatever passed the gate before;
// a session that cannot be refused is held and released after re-association.
func TestPFCPHold_StoreWhileNotAssociated(t *testing.T) {
	e, _ := failUPF(t)
	late := &Session{SUPI: "imsi-001010000000003", PDUSessionID: 1, DNN: "internet", SEID: 13, State: "ACTIVE"}
	if e.s.storeSessionIfAssociated("ref-3", late) {
		t.Fatal("stored without a current association")
	}
	e.s.storeSessionOrHold(t.Context(), "ref-3", late)
	if st, _, _ := e.sessionState("ref-3"); st != sessionStateReleasing {
		t.Fatalf("state = %s, want RELEASING", st)
	}
	e.s.sendPFCPSessionEstablishment(t.Context(), late)
	recoverUPF(e)
	eventually(t, 5*time.Second, "release of held session", func() bool { return e.amf.count(pathSupi3) == 1 })
	if n := len(e.upf.msgs(pfcpmsg.MsgTypeSessionEstablishmentRequest)); n != 0 {
		t.Errorf("%d PFCP Session Establishments", n)
	}
}

// L4: a waiting request is woken by the re-association, and its new session is
// not among the released ones.
func TestPFCPHold_GateWakesOnReassociation(t *testing.T) {
	e, _ := failUPF(t)
	WithAssocGateTimeout(5 * time.Second)(e.s)
	done := make(chan int, 1)
	go func() { done <- gateRequest(t, e).Body.Len() }()
	select {
	case <-done:
		t.Fatal("gate passed while not associated")
	case <-time.After(200 * time.Millisecond):
	}
	recoverUPF(e)
	select {
	case n := <-done:
		if n != 0 {
			t.Fatal("gate rejected")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("gate not woken")
	}
	fresh := &Session{SUPI: "imsi-001010000000003", PDUSessionID: 1, DNN: "internet", SEID: 13, State: "ACTIVE"}
	if !e.s.storeSessionIfAssociated("ref-3", fresh) {
		t.Fatal("not stored after re-association")
	}
	e.s.WaitPFCPRelease()
	if st, stale, _ := e.sessionState("ref-3"); st != "ACTIVE" || stale || e.amf.count(pathSupi3) != 0 {
		t.Errorf("new session released: state=%s stale=%v", st, stale)
	}
}

// holdPCF is a PCF stub recording SM policy deletes; onCreate runs before the
// 201 of each SM policy creation (between the gate and the session insert).
type holdPCF struct {
	mu       sync.Mutex
	deletes  []string // X-Correlation-Id of each delete
	onCreate func()
}

func newHoldPCF(t *testing.T, s *Server, onCreate func()) *holdPCF {
	t.Helper()
	p := &holdPCF{onCreate: onCreate}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/delete") {
			p.mu.Lock()
			p.deletes = append(p.deletes, r.Header.Get("X-Correlation-Id"))
			p.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		p.onCreate()
		w.Header().Set("Location", "https://pcf"+smPoliciesPath+"/pol-1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	s.cfg.Peers.PCF = strings.TrimPrefix(srv.URL, "https://")
	s.httpClient = srv.Client()
	return p
}

func (p *holdPCF) deleted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.deletes...)
}

func allocated6(s *Server, dnn string) int {
	p := s.ipv6Pools[dnn]
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.allocated)
}

// The association is lost after the gate and before the insert: the request
// waits again, and either proceeds or is rejected with everything given back.
func TestPFCPHold_LostBetweenGateAndInsert(t *testing.T) {
	for _, reassociate := range []bool{true, false} {
		name := map[bool]string{true: "re-wait succeeds", false: "rejected and rolled back"}[reassociate]
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{UEIPPool: "10.60.0.0/24", DNNs: []config.DNNConfig{
				{Name: "internet", UEIPPool: "10.60.0.0/24", UEIPv6Prefix: "2001:db8:60::/56"}}}
			s, err := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)), nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			s.assocGateActive.Store(true)
			s.setAssocState(assocAssociated)
			timeout := 20 * time.Millisecond
			if reassociate {
				timeout = 5 * time.Second
			}
			WithAssocGateTimeout(timeout)(s)
			pcf := newHoldPCF(t, s, func() { s.setAssocState(assocSetupPending) })
			done := make(chan struct{})
			defer close(done)
			if reassociate {
				go func() {
					select {
					case <-s.assocKick: // the second wait started
						s.setAssocState(assocAssociated)
					case <-done:
					}
				}()
			}
			body, _ := json.Marshal(map[string]any{"supi": "imsi-001010000000009", "dnn": "internet", "pduSessionId": 1,
				"n1SmMsg": base64.StdEncoding.EncodeToString([]byte{nas.PDGroupSessionManagement, 1, 3, 0xC1, 0xFF, 0xFF, 0x93})})
			r := httptest.NewRequest(http.MethodPost, "/nsmf-pdusession/v1/sm-contexts", strings.NewReader(string(body)))
			r.Header.Set("X-Correlation-Id", "corr-late")
			w := httptest.NewRecorder()
			s.handleCreateSMContext(w, r)

			s.sessionMu.Lock()
			n := len(s.sessions)
			s.sessionMu.Unlock()
			if reassociate {
				if w.Code != http.StatusCreated || n != 1 || allocatedIn(s, "internet") != 1 || len(pcf.deleted()) != 0 {
					t.Fatalf("code=%d sessions=%d ips=%d deletes=%v", w.Code, n, allocatedIn(s, "internet"), pcf.deleted())
				}
				return
			}
			if w.Code != http.StatusInternalServerError || n != 0 {
				t.Fatalf("code=%d sessions=%d: %s", w.Code, n, w.Body)
			}
			if allocatedIn(s, "internet") != 0 || allocated6(s, "internet") != 0 {
				t.Errorf("leaked: ipv4=%d prefix=%d", allocatedIn(s, "internet"), allocated6(s, "internet"))
			}
			if d := pcf.deleted(); len(d) != 1 || d[0] != "corr-late" {
				t.Errorf("SM policy deletes = %v", d)
			}
		})
	}
}

// A release target whose session was replaced gets no AMF call.
func TestPFCPHold_ReleaseOfReplacedSessionIsSilent(t *testing.T) {
	e := newNodeEnv(t, rtsT0, http.StatusAccepted)
	old := e.addSession(t, "ref-1", "imsi-001010000000001", 1, 11, rtsT0)
	e.addSession(t, "ref-1", "imsi-001010000000001", 1, 12, rtsT0)
	e.s.releaseOne(t.Context(), t.Context(), releaseTarget{ref: "ref-1", sess: old,
		supi: old.SUPI, psi: old.PDUSessionID, seid: old.SEID})
	if n := e.amf.count(""); n != 0 {
		t.Errorf("%d AMF calls", n)
	}
}

// Secondary authentication completing while the UPF is down: the session is
// held, no N4 is sent, and it is released with #39 after re-association.
func TestPFCPHold_SecondaryAuthCompletionWhileDown(t *testing.T) {
	e := newNodeEnv(t, rtsT0, http.StatusAccepted)
	e.s.secondaryAuthDNNs[secondaryAuthDNN] = true
	pool, err := NewIPPool("10.70.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	e.s.ipPools[secondaryAuthDNN] = pool
	e.s.n1n2Push = func(context.Context, string, uint8, []byte, []byte, string) (string, error) { return "", nil }
	var query sync.Map
	e.amf.srv.Config.Handler = captureQuery(e.amf.srv.Config.Handler, &query)
	e.startSupervisor(t)
	e.waitState(t, assocAssociated)
	const supi = "imsi-001010000000003"
	w := createSMContext(t, e.s, supi, secondaryAuthDNN, 1, 9)
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	ref, _ := resp["smContextRef"].(string)
	if ref == "" {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	e.upf.set(func() { e.upf.hbMode = "drop"; e.upf.dropAssoc = 1 << 20 })
	eventually(t, 5*time.Second, "failure detected", func() bool {
		return e.s.PFCPAssociation().State == assocSetupPending
	})
	sendAuthComplete(t, e.s, ref, 1, 9, eap.BuildIdentityResponse(1, "user@secure-corp"))
	if st, _, _ := e.sessionState(ref); st != sessionStateReleasing {
		t.Fatalf("state = %q, want RELEASING", st)
	}
	recoverUPF(e)
	eventually(t, 5*time.Second, "release of held session", func() bool { return e.amf.count(pathSupi3) == 1 })
	if q, _ := query.Load(pathSupi3); q != "cause=39" {
		t.Errorf("query = %v, want cause=39", q)
	}
	if n := len(e.upf.msgs(pfcpmsg.MsgTypeSessionEstablishmentRequest)); n != 0 {
		t.Errorf("%d PFCP Session Establishments", n)
	}
}

func captureQuery(next http.Handler, m *sync.Map) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.Store(r.URL.Path, r.URL.RawQuery)
		next.ServeHTTP(w, r)
	})
}

// Shutdown with held sessions sends no N4 and returns.
func TestPFCPHold_ShutdownWithHeldSessions(t *testing.T) {
	e, _ := failUPF(t)
	done := make(chan struct{})
	go func() { defer close(done); e.s.cleanupAllSessions(context.Background()) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked")
	}
	for _, typ := range []uint8{pfcpmsg.MsgTypeSessionDeletionRequest, pfcpmsg.MsgTypeSessionModificationRequest} {
		if n := len(e.upf.msgs(typ)); n != 0 {
			t.Errorf("%d PFCP messages of type %d", n, typ)
		}
	}
}

// hrGate makes the fixture's SMF supervise an association that is not up.
func hrGate(s *Server, state string) {
	s.assocGateActive.Store(true)
	s.setAssocState(state)
	WithAssocGateTimeout(20 * time.Millisecond)(s)
}

func upfFails(s *Server) {
	s.beginRecovery(context.Background(), causePeerNotResponding, time.Time{}, time.Time{})
}

func TestHSMFCreate_UPFDown(t *testing.T) {
	for _, mid := range []bool{false, true} {
		name := map[bool]string{false: "down at the request", true: "held mid-establishment"}[mid]
		t.Run(name, func(t *testing.T) {
			f := newHRFixture(t, udmSubscribed)
			if mid {
				hrGate(f.s, assocAssociated)
				f.upf.mu.Lock()
				f.upf.onEst = func() { upfFails(f.s) }
				f.upf.mu.Unlock()
			} else {
				hrGate(f.s, assocSetupPending)
			}
			w := f.post(t, validCreateData(), nil)
			if w.Code != http.StatusInternalServerError || decodeCreateError(t, w).Error.Cause != causeSystemFailure {
				t.Fatalf("code=%d: %s", w.Code, w.Body)
			}
			f.s.sessionMu.Lock()
			n, held := len(f.s.sessions), f.s.takeHeldLocked()
			f.s.sessionMu.Unlock()
			if n != 0 || len(held) != 0 || allocatedIn(f.s, "internet") != 0 {
				t.Errorf("sessions=%d held=%d ips=%d", n, len(held), allocatedIn(f.s, "internet"))
			}
			wantEst := 0
			if mid {
				wantEst = 1
			}
			if len(f.upf.establishments()) != wantEst || f.upf.deletionCount() != 0 {
				t.Errorf("N4: est=%d del=%d", len(f.upf.establishments()), f.upf.deletionCount())
			}
		})
	}
}

func TestVSMFCreate_UPFDown(t *testing.T) {
	for _, mid := range []bool{false, true} {
		name := map[bool]string{false: "down at the request", true: "held mid-establishment"}[mid]
		t.Run(name, func(t *testing.T) {
			var f *vsmfFixture
			answer := answerCreated(createdJSON(nil), testHRefPath)
			f = newVSMFFixture(t, func(w http.ResponseWriter, r *http.Request, rec seppRecord) {
				if !strings.HasSuffix(rec.Path, "/release") {
					upfFails(f.s)
				}
				answer(w, r, rec)
			})
			if mid {
				hrGate(f.s, assocAssociated)
			} else {
				hrGate(f.s, assocSetupPending)
			}
			w := f.createSMContext(t, smContextCreateData(nil))
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("code=%d: %s", w.Code, w.Body)
			}
			f.s.sessionMu.Lock()
			held := f.s.takeHeldLocked()
			f.s.sessionMu.Unlock()
			if f.sessionCount() != 0 || len(held) != 0 {
				t.Errorf("sessions=%d held=%d", f.sessionCount(), len(held))
			}
			est, mod, del := f.upf.counts()
			recs := f.sepp.records()
			if !mid {
				if est != 0 || len(recs) != 0 {
					t.Errorf("est=%d n16=%d, want none", est, len(recs))
				}
				return
			}
			if est != 1 || mod != 0 || del != 0 {
				t.Errorf("N4: est=%d mod=%d del=%d, want 1/0/0", est, mod, del)
			}
			if len(recs) != 2 || !strings.HasSuffix(recs[1].Path, "/release") {
				t.Errorf("H-SMF session not released: %d N16 requests", len(recs))
			}
		})
	}
}
