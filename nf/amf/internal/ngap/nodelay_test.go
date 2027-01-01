package ngap

// nodelay_test.go — SCTP_NODELAY on accepted N2 associations, over loopback SCTP.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/ishidawataru/sctp"
)

// nodelayBudget separates a send at once from one held for the peer's delayed SACK (~200 ms).
const nodelayBudget = 100 * time.Millisecond

// serveLoopback accepts one loopback association, serves it with handleGNBConn and
// returns the registered gNB and the client end.
func serveLoopback(t *testing.T, srv *Server) (*GNBContext, *sctp.SCTPConn) {
	t.Helper()
	addr, err := sctp.ResolveSCTPAddr("sctp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	ln, err := sctp.ListenSCTP("sctp", addr)
	if err != nil {
		if runtime.GOOS != "linux" || errors.Is(err, syscall.EPROTONOSUPPORT) {
			t.Skipf("SCTP not available in this environment: %v", err)
		}
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	raddr, err := sctp.ResolveSCTPAddr("sctp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(ln.Addr().(*sctp.SCTPAddr).Port)))
	if err != nil {
		t.Fatalf("resolve client: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.AcceptSCTP()
		if err != nil {
			t.Errorf("accept: %v", err)
			return
		}
		srv.handleGNBConn(context.Background(), conn)
	}()
	client, err := sctp.DialSCTP("sctp", nil, raddr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("handleGNBConn did not return")
		}
	})
	if err := client.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		srv.mu.RLock()
		for _, gnb := range srv.gnbs {
			srv.mu.RUnlock()
			return gnb, client
		}
		srv.mu.RUnlock()
	}
	t.Fatal("gNB never registered")
	return nil, nil
}

func nodelayServer(logger *slog.Logger) *Server {
	mgr := amfctx.NewManager(amfctx.AMFIdentity{}, nil, nil, nil)
	return NewServer("127.0.0.1:0", mgr, nil, AMFConfig{}, logger)
}

// Package level: their addresses go to the kernel as uintptr.
var (
	gotNodelay    int32
	gotNodelayLen uint32
)

func TestAcceptedAssociationHasNoDelay(t *testing.T) {
	gnb, _ := serveLoopback(t, nodelayServer(discardLogger()))

	gotNodelay, gotNodelayLen = -1, uint32(unsafe.Sizeof(gotNodelay))
	if _, _, err := gnb.Conn.Getsockopt(sctp.SCTP_NODELAY,
		uintptr(unsafe.Pointer(&gotNodelay)), uintptr(unsafe.Pointer(&gotNodelayLen))); err != nil {
		t.Fatalf("getsockopt: %v", err)
	}
	if gotNodelay != 1 {
		t.Fatalf("SCTP_NODELAY on the accepted association = %d, want 1", gotNodelay)
	}
}

// burst sends small messages back to back to a client that only reads and returns
// the time from the first write to the last receipt.
func burst(t *testing.T, gnb *GNBContext, client *sctp.SCTPConn) time.Duration {
	t.Helper()
	const count = 5
	msg := func(i int) []byte { return []byte(fmt.Sprintf("pdu-%d-%s", i, strings.Repeat("x", 20+i))) }

	type result struct {
		at  time.Time
		err error
	}
	res := make(chan result, 1)
	go func() {
		buf := make([]byte, 65536)
		for i := 0; i < count; i++ {
			n, info, err := client.SCTPRead(buf)
			switch {
			case err != nil:
			case !bytes.Equal(buf[:n], msg(i)):
				err = fmt.Errorf("message %d = %q, want %q", i, buf[:n], msg(i))
			case info == nil || info.PPID != ngapPPID:
				err = fmt.Errorf("message %d: send info %+v, want PPID %d", i, info, ngapPPID)
			}
			if err != nil {
				res <- result{err: err}
				return
			}
		}
		res <- result{at: time.Now()}
	}()

	start := time.Now()
	for i := 0; i < count; i++ {
		if _, err := gnb.writeNGAP(msg(i)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	select {
	case r := <-res:
		if r.err != nil {
			t.Fatal(r.err)
		}
		return r.at.Sub(start)
	case <-time.After(5 * time.Second):
		t.Fatal("messages not received")
		return 0
	}
}

func TestBackToBackSendsAreNotHeld(t *testing.T) {
	t.Run("as accepted", func(t *testing.T) {
		gnb, client := serveLoopback(t, nodelayServer(discardLogger()))
		d := burst(t, gnb, client)
		t.Logf("5 back-to-back messages received in %v", d)
		if d >= nodelayBudget {
			t.Fatalf("burst took %v, want well under %v", d, nodelayBudget)
		}
	})
	// Control: with the option cleared the same burst waits for the delayed SACK.
	t.Run("control nagle on", func(t *testing.T) {
		srv := nodelayServer(discardLogger())
		srv.setNoDelay = func(*sctp.SCTPConn) error { return nil }
		gnb, client := serveLoopback(t, srv)
		d := burst(t, gnb, client)
		t.Logf("5 back-to-back messages with Nagle on received in %v", d)
		if d < nodelayBudget {
			t.Fatalf("control burst took %v; the test no longer detects Nagle", d)
		}
	})
}

func TestNoDelayFailureWarnsAndServes(t *testing.T) {
	var logs syncBuffer
	srv := nodelayServer(slog.New(slog.NewJSONHandler(&logs, nil)))
	srv.setNoDelay = func(*sctp.SCTPConn) error { return errors.New("boom") }
	gnb, client := serveLoopback(t, srv)
	burst(t, gnb, client)

	var warns []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, `"level":"WARN"`) && strings.Contains(line, "SCTP_NODELAY") {
			warns = append(warns, line)
		}
	}
	if len(warns) != 1 {
		t.Fatalf("WARN lines = %d, want 1:\n%s", len(warns), logs.String())
	}
	for _, field := range []string{`"nf":"AMF"`, `"procedure":"TNLAssociationSetup"`, `"correlation_id":"`,
		`"interface":"N2"`, `"direction":"IN"`, `"spec_ref":"TS 38.412`, `"error":"boom"`} {
		if !strings.Contains(warns[0], field) {
			t.Errorf("WARN lacks %s: %s", field, warns[0])
		}
	}
}
