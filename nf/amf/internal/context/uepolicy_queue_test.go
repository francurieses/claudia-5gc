package context

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestEnqueueNotify_Bounded: a consumer that does not answer cannot grow the
// per-UE notification queue without limit.
func TestEnqueueNotify_Bounded(t *testing.T) {
	ue := &UEContext{}
	gate, started := make(chan struct{}), make(chan struct{})
	var ran atomic.Int32
	ue.EnqueueNotify(func() { close(started); <-gate })
	<-started
	for range 200 {
		ue.EnqueueNotify(func() { ran.Add(1) })
	}
	close(gate)
	time.Sleep(100 * time.Millisecond)
	if n := ran.Load(); n != 16 {
		t.Fatalf("queued notifications run = %d, want 16", n)
	}
}
