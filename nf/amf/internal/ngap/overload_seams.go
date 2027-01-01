package ngap

import (
	"context"
	"sync"
)

// Test seams for AMF overload control (the BDD suite is an external package).
// Production code does not call them: runOverloadControl does the same work.

// TickOverloadForTest runs one ticker step synchronously: recovery evaluation,
// then the gNB reconcile. It returns when the senders it started are done.
func (s *Server) TickOverloadForTest(ctx context.Context) {
	s.overload.Tick()
	s.ReconcileOverloadForTest(ctx)
}

// ReconcileOverloadForTest sends, synchronously, what a state change or NG Setup
// would make the run loop send.
func (s *Server) ReconcileOverloadForTest(ctx context.Context) {
	var senders sync.WaitGroup
	s.reconcileOverload(ctx, &senders)
	senders.Wait()
}
