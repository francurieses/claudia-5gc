package ngap

// nodelay.go — SCTP_NODELAY on the accepted N2 associations.

import (
	"context"
	"fmt"
	"log/slog"
	"unsafe"

	"github.com/francurieses/claudia-5gc/shared/logging"
	"github.com/ishidawataru/sctp"
)

// sctpNodelayOn is the SCTP_NODELAY option value, a 4-byte integer (RFC 6458 §8.1.5).
// Package level because its address is handed to setsockopt as a uintptr, so it must
// not live on a stack that can move. Never written.
var sctpNodelayOn int32 = 1

// setSCTPNoDelay disables the Nagle-like bundling delay of one association.
func setSCTPNoDelay(conn *sctp.SCTPConn) error {
	if _, _, err := conn.Setsockopt(sctp.SCTP_NODELAY,
		uintptr(unsafe.Pointer(&sctpNodelayOn)), unsafe.Sizeof(sctpNodelayOn)); err != nil {
		return fmt.Errorf("amf: set SCTP_NODELAY: %w", err)
	}
	return nil
}

// enableNoDelay sets SCTP_NODELAY on an accepted association. With Nagle on, a small NGAP
// PDU waits for the peer's delayed SACK (about 200 ms). It is set per association, without
// relying on inheritance from the listener. A failure is logged and the association is still served.
func (s *Server) enableNoDelay(ctx context.Context, log *slog.Logger, conn *sctp.SCTPConn) {
	set := setSCTPNoDelay
	if s.setNoDelay != nil {
		set = s.setNoDelay
	}
	if err := set(conn); err != nil {
		ctx = logging.WithCorrelationID(ctx, "")
		logging.NewProcedureLogger(ctx, log, "TNLAssociationSetup").WarnContext(ctx,
			"SCTP_NODELAY not set, NGAP sends may be delayed",
			"nf", "AMF",
			"interface", "N2",
			"direction", "IN",
			"spec_ref", "TS 38.412 §7",
			"error", err,
		)
	}
}
