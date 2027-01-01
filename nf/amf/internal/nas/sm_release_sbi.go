package nasmsg

// sm_release_sbi.go - the Nsmf_PDUSession_ReleaseSMContext seam between the NAS
// procedures and the SMF client, with the Cause values the AMF sends.
// Design: docs/procedures/PduSessionRelease.md §4, §6.
// Ref: TS 29.502 §5.2.2.4, §6.1.6.2.6 (SmContextReleaseData), §6.1.6.3.8 (Cause).

import "context"

// Values of the Cause attribute of SmContextReleaseData sent by the AMF. A value
// is sent only when its description fits the trigger; otherwise it is omitted.
// Ref: TS 29.502 Table 6.1.6.3.8-1
const (
	// SMReleaseCausePDUSessionStatusMismatch: PDU session status differs
	// between UE and AMF. Ref: TS 29.502 Table 6.1.6.3.8-1
	SMReleaseCausePDUSessionStatusMismatch = "PDU_SESSION_STATUS_MISMATCH"
	// SMReleaseCauseDuplicateSessionID: the UE requests a new PDU session with
	// an identical PDU session ID. Ref: TS 29.502 Table 6.1.6.3.8-1
	SMReleaseCauseDuplicateSessionID = "REL_DUE_TO_DUPLICATE_SESSION_ID"
	// SMReleaseCauseReactivation: release due to PDU session reactivation
	// (5GSM cause #39). Ref: TS 29.502 Table 6.1.6.3.8-1
	SMReleaseCauseReactivation = "REL_DUE_TO_REACTIVATION"
	// SMReleaseCauseSubscriptionChange: UE subscription changes.
	// Ref: TS 29.502 Table 6.1.6.3.8-1
	SMReleaseCauseSubscriptionChange = "REL_DUE_TO_SUBSCRIPTION_CHANGE"
	// SMReleaseCauseSliceNotAvailable: the S-NSSAI of the session is no longer
	// in the Allowed NSSAI. Ref: TS 29.502 §5.2.2.4, Table 6.1.6.3.8-1
	SMReleaseCauseSliceNotAvailable = "REL_DUE_TO_SLICE_NOT_AVAILABLE"
)

// SMContextReleaseData carries the request attributes of
// Nsmf_PDUSession_ReleaseSMContext. The zero value encodes as {}.
// Ref: TS 29.502 §6.1.6.2.6
type SMContextReleaseData struct {
	Cause string `json:"cause,omitempty"`
}

// SMContextReleaser releases an SM context at the SMF. An unknown SM context is
// reported as an error wrapping ErrSMContextNotFound, which callers treat as
// already released. The Sender of the NAS handler implements it when an SMF
// client is wired. Ref: TS 29.502 §5.2.2.4
type SMContextReleaser interface {
	ReleaseSMContext(ctx context.Context, smContextRef string, data SMContextReleaseData) error
}
