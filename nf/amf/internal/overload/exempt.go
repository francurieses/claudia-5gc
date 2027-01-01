package overload

import "github.com/francurieses/claudia-5gc/shared/ngap/ngapType"

// ExemptRRCCause reports whether a registration that arrived with this RRC
// Establishment Cause is never rejected for congestion: emergency, high priority
// access (including MPS and MCS) and mobile terminated access. A nil cause
// (absent) is rejectable. Ref: TS 24.501 §5.3.9 a), c), e), f); TS 38.413 §9.3.1.111
func ExemptRRCCause(cause *int64) bool {
	if cause == nil {
		return false
	}
	switch *cause {
	case int64(ngapType.RRCEstablishmentCausePresentEmergency),
		int64(ngapType.RRCEstablishmentCausePresentHighPriorityAccess),
		int64(ngapType.RRCEstablishmentCausePresentMtAccess),
		int64(ngapType.RRCEstablishmentCausePresentMpsPriorityAccess),
		int64(ngapType.RRCEstablishmentCausePresentMcsPriorityAccess):
		return true
	}
	return false
}
