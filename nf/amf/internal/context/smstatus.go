package context

import "context"

// StatusSubscription carries the notifyId of one CreateSMContext from the SBI
// consumer back to the caller that stores the PDU session. The consumer sets
// NotifyID only when it actually sends a smContextStatusUri, so it stays empty
// under rel17. Ref: TS 29.502 §5.2.2.2.1, Table 6.1.6.2.2-1.
//
// oapi: none AMF-internal carrier, not an SBI body
type StatusSubscription struct {
	NotifyID string
}

type statusSubscriptionKey struct{}

// WithStatusSubscription returns ctx carrying a fresh StatusSubscription.
func WithStatusSubscription(ctx context.Context) (context.Context, *StatusSubscription) {
	s := &StatusSubscription{}
	return context.WithValue(ctx, statusSubscriptionKey{}, s), s
}

// StatusSubscriptionFrom returns the StatusSubscription of ctx, if any.
func StatusSubscriptionFrom(ctx context.Context) (*StatusSubscription, bool) {
	s, ok := ctx.Value(statusSubscriptionKey{}).(*StatusSubscription)
	return s, ok
}
