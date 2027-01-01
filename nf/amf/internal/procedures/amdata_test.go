package procedures

import (
	"context"
	"errors"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

func TestNRRestricted(t *testing.T) {
	l := func(s ...string) *[]string { return &s }
	for name, tc := range map[string]struct {
		d    *amfctx.AMData
		want bool
	}{
		"nil":                      {nil, false},
		"empty":                    {&amfctx.AMData{}, false},
		"rat NR":                   {&amfctx.AMData{RATRestrictions: []string{"NR"}}, true},
		"rat EUTRA":                {&amfctx.AMData{RATRestrictions: []string{"EUTRA"}}, false},
		"primary NR":               {&amfctx.AMData{PrimaryRATRestrictions: l("NR")}, true},
		"primary replaces rat":     {&amfctx.AMData{RATRestrictions: []string{"NR"}, PrimaryRATRestrictions: l("EUTRA")}, false},
		"allowed without NR":       {&amfctx.AMData{AllowedRATs: l("EUTRA")}, true},
		"allowed with NR":          {&amfctx.AMData{AllowedRATs: l("EUTRA", "NR")}, false},
		"allowed NR but rat NR":    {&amfctx.AMData{RATRestrictions: []string{"NR"}, AllowedRATs: l("NR")}, true},
		"core network type no rat": {&amfctx.AMData{CoreNetworkTypeRestrictions: []string{"EPC"}}, false},
	} {
		if got := NRRestricted(tc.d); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	d := AMDataFromSubscription(&UDMAMSubscription{CoreNetworkTypeRestrictions: []string{"5GC", "EPC"}})
	if len(d.CoreNetworkTypeRestrictions) != 1 || d.CoreNetworkTypeRestrictions[0] != "EPC" {
		t.Errorf("core network types = %v", d.CoreNetworkTypeRestrictions)
	}
}

func TestClassifyNSSAIChange(t *testing.T) {
	a := amfctx.SNSSAISubscribed{SST: 1, SD: "000001"}
	b := amfctx.SNSSAISubscribed{SST: 1, SD: "000002"}
	c := amfctx.SNSSAISubscribed{SST: 1, SD: "000003"}
	bAA := amfctx.SNSSAISubscribed{SST: 1, SD: "000002", SubjectToNSSAA: true}
	type l = []amfctx.SNSSAISubscribed
	for _, tc := range []struct {
		name                           string
		allowed, sub, newSub           l
		want                           NSSAICase
		wantAllowed, wantRemovedSlices int
	}{
		{"same", l{a, b}, l{a, b}, l{b, a}, NSSAIUnchanged, 2, 0},
		{"added", l{a}, l{a}, l{a, c}, NSSAICaseA, 1, 0},
		{"unused removed", l{a}, l{a, c}, l{a}, NSSAICaseA, 1, 0},
		{"some lost", l{a, b}, l{a, b}, l{a}, NSSAICaseB, 1, 1},
		{"all lost", l{a, b}, l{a, b}, l{c}, NSSAICaseC, 0, 2},
		{"empty", l{a, b}, l{a, b}, nil, NSSAICaseD, 0, 2},
		{"newly subject to NSSAA", l{a, b}, l{a, b}, l{a, bAA}, NSSAICaseB, 1, 1},
		{"already passed NSSAA", l{a, b}, l{a, bAA}, l{a, bAA, c}, NSSAICaseA, 2, 0},
		{"nothing before or after", nil, nil, nil, NSSAIUnchanged, 0, 0},
	} {
		got := ClassifyNSSAIChange(tc.allowed, tc.sub, nil, tc.newSub, nil)
		if got.Case != tc.want || len(got.NewAllowed) != tc.wantAllowed || len(got.Removed) != tc.wantRemovedSlices {
			t.Errorf("%s: case %q allowed %v removed %v", tc.name, got.Case, got.NewAllowed, got.Removed)
		}
	}
}

type ratUDM struct {
	regAudUDM
	restrictions []string
	deregs       *int
}

func (u ratUDM) GetAMSubscriptionData(ctx context.Context, supi string) (*UDMAMSubscription, error) {
	s, err := u.regAudUDM.GetAMSubscriptionData(ctx, supi)
	if err == nil {
		s.RATRestrictions = u.restrictions
	}
	return s, err
}

func (u ratUDM) DeregisterUECM(context.Context, string) error { *u.deregs++; return nil }

func TestPhase3RejectsRestrictedNR(t *testing.T) {
	for _, tc := range []struct {
		name            string
		spec, emergency bool
		reject          bool
	}{
		{"rel19", true, false, true},
		{"rel17", false, false, false},
		{"rel19 emergency", true, true, false},
	} {
		deregs := 0
		h, mgr := newRegAudRegistration(t, nil, ratUDM{
			regAudUDM:    regAudUDM{allowed: []amfctx.SNSSAISubscribed{{SST: 1}}},
			restrictions: []string{"NR"}, deregs: &deregs})
		h.WithAMDataSpecLiteral(tc.spec)
		ue := mgr.AllocateUEContext(1)
		mgr.SetSUPI(ue, "imsi-001010000000001")
		if tc.emergency {
			ue.RegistrationType = byte(nas.RegistrationTypeEmergency)
		}
		_, err := h.Phase3_ProcessSMCComplete(context.Background(), ue)
		var rc *ErrRejectCause
		rejected := errors.As(err, &rc) && rc.Cause == nas.CauseNoSuitableCellsInTA
		if rejected != tc.reject || (tc.reject && deregs != 1) || (!tc.spec && ue.AMData != nil) {
			t.Errorf("%s: err=%v deregs=%d amdata=%v", tc.name, err, deregs, ue.AMData)
		}
	}
}
