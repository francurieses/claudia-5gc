package procedures

// Tests for the Registration Accept TAI list (registration area).
// Ref: TS 24.501 §9.11.3.9, §5.5.1.2.4

import (
	"bytes"
	"testing"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	"github.com/francurieses/claudia-5gc/shared/nas"
)

func TestBuildTAIList_ConfiguredTACs(t *testing.T) {
	h := &RegistrationHandler{plmnMCC: "001", plmnMNC: "01"}
	h.WithServedTACs([]uint32{1, 2})
	ue := &amfctx.UEContext{TAI: amfctx.TAI{MCC: "001", MNC: "01", TAC: 1}}

	got := h.buildTAIList(ue)
	want := nas.EncodeTAIList("001", "01", []uint32{1, 2})
	if !bytes.Equal(got, want) {
		t.Fatalf("buildTAIList: got %x, want %x", got, want)
	}
}

// TestBuildTAIList_OnlyServedTACs: the current TAC is no longer appended to the
// registration area (AMF-046); an unserved current TAI is rejected earlier.
func TestBuildTAIList_OnlyServedTACs(t *testing.T) {
	h := &RegistrationHandler{plmnMCC: "001", plmnMNC: "01"}
	h.WithServedTACs([]uint32{7})
	ue := &amfctx.UEContext{TAI: amfctx.TAI{MCC: "001", MNC: "01", TAC: 3}}

	got := h.buildTAIList(ue)
	want := nas.EncodeTAIList("001", "01", []uint32{7})
	if !bytes.Equal(got, want) {
		t.Fatalf("buildTAIList: got %x, want %x", got, want)
	}
}

func TestServesTAI(t *testing.T) {
	served := &RegistrationHandler{plmnMCC: "001", plmnMNC: "01"}
	served.WithServedTACs([]uint32{1, 2})
	open := &RegistrationHandler{plmnMCC: "001", plmnMNC: "01"}
	for _, tc := range []struct {
		name string
		h    *RegistrationHandler
		tai  amfctx.TAI
		want bool
	}{
		{"served TAC", served, amfctx.TAI{MCC: "001", MNC: "01", TAC: 2}, true},
		{"unserved TAC", served, amfctx.TAI{MCC: "001", MNC: "01", TAC: 99}, false},
		{"unserved PLMN", served, amfctx.TAI{MCC: "999", MNC: "99", TAC: 1}, false},
		{"empty served set serves any TAC of the PLMN", open, amfctx.TAI{MCC: "001", MNC: "01", TAC: 99}, true},
		{"empty served set, other PLMN", open, amfctx.TAI{MCC: "999", MNC: "99", TAC: 1}, false},
	} {
		if got := tc.h.ServesTAI(tc.tai); got != tc.want {
			t.Errorf("%s: ServesTAI = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBuildTAIList_NoConfigFallsBackToCurrentTAI(t *testing.T) {
	h := &RegistrationHandler{plmnMCC: "001", plmnMNC: "01"}
	ue := &amfctx.UEContext{TAI: amfctx.TAI{MCC: "001", MNC: "01", TAC: 1}}

	got := h.buildTAIList(ue)
	want := nas.EncodeTAIList("001", "01", []uint32{1})
	if !bytes.Equal(got, want) {
		t.Fatalf("buildTAIList: got %x, want %x", got, want)
	}
}
