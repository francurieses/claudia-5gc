//go:build functional

// n2_handover_abort_steps_test.go — in-process godog steps for n2_handover_abort.feature
// (AMF-013: abort, supersede and late-message handling of an N2 handover).
//
// The world is the one of the AMF-011 / AMF-012 steps (xn_handover_steps_test.go and
// handover_smf_leg_steps_test.go): a real *ngap.Server, fake SCTP transports and the
// injectable SMF fake behind the ngap hooks. NGAP messages are never cleared during a
// scenario, so every "received exactly" list covers everything since the scenario start.
// The JSON body of the HO cancel (hoState CANCELLED, cause HO_FAILURE) is added by
// HTTPSMFClient and covered by nf/amf/cmd/amf/smf_update_test.go; the fake asserts the hook
// it was registered on.
//
// Ref: TS 38.413 §8.3.3.2, §8.4.1.3, §8.4.2.3, §10.6; TS 29.502 §5.2.2.3.4.4.
package features_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cucumber/godog"
	libngap "github.com/francurieses/claudia-5gc/shared/ngap"
	"github.com/francurieses/claudia-5gc/shared/ngap/ngapType"
	"github.com/free5gc/aper"
	"github.com/ishidawataru/sctp"

	amfctx "github.com/francurieses/claudia-5gc/nf/amf/internal/context"
	amfngap "github.com/francurieses/claudia-5gc/nf/amf/internal/ngap"
)

const (
	kindCancel = "CANCELLED"

	abortFeature = "n2_handover_abort.feature"
)

// TestN2HandoverAbortFeatures runs the AMF-013 feature strictly: an undefined or pending
// step fails the run.
func TestN2HandoverAbortFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeScenario,
		Options: &godog.Options{
			Format:   "pretty",
			Paths:    []string{abortFeature},
			Strict:   true,
			TestingT: t,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("n2_handover_abort.feature failed")
	}
}

type abGNB struct {
	ctx  *amfngap.GNBContext
	ln   *xnLink
	addr string
}

type abortWorld struct {
	second *abGNB // second target gNB (T13)
	// ackRAN is the RAN UE NGAP ID of the first ACKNOWLEDGE of the scenario.
	ackRAN int64
	// ackFirst is set when the first ACKNOWLEDGE arrived before any HO cancel.
	ackFirst bool
}

var abW abortWorld

func (w *abortWorld) gnb(name string) (abGNB, error) {
	x := &xnW
	switch {
	case x.src != nil && x.src.Name == name:
		return abGNB{x.src, x.srcLn, x.srcAddr}, nil
	case x.tgt != nil && x.tgt.Name == name:
		return abGNB{x.tgt, x.tgtLn, x.tgtAddr}, nil
	case w.second != nil && w.second.ctx.Name == name:
		return *w.second, nil
	}
	return abGNB{}, fmt.Errorf("unknown gNB %q", name)
}

// abMessageName names an NGAP PDU written by the AMF.
func abMessageName(raw []byte) (string, *ngapType.NGAPPDU, error) {
	pdu, err := libngap.Decoder(raw)
	if err != nil {
		return "", nil, fmt.Errorf("free5gc/ngap decode: %w", err)
	}
	switch {
	case pdu.InitiatingMessage != nil:
		v := pdu.InitiatingMessage.Value
		switch {
		case v.HandoverRequest != nil:
			return "HandoverRequest", pdu, nil
		case v.UEContextReleaseCommand != nil:
			return "UEContextReleaseCommand", pdu, nil
		case v.ErrorIndication != nil:
			return "ErrorIndication", pdu, nil
		}
	case pdu.SuccessfulOutcome != nil:
		v := pdu.SuccessfulOutcome.Value
		switch {
		case v.HandoverCommand != nil:
			return "HandoverCommand", pdu, nil
		case v.NGResetAcknowledge != nil:
			return "NGResetAcknowledge", pdu, nil
		}
	case pdu.UnsuccessfulOutcome != nil:
		if pdu.UnsuccessfulOutcome.Value.HandoverPreparationFailure != nil {
			return "HandoverPreparationFailure", pdu, nil
		}
	}
	return "", pdu, fmt.Errorf("unexpected NGAP message written by the AMF (present=%d)", pdu.Present)
}

// written returns the messages written to gNB name, checking PPID 60 on each.
func (w *abortWorld) written(name string) ([]string, []xnSent, error) {
	g, err := w.gnb(name)
	if err != nil {
		return nil, nil, err
	}
	sent := g.ln.pdus()
	names := []string{}
	for _, p := range sent {
		if p.ppid != 60 {
			return nil, nil, fmt.Errorf("PDU to %s written with PPID %d, want 60", name, p.ppid)
		}
		n, _, err := abMessageName(p.raw)
		if err != nil {
			return nil, nil, err
		}
		names = append(names, n)
	}
	return names, sent, nil
}

// only returns the single message of kind written to gNB name.
func (w *abortWorld) only(gnbName, kind string) (*ngapType.NGAPPDU, xnSent, error) {
	names, sent, err := w.written(gnbName)
	if err != nil {
		return nil, xnSent{}, err
	}
	var pdu *ngapType.NGAPPDU
	var at xnSent
	n := 0
	for i, name := range names {
		if name != kind {
			continue
		}
		n++
		_, pdu, _ = abMessageName(sent[i].raw)
		at = sent[i]
	}
	if n != 1 {
		return nil, xnSent{}, fmt.Errorf("gNB %s received %d %s, want exactly 1 (all: %v)", gnbName, n, kind, names)
	}
	return pdu, at, nil
}

func (w *abortWorld) prepFailure() (*ngapType.HandoverPreparationFailure, error) {
	pdu, _, err := w.only(xnW.src.Name, "HandoverPreparationFailure")
	if err != nil {
		return nil, err
	}
	return pdu.UnsuccessfulOutcome.Value.HandoverPreparationFailure, nil
}

func abAdmitted(list string) []amfngap.PDUSessionHOAdmittedItem {
	var out []amfngap.PDUSessionHOAdmittedItem
	for _, p := range hoPSIList(list) {
		out = append(out, amfngap.PDUSessionHOAdmittedItem{
			PDUSessionID: uint8(p), HandoverRequestAcknowledgeTransfer: []byte{0xEE, uint8(p)}})
	}
	return out
}

func abFailed(list string) ([]amfngap.PDUSessionHOFailedItem, error) {
	var out []amfngap.PDUSessionHOFailedItem
	for _, p := range hoPSIList(list) {
		tr, err := aper.MarshalWithParams(ngapType.HandoverResourceAllocationUnsuccessfulTransfer{
			Cause: ngapType.Cause{Present: ngapType.CausePresentRadioNetwork,
				RadioNetwork: &ngapType.CauseRadioNetwork{Value: ngapType.CauseRadioNetworkPresentRadioResourcesNotAvailable}},
		}, "valueExt")
		if err != nil {
			return nil, fmt.Errorf("marshal HandoverResourceAllocationUnsuccessfulTransfer: %w", err)
		}
		out = append(out, amfngap.PDUSessionHOFailedItem{PDUSessionID: uint8(p), HandoverResourceAllocationUnsuccessfulTransfer: tr})
	}
	return out, nil
}

// abFirstContainer is the Target to Source Transparent Container of the first ACKNOWLEDGE.
var abFirstContainer = []byte{0x07, 0x5A, 0x01}

func (w *abortWorld) ack(ranID int64, admitted []amfngap.PDUSessionHOAdmittedItem, failed []amfngap.PDUSessionHOFailedItem, container []byte) error {
	x, h := &xnW, &hoW
	h.n2 = true
	if w.ackRAN == 0 {
		w.ackRAN = ranID
		w.ackFirst = len(h.fake.callsOf(kindCancel, -1)) == 0 && x.srv.HasPendingN2HandoverForTest(x.amfID)
	}
	ack := &amfngap.HandoverRequestAckMsg{
		AMFUENGAPId: x.amfID, RANUENGAPId: ranID, TargetToSourceTransparentContainer: container,
		AdmittedSessions: admitted, FailedSessions: failed,
	}
	if h.fake.hasAnyBlock() {
		x.srv.StartHandoverRequestAcknowledgeForTest(h.ctx(), x.tgt, ack)
		return nil
	}
	x.srv.HandleHandoverRequestAcknowledgeForTest(h.ctx(), x.tgt, ack)
	return nil
}

// notify delivers a HANDOVER NOTIFY from gnbName. It never waits on a held SMF answer: a
// NOTIFY that does not claim the handover returns at once.
func (w *abortWorld) notify(gnbName string, amfID, ranID int64) error {
	g, err := w.gnb(gnbName)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		xnW.srv.HandleHandoverNotifyForTest(hoW.ctx(), g.ctx, &amfngap.HandoverNotifyMsg{AMFUENGAPId: amfID, RANUENGAPId: ranID})
	}()
	select {
	case <-done:
		return nil
	case <-time.After(hoWait):
		return fmt.Errorf("HANDOVER NOTIFY handler did not return within %v", hoWait)
	}
}

// dispatch feeds a gNB-originated PDU through the server dispatcher.
func (w *abortWorld) dispatch(gnbName string, pdu []byte, err error) error {
	if err != nil {
		return err
	}
	g, err := w.gnb(gnbName)
	if err != nil {
		return err
	}
	xnW.srv.DispatchNGAPForTest(hoW.ctx(), g.ctx, pdu)
	return nil
}

// lose ends or resets the association of gnbName.
func (w *abortWorld) lose(gnbName, how string) error {
	g, err := w.gnb(gnbName)
	if err != nil {
		return err
	}
	switch how {
	case "SCTP loss":
		xnW.srv.LoseGNBAssociationForTest(context.Background(), g.ctx)
		return nil
	case "NG RESET reset-all":
		pdu, err := amfngap.BuildNGResetForTest(amfngap.NGResetParams{ResetAll: true})
		return w.dispatch(gnbName, pdu, err)
	case "NG RESET partOfNG-Interface for the UE":
		amfID := xnW.amfID
		item := amfngap.ResetItem{AMF: &amfID}
		if gnbName == xnW.tgt.Name && w.ackRAN != 0 {
			ran := w.ackRAN
			item.RAN = &ran
		}
		pdu, err := amfngap.BuildNGResetForTest(amfngap.NGResetParams{Items: []amfngap.ResetItem{item}})
		return w.dispatch(gnbName, pdu, err)
	}
	return fmt.Errorf("unknown association loss %q", how)
}

// failWrites makes the transport of gNB name fail for messages of kind; failed writes are
// not recorded as received.
func (w *abortWorld) failWrites(name, kind string) error {
	g, err := w.gnb(name)
	if err != nil {
		return err
	}
	g.ctx.SetTransportForTest(g.addr, func(pdu []byte, info *sctp.SndRcvInfo) (int, error) {
		if n, _, err := abMessageName(pdu); err == nil && n == kind {
			return 0, errors.New("sctp: write: broken pipe")
		}
		return g.ln.write(pdu, info)
	})
	return nil
}

// cancels asserts exactly one HO cancel per listed PSI and none else, and the order: the
// source is answered (and, when the ACK preceded the abort, the target released) before.
func (w *abortWorld) cancels(list string) error {
	f := hoW.fake
	want := hoPSIList(list)
	if !xnW.srv.WaitUESerialForTest(xnW.amfID) {
		return fmt.Errorf("the UE serial queue did not drain")
	}
	calls := f.callsOf(kindCancel, -1)
	got := map[int]int{}
	for _, c := range calls {
		got[int(c.psi)]++
		if c.ref != fmt.Sprintf("smctx-%d", c.psi) {
			return fmt.Errorf("cancel for PDU session id %d used SM context %q", c.psi, c.ref)
		}
	}
	if len(calls) != len(want) {
		return fmt.Errorf("HO cancel per PSI = %v, want one for each of %v", got, want)
	}
	for _, p := range want {
		if got[p] != 1 {
			return fmt.Errorf("HO cancel per PSI = %v, want one for each of %v", got, want)
		}
	}
	for gnbName, kind := range map[string]string{xnW.src.Name: "HandoverPreparationFailure", xnW.tgt.Name: "UEContextReleaseCommand"} {
		if kind == "UEContextReleaseCommand" && !w.ackFirst {
			continue // a release that answers a late ACK follows the cancel
		}
		names, sent, err := w.written(gnbName)
		if err != nil {
			return err
		}
		for i, n := range names {
			if n != kind {
				continue
			}
			for _, c := range calls {
				if c.at.Before(sent[i].at) {
					return fmt.Errorf("HO cancel of PDU session id %d sent before the %s to %s was written", c.psi, kind, gnbName)
				}
			}
		}
	}
	return nil
}

func initN2HandoverAbortSteps(sc *godog.ScenarioContext) {
	w := &abW
	h := &hoW
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		*w = abortWorld{}
		return ctx, nil
	})

	// ---- Givens
	sc.Step(`^the SMF fake answers every HO cancel with 200 hoState "CANCELLED"$`, func() error {
		f := h.fake
		xnW.srv.SetHandoverCancelHandler(func(_ context.Context, ref string) amfngap.SMFUpdateResult {
			f.record(kindCancel, ref, nil)
			return amfngap.SMFUpdateResult{HTTPStatus: 200, HoState: kindCancel}
		})
		return nil
	})
	sc.Step(`^the source gNB sends a HANDOVER REQUIRED towards "([^"]+)" listing the PDU session ids "([^"]+)" with valid HandoverRequiredTransfers$`,
		func(target, list string) error {
			var psis []uint8
			for _, p := range hoPSIList(list) {
				psis = append(psis, uint8(p))
			}
			req, err := h.newRequired(target, psis, true)
			h.hoReq = req
			return err
		})
	sc.Step(`^the HANDOVER COMMAND build is made to fail$`, func() error {
		xnW.srv.FailHandoverCommandBuildForTest(true)
		return nil
	})
	sc.Step(`^the HANDOVER REQUEST (build|SCTP write) is made to fail$`, func(what string) error {
		if what == "build" {
			xnW.srv.FailHandoverRequestBuildForTest(true)
			return nil
		}
		return w.failWrites(xnW.tgt.Name, "HandoverRequest")
	})
	sc.Step(`^the SCTP write of the HANDOVER COMMAND on gNB "([^"]+)" fails$`, func(name string) error {
		return w.failWrites(name, "HandoverCommand")
	})

	// ---- Whens: target answers
	sc.Step(`^the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID (\d+) admitting PDU session ids "([^"]+)"$`,
		func(ran int, list string) error {
			return w.ack(int64(ran), abAdmitted(list), nil, abFirstContainer)
		})
	sc.Step(`^the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID (\d+) admitting no PDU session and failing PDU session ids "([^"]+)"$`,
		func(ran int, failed string) error {
			f, err := abFailed(failed)
			if err != nil {
				return err
			}
			return w.ack(int64(ran), nil, f, abFirstContainer)
		})
	sc.Step(`^the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID (\d+) admitting PDU session ids "([^"]+)" and failing PDU session ids "([^"]+)"$`,
		func(ran int, list, failed string) error {
			f, err := abFailed(failed)
			if err != nil {
				return err
			}
			return w.ack(int64(ran), abAdmitted(list), f, abFirstContainer)
		})
	sc.Step(`^the target gNB delivers a second HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID (\d+) and a different Target to Source Transparent Container$`,
		func(ran int) error {
			return w.ack(int64(ran), abAdmitted("1,2"), nil, []byte{0xBB, 0xBB})
		})
	sc.Step(`^the target gNB sends a HANDOVER FAILURE with Cause radioNetwork "([^"]+)"(?: and a Target to Source Failure Transparent Container "([0-9a-f]+)")?$`,
		func(cause, container string) error {
			v, err := hoRadioCause(cause)
			if err != nil {
				return err
			}
			c, err := hex.DecodeString(container)
			if err != nil {
				return err
			}
			pdu, err := amfngap.BuildHandoverFailureForTest(xnW.amfID, &ngapType.Cause{
				Present: ngapType.CausePresentRadioNetwork, RadioNetwork: &ngapType.CauseRadioNetwork{Value: v}}, c)
			return w.dispatch(xnW.tgt.Name, pdu, err)
		})
	sc.Step(`^the target gNB sends a HANDOVER FAILURE without the Cause IE$`, func() error {
		pdu, err := amfngap.BuildHandoverFailureForTest(xnW.amfID, nil, nil)
		return w.dispatch(xnW.tgt.Name, pdu, err)
	})
	sc.Step(`^the target gNB sends an ERROR INDICATION for AMF UE NGAP ID (\d+)$`, func(id int) error {
		amfID, ran := int64(id), int64(9)
		pdu, err := amfngap.BuildErrorIndication(amfngap.ErrorIndicationParams{
			AMFUENGAPID: &amfID, RANUENGAPID: &ran,
			CausePresent: ngapType.CausePresentProtocol, CauseValue: int64(ngapType.CauseProtocolPresentUnspecified)})
		return w.dispatch(xnW.tgt.Name, pdu, err)
	})

	// ---- Whens: association events
	sc.Step(`^the (source|target) gNB association is lost by (.+)$`, func(side, how string) error {
		if side == "source" {
			return w.lose(xnW.src.Name, how)
		}
		return w.lose(xnW.tgt.Name, how)
	})
	sc.Step(`^the source gNB sends a UE CONTEXT RELEASE REQUEST for the UE$`, func() error {
		xnW.srv.HandleUEContextReleaseRequestForTest(hoW.ctx(), xnW.src, &amfngap.UEContextReleaseRequestMsg{
			AMFUENGAPId: xnW.amfID, RANUENGAPId: xnW.ranOld,
			CausePresent: ngapType.CausePresentRadioNetwork,
			CauseValue:   int64(ngapType.CauseRadioNetworkPresentUserInactivity)})
		return nil
	})
	sc.Step(`^gNB "([^"]+)" delivers a UE CONTEXT RELEASE COMPLETE for AMF UE NGAP ID (\d+) and RAN UE NGAP ID (\d+)$`,
		func(name string, amfID, ran int) error {
			g, err := w.gnb(name)
			if err != nil {
				return err
			}
			xnW.srv.HandleUEContextReleaseCompleteForTest(hoW.ctx(), g.ctx,
				&amfngap.UEContextReleaseCompleteMsg{AMFUENGAPId: int64(amfID), RANUENGAPId: int64(ran)})
			return nil
		})
	sc.Step(`^gNB "([^"]+)" delivers a HANDOVER NOTIFY for AMF UE NGAP ID (\d+) and RAN UE NGAP ID (\d+)$`,
		func(name string, amfID, ran int) error { return w.notify(name, int64(amfID), int64(ran)) })
	sc.Step(`^the AMF has finished all queued work of the N2 handover$`, func() error {
		if !xnW.srv.WaitUESerialForTest(xnW.amfID) {
			return fmt.Errorf("the UE serial queue did not drain")
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			xnW.srv.WaitN2HandoverForTest(xnW.amfID)
		}()
		select {
		case <-done:
			return nil
		case <-time.After(hoWait):
			return fmt.Errorf("the N2 handover work did not finish within %v", hoWait)
		}
	})

	// ---- Thens: NGAP messages
	sc.Step(`^gNB "([^"]+)" received exactly the NGAP messages "([^"]*)"$`, func(name, list string) error {
		want := []string{}
		for _, m := range strings.Split(list, ",") {
			if m = strings.TrimSpace(m); m != "" {
				want = append(want, m)
			}
		}
		got, _, err := w.written(name)
		if err != nil {
			return err
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			return fmt.Errorf("gNB %s received %v, want %v", name, got, want)
		}
		return nil
	})
	sc.Step(`^gNB "([^"]+)" received no NGAP message$`, func(name string) error {
		got, _, err := w.written(name)
		if err != nil {
			return err
		}
		if len(got) != 0 {
			return fmt.Errorf("gNB %s received %v, want nothing", name, got)
		}
		return nil
	})
	sc.Step(`^the HANDOVER PREPARATION FAILURE carries misc cause "unspecified"$`, func() error {
		f, err := w.prepFailure()
		if err != nil {
			return err
		}
		for _, ie := range f.ProtocolIEs.List {
			if c := ie.Value.Cause; c != nil {
				return xnCauseMatches(*c, "misc", "unspecified")
			}
		}
		return fmt.Errorf("no Cause IE")
	})
	sc.Step(`^the HANDOVER PREPARATION FAILURE has no Target to Source Failure Transparent Container$`, func() error {
		f, err := w.prepFailure()
		if err != nil {
			return err
		}
		for _, ie := range f.ProtocolIEs.List {
			if ie.Id.Value == ngapType.ProtocolIEIDTargettoSourceFailureTransparentContainer {
				return fmt.Errorf("unexpected Target to Source Failure Transparent Container")
			}
		}
		return nil
	})
	sc.Step(`^the HANDOVER PREPARATION FAILURE carries the Target to Source Failure Transparent Container "([0-9a-f]+)" as its last IE$`, func(h string) error {
		want, err := hex.DecodeString(h)
		if err != nil {
			return err
		}
		f, err := w.prepFailure()
		if err != nil {
			return err
		}
		last := f.ProtocolIEs.List[len(f.ProtocolIEs.List)-1]
		c := last.Value.TargettoSourceFailureTransparentContainer
		if last.Id.Value != ngapType.ProtocolIEIDTargettoSourceFailureTransparentContainer || c == nil {
			return fmt.Errorf("last IE id = %d, want the Target to Source Failure Transparent Container", last.Id.Value)
		}
		return hoEqBytes("failure container", c.Value, want)
	})
	sc.Step(`^the UE CONTEXT RELEASE COMMAND to gNB "([^"]+)" carries the UE NGAP ID pair (\d+) and (\d+) and radioNetwork cause "([^"]+)" \((\d+)\)$`,
		func(name string, amfID, ran int, cause string, num int) error {
			pdu, _, err := w.only(name, "UEContextReleaseCommand")
			if err != nil {
				return err
			}
			var pair, gotCause bool
			for _, ie := range pdu.InitiatingMessage.Value.UEContextReleaseCommand.ProtocolIEs.List {
				if ids := ie.Value.UENGAPIDs; ids != nil {
					p := ids.UENGAPIDPair
					if p == nil || p.AMFUENGAPID.Value != int64(amfID) || p.RANUENGAPID.Value != int64(ran) {
						return fmt.Errorf("UE NGAP IDs = %+v, want pair %d/%d", ids, amfID, ran)
					}
					pair = true
				}
				if c := ie.Value.Cause; c != nil {
					if err := hoCauseIs(*c, cause, num); err != nil {
						return err
					}
					gotCause = true
				}
			}
			if !pair || !gotCause {
				return fmt.Errorf("release command lacks the ID pair or the Cause")
			}
			return nil
		})
	sc.Step(`^the ERROR INDICATION to gNB "([^"]+)" has radioNetwork cause "unknown-local-UE-NGAP-ID" and AMF UE NGAP ID (\d+) and RAN UE NGAP ID (\d+)$`,
		func(name string, amfID, ran int) error {
			_, at, err := w.only(name, "ErrorIndication")
			if err != nil {
				return err
			}
			v, ok, err := amfngap.DecodeOutboundErrorIndicationForTest(at.raw)
			if err != nil || !ok {
				return fmt.Errorf("not an ERROR INDICATION: %v", err)
			}
			if !v.HasAMFUENGAPID || !v.HasRANUENGAPID || v.AMFUENGAPID != int64(amfID) || v.RANUENGAPID != int64(ran) ||
				v.CausePresent != ngapType.CausePresentRadioNetwork ||
				v.CauseValue != int64(ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID) {
				return fmt.Errorf("ERROR INDICATION = %+v", v)
			}
			return nil
		})
	sc.Step(`^the HANDOVER COMMAND carries the Target to Source Transparent Container of the first ACKNOWLEDGE$`, func() error {
		pdu, _, err := w.only(xnW.src.Name, "HandoverCommand")
		if err != nil {
			return err
		}
		for _, ie := range pdu.SuccessfulOutcome.Value.HandoverCommand.ProtocolIEs.List {
			if c := ie.Value.TargetToSourceTransparentContainer; c != nil {
				return hoEqBytes("Target to Source Transparent Container", c.Value, abFirstContainer)
			}
		}
		return fmt.Errorf("no Target to Source Transparent Container")
	})

	// ---- Thens: SMF
	sc.Step(`^the SMF fake received exactly one HO cancel \(hoState "CANCELLED", cause "HO_FAILURE"\) for each of the PDU session ids "([^"]+)" and for no other PDU session$`, w.cancels)
	sc.Step(`^the SMF fake received no HO cancel$`, func() error {
		if !h.fake.quiet(100*time.Millisecond, func() bool { return len(h.fake.callsOf(kindCancel, -1)) > 0 }) {
			return fmt.Errorf("HO cancel sent: %d call(s)", len(h.fake.callsOf(kindCancel, -1)))
		}
		return nil
	})
	sc.Step(`^every HO cancel was received before the first UpdateSMContext with upCnxState "DEACTIVATED"$`, func() error {
		cancels := h.fake.callsOf(kindCancel, -1)
		if len(cancels) == 0 {
			return fmt.Errorf("no HO cancel received")
		}
		for _, d := range h.fake.callsOf(kindDeact, -1) {
			for _, c := range cancels {
				if d.at.Before(c.at) {
					return fmt.Errorf("DEACTIVATED of PDU session id %d preceded the HO cancel of %d", d.psi, c.psi)
				}
			}
		}
		return nil
	})
	sc.Step(`^every HO cancel was received before the PREPARING request of the second HANDOVER REQUIRED$`, func() error {
		h.fake.mu.Lock()
		defer h.fake.mu.Unlock()
		preps, lastCancel, secondPrep := 0, -1, -1
		for i, c := range h.fake.calls {
			switch {
			case c.kind == kindCancel:
				lastCancel = i
			case c.kind == kindPreparing && c.psi == 1:
				if preps++; preps == 2 {
					secondPrep = i
				}
			}
		}
		if lastCancel < 0 || secondPrep < 0 || lastCancel > secondPrep {
			return fmt.Errorf("last cancel at call %d, second PREPARING at call %d", lastCancel, secondPrep)
		}
		return nil
	})

	// ---- Thens: state and logs
	sc.Step(`^the UE context is not removed by the RELEASE COMPLETE of the target$`, func() error {
		ue, ok := xnW.mgr.GetByNGAPId(xnW.amfID)
		if !ok || ue != xnW.ue {
			return fmt.Errorf("UE context removed")
		}
		if xnW.src.UEs[xnW.ranOld] != xnW.ue {
			return fmt.Errorf("source gNB no longer maps the UE as connected")
		}
		return nil
	})
	sc.Step(`^the N2 handover of AMF UE NGAP ID (\d+) is still pending$`, func(id int) error {
		if !xnW.srv.HasPendingN2HandoverForTest(int64(id)) {
			return fmt.Errorf("the N2 handover is no longer pending")
		}
		return nil
	})
	sc.Step(`^the pending N2 handover keeps target RAN UE NGAP ID (\d+)$`, func(ran int) error {
		got, ok := xnW.srv.PendingN2TargetRANIDForTest(xnW.amfID)
		if !ok || got != int64(ran) {
			return fmt.Errorf("pending target RAN UE NGAP ID = %d (known %v), want %d", got, ok, ran)
		}
		return nil
	})
	sc.Step(`^a WARN is logged with late_message and action "([^"]+)"$`, func(action string) error {
		if _, ok := hoLogFind(func(r xnRec) bool {
			return r.level == slog.LevelWarn && r.attrs["late_message"] != "" && r.attrs["action"] == action
		}); !ok {
			return fmt.Errorf("no WARN log record with late_message and action %q", action)
		}
		return nil
	})
}

// addSecondTarget adds a further NG_READY target gNB next to "gnb-target".
func (w *abortWorld) addSecondTarget(name string) {
	ln, addr := &xnLink{}, "10.0.0.3:1"
	g := &amfngap.GNBContext{
		Name: name, GlobalGNBID: []byte{0, 0, 3},
		UEs: map[int64]*amfctx.UEContext{}, IdleUEs: map[int64]*amfctx.UEContext{},
	}
	g.SetTransportForTest(addr, ln.write)
	xnW.srv.AddGNBForTest(addr, g)
	xnW.srv.CompleteNGSetupForTest(g)
	w.second = &abGNB{g, ln, addr}
}
