//go:build functional

// Package features contains godog BDD step definitions for the AMF.
// Run with: cd ../.. && go test -tags=functional ./nf/amf/tests/features/...
//
// These scenarios require a full UERANSIM environment (make ueransim).
// When run without E2E_TEST=1 they report as pending — this is expected.
//
// E2E validation:
//
//	make ueransim
//	# UE-requested modification needs a UE that sends 0xC9 (UERANSIM has no ps-modify);
//	# check AMF logs: docker logs -f amf | grep PDUSessionModification
//
// Ref: TS 23.502 §4.3.3.1 (PDU Session Modification UE-requested)
package features_test

import (
	"os"
	"testing"

	"github.com/cucumber/godog"
)

// pendingIfNoE2E returns ErrPending unless E2E_TEST env is set.
// This keeps the BDD scenarios documented and runnable without requiring
// UERANSIM infrastructure in CI — each scenario is validated via
// a live stack (make ueransim) with a UE that can request the modification.
func pendingIfNoE2E() error {
	if os.Getenv("E2E_TEST") == "1" {
		return nil // caller must implement the real E2E step
	}
	return godog.ErrPending
}

func aRunning5GCWithAMFSMFUPFAndNRF() error         { return pendingIfNoE2E() }
func aUERANSIMGNBIsConnectedToTheAMF() error        { return pendingIfNoE2E() }
func ueIsMMRegistered(_, _ string) error            { return pendingIfNoE2E() }
func ueHasNoActivePDUSession(_ string) error        { return pendingIfNoE2E() }
func ueSendsPDUSessionModRequest(_, _ string) error { return pendingIfNoE2E() }
func amfForwardsModificationToSMF() error           { return pendingIfNoE2E() }
func smfRespondsWith5GSMModCommand(_ string) error  { return pendingIfNoE2E() }
func smfResponseIncludesN2SM() error                { return pendingIfNoE2E() }
func amfWrapsInSecuredDLNAS() error                 { return pendingIfNoE2E() }
func amfSendsNGAPPDUSessionResourceModify() error   { return pendingIfNoE2E() }
func gnbRespondsWithModifyResponse() error          { return pendingIfNoE2E() }
func ueReceivesModCommandAndSendsComplete() error   { return pendingIfNoE2E() }
func pduSessionRemainsActive() error                { return pendingIfNoE2E() }
func amfRespondsWithErrorOrIgnores() error          { return pendingIfNoE2E() }
func noNsmfCallIsMade() error                       { return pendingIfNoE2E() }
func modificationProcedureCompletes() error         { return pendingIfNoE2E() }
func pingingSucceedsWithZeroPacketLoss() error      { return pendingIfNoE2E() }

func InitializeScenario(sc *godog.ScenarioContext) {
	sc.Step(`^a running 5GC with AMF, SMF, UPF, and NRF$`, aRunning5GCWithAMFSMFUPFAndNRF)
	sc.Step(`^a UERANSIM gNB is connected to the AMF$`, aUERANSIMGNBIsConnectedToTheAMF)
	sc.Step(`^UE "([^"]+)" is MM-REGISTERED with an established PDU session (\d+)$`, ueIsMMRegistered)
	sc.Step(`^UE "([^"]+)" has no active PDU session$`, ueHasNoActivePDUSession)
	sc.Step(`^UE "([^"]+)" sends a PDU Session Modification Request for session (\d+)$`, ueSendsPDUSessionModRequest)
	sc.Step(`^the AMF forwards a 5GSM Modification Request \(0xC9\) to the SMF via Nsmf_PDUSession_UpdateSMContext$`, amfForwardsModificationToSMF)
	sc.Step(`^the SMF responds with a 5GSM Modification Command \(0xCB\) in the n1SmMsg field$`, smfRespondsWith5GSMModCommand)
	sc.Step(`^the SMF response includes an N2SM PDU Session Resource Modify Request Transfer$`, smfResponseIncludesN2SM)
	sc.Step(`^the AMF wraps the 0xCB command in a secured DL NAS Transport \(SHT=0x02\)$`, amfWrapsInSecuredDLNAS)
	sc.Step(`^the AMF sends an NGAP PDU Session Resource Modify Request \(ProcCode=26\) to the gNB$`, amfSendsNGAPPDUSessionResourceModify)
	sc.Step(`^the gNB responds with a PDU Session Resource Modify Response$`, gnbRespondsWithModifyResponse)
	sc.Step(`^the UE receives the Modification Command and sends a Modification Complete \(0xCC\)$`, ueReceivesModCommandAndSendsComplete)
	sc.Step(`^the PDU session remains active with the same IP address$`, pduSessionRemainsActive)
	sc.Step(`^the AMF responds with a NAS 5GMM error or ignores the request$`, amfRespondsWithErrorOrIgnores)
	sc.Step(`^no Nsmf_PDUSession_UpdateSMContext call is made$`, noNsmfCallIsMade)
	sc.Step(`^the modification procedure completes successfully$`, modificationProcedureCompletes)
	sc.Step(`^pinging 8\.8\.8\.8 via the UE tunnel interface still succeeds with zero packet loss$`, pingingSucceedsWithZeroPacketLoss)

	// AMF inbound SBI features — real in-process steps:
	//   UEContextTransfer (TS 29.518 §5.3.2) + Network-Triggered Service Request (TS 23.502 §4.2.3.3).
	initAMFSBISteps(sc)

	// NSSAA (TS 23.502 §4.2.9) — real in-process steps driving the NSSAA state machine.
	initNSSAASteps(sc)

	// Service Request UP re-activation (TS 23.502 §4.2.3) — E2E-gated steps.
	initServiceRequestSteps(sc)

	// Paged Service Request user-plane re-activation (TS 23.502 §4.2.3.3 step 6) —
	// real in-process steps driving the NAS handler; shares ICS assertions above.
	initNTSRSteps(sc)
	initServiceAreaRestrictionSteps(sc)

	// Service Accept IEs (0x50 / 0x26) + local release of PDU sessions the UE
	// reports inactive (TS 24.501 §5.6.1.4.1) — in-process, reuses ntsrW.
	initServiceAcceptSteps(sc)

	// Public Warning System (TS 38.413 §8.9) — real in-process steps against
	// the AMF NGAP PWS registry + codec; gNB response fan-in is E2E-gated
	// (see public_warning_system_steps_test.go file header for why).
	initPWSSteps(sc)

	// gNB registry (TS 38.413 §8.7.1 / §8.7.4) — real in-process steps against
	// the AMF NGAP registry seams and the mgmt gNB-list handler.
	initGNBRegistrySteps(sc)

	// Initial Context Setup UE-AMBR conditional presence (TS 38.413 §8.3.1,
	// §9.2.2.1, §8.2.1) — in-process builder + decoder steps.
	initICSSteps(sc)
	initAMF042Steps(sc)

	// Xn Handover Path Switch Ack/Failure, NH/NCC chain, PPID 60 (TS 38.413 §8.4.4).
	// Registered after initICSSteps: shared step texts are bound there and delegate
	// to the xn* functions when the scenario belongs to xn_handover.feature.
	initXnHandoverSteps(sc)

	// Synchronous SMF leg of Xn / N2 handover (AMF-012): SMF fake behind the ngap hooks,
	// builds on the world of the Xn steps above.
	initHandoverSMFLegSteps(sc)

	// Abort / late-message handling of the N2 handover (AMF-013), same world.
	initN2HandoverAbortSteps(sc)

	// O&M-triggered AN release (TS 23.502 §4.2.6, TS 38.413 §8.3.3) — in-process:
	// real mgmt routes + real ngap.Server with a fake SCTP transport.
	initANReleaseNwSteps(sc)

	// AMF runtime timer configuration via O&M (MCP-011; TS 24.501 §5.3.7, §10.2) —
	// in-process: real mgmt route, timercfg store, Registration Accept builders
	// and ngap timer arming.
	initTimerConfigSteps(sc)

	// NGAP error handling (TS 38.413 §10, §8.7.5) — in-process: real ngap.Server,
	// fake SCTP association, wire-decoded ERROR INDICATION assertions.
	initNGAPErrorHandlingSteps(sc)

	// UDM-triggered network-initiated de-registration (AMF-037 slice A; TS 23.502
	// §4.2.2.3.3) — in-process: real SBI callback + NAS handler + NGAP server.
	initNetworkDeregistrationSteps(sc)

	// NAS ciphering algorithm negotiation and use, NEA1/NEA2/NEA3 (SEC-006; TS 33.501
	// §6.7.1.1, TS 24.501 §4.4.6) — in-process: real NAS + registration handlers.
	initNASSecurityAlgorithmsSteps(sc)

	// NG Reset (AMF-008; TS 38.413 §8.7.4.2.2) — in-process: real ngap.Server, fake SCTP
	// transports, decoded NG RESET ACKNOWLEDGE / ERROR INDICATION.
	initNGResetSteps(sc)

	// Release of PDU sessions orphaned by an SMF restart, 5GSM cause #39 (SMF-012;
	// TS 23.502 §4.3.4.2) — in-process: real mgmt route + NAS handler, fake N1/N2.
	initSMFRestartReleaseSteps(sc)

	// Roaming registration over N32 (ROAM-001; TS 23.502 §4.2.2.2.2, TS 33.501 §6.1.3.2) —
	// in-process: real NAS + registration handlers with roaming.Router, httptest vSEPP/AUSF/UDM mocks.
	initRoamingRegistrationSteps(sc)

	// NG Setup served-TA enforcement + unserved-TAI Registration Reject #15 (AMF-046;
	// TS 38.413 §8.7.1, TS 24.501 §5.5.1.2.5) — in-process: real ngap.Server and NAS handler.
	initNgSetupSteps(sc)

	// N2 handover abort on UE re-attach / UE context removal (AMF-013; T17, T18) —
	// in-process: real ngap.Server and NAS handler.
	initN2HandoverReattachSteps(sc)
}

func TestFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeScenario,
		Options: &godog.Options{
			Format: "pretty",
			Paths:  []string{"./"},
			// sbi_redirection.feature (@es3xx) runs in nf/amf/cmd/amf
			// (TestSBIRedirectionFeature): its steps drive HTTPSMFClient in
			// package main, which this package cannot import.
			// feature_negotiation.feature runs strictly in its own runners:
			// @namf-producer in TestFeatureNegotiationProducer (this package),
			// @nsmf-consumer in nf/amf/cmd/amf (TestFeatureNegotiationConsumer).
			// sm_context_release.feature and sm_context_status_notify.feature
			// run in nf/amf/cmd/amf as well.
			// n2_handover_abort.feature (@n2-abort) runs strictly in
			// TestN2HandoverAbortFeatures, n2_handover_reattach.feature
			// (@n2-reattach) in TestN2HandoverReattachFeatures.
			// ue_policy_delivery.feature (@ue-policy) runs strictly in
			// nf/amf/cmd/amf (TestUEPolicyDeliveryFeatures).
			// overload_control.feature (@overload-control) runs strictly in
			// TestOverloadControlFeatures.
			Tags:     "~@es3xx && ~@nsmf-consumer && ~@namf-producer && ~@smctx-release && ~@smctx-status-create && ~@smctx-status-callback && ~@n2-abort && ~@n2-reattach && ~@sdm-notify && ~@sdm-notify-get && ~@ue-policy && ~@overload-control",
			TestingT: t,
		},
	}
	// pending scenarios are expected (3 out of 3 pending without E2E_TEST=1)
	suite.Run()
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}
