# AMF-013 — N2 handover abort triggers T17 (UE re-attached) and T18 (UE context removed)
# TS 38.413 §8.4.1.3, §8.3.3.2; TS 24.501 §4.4.4.3; TS 29.502 §5.2.2.3.4.4
# Design: docs/procedures/N2Handover.md §10.4. The real NAS handler is wired to the NGAP server.
# NGAP message lists of the source and target gNB are exact and cover the whole scenario.

@n2-reattach
Feature: N2 handover abort — the UE re-attached or its context was removed
  As the AMF serving an N2 handover whose UE shows up elsewhere
  I want the handover aborted only on proof of the UE's identity, or when the UE context goes away
  So that the target gNB and the SMF keep no state, and an unverified message cannot break a handover

  Background:
    Given the AMF NGAP builders are available
    And UE with SUPI "imsi-001010000000001" has AMF UE NGAP ID 1 and RAN UE NGAP ID 1 on source gNB "gnb-source"
    And target gNB "gnb-target" completed NG Setup with the AMF
    And the UE has a KAMF and an Allowed NSSAI of SST 1 SD "000001"
    And the UE has PDU session id 1 on S-NSSAI SST 1 SD "000001"
    And the UE has PDU session id 2 on S-NSSAI SST 1 SD "000001"
    And the UE has PDU session id 3 on S-NSSAI SST 1 SD "000001"
    And the UE has Security Capabilities stored in the AMF
    And an Initial Context Setup established a KgNB of 256 bits so the NH chain holds NH1 = KNH(KAMF, KgNB) with NCC 1
    And the SMF is replaced by an injectable fake that records every Nsmf_PDUSession_UpdateSMContext request and answers per PDU session id
    And the SMF UpdateSMContext wait per PDU session is bounded by a short test timeout
    And the SMF fake answers the PREPARING request of PDU session ids 1 and 2 with 200 hoState "PREPARING" n2SmInfoType "PDU_RES_SETUP_REQ" and a distinct valid PDUSessionResourceSetupRequestTransfer each
    And the SMF fake answers every HO cancel with 200 hoState "CANCELLED"
    And the UE has a 5G-GUTI and an active NAS security context, and the real NAS handler serves the NGAP server
    And gNB "gnb-third" completed NG Setup with the AMF
    And the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB

  @T17
  Scenario: T17 UE comes back on a third gNB after HANDOVER COMMAND with a verified Service Request
    Given the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    When the UE sends a Service Request with a valid MAC in an INITIAL UE MESSAGE on gNB "gnb-third" for PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And every HO cancel was received before the SMF was asked to activate any PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the UE RAN UE NGAP ID is 77 and its serving gNB is "gnb-third"

  # The other pre-COMMAND window (SMF leg of the ACK in flight) is not covered here: that leg
  # holds the UE serial queue, so the returning NAS message is handled only after it.
  @T17
  Scenario: T17 UE comes back while the HANDOVER REQUEST is unanswered and the source is answered once
    When the UE sends a Service Request with a valid MAC in an INITIAL UE MESSAGE on gNB "gnb-third" for PDU session ids "1,2"
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And every HO cancel was received before the SMF was asked to activate any PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1

  @T17 @rejection
  Scenario: T17 a NAS message with an invalid MAC aborts nothing and the handover completes
    Given the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    When the UE sends a Service Request with an invalid MAC in an INITIAL UE MESSAGE on gNB "gnb-third" for PDU session ids "1,2"
    Then the N2 handover of AMF UE NGAP ID 1 is still pending
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    When the target gNB sends a HANDOVER NOTIFY for the UE
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand, UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the UE RAN UE NGAP ID is 9 and its serving gNB is "gnb-target"

  @T18
  Scenario: T18 a fresh registration of the same SUPI displaces the UE context
    Given the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    When the UE registers afresh with its SUCI on gNB "gnb-third" and passes authentication
    And the AMF has finished all queued work of the N2 handover
    Then the old UE context is replaced by a new one for the same SUPI
    And gNB "gnb-source" received exactly the NGAP messages "HandoverCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1

  @T17 @rejection
  Scenario: T17 verified uplink NAS on the source connection does not abort the handover
    Given the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    When the UE sends a verified NAS message in an UPLINK NAS TRANSPORT on the source gNB
    Then the N2 handover of AMF UE NGAP ID 1 is still pending
    And the SMF fake received no HO cancel
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the target gNB sends a HANDOVER NOTIFY for the UE
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand, UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    And no pending N2 handover state exists for AMF UE NGAP ID 1
