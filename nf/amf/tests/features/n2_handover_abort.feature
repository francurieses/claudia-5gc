# AMF-013 — N2 handover: failures after HANDOVER REQUEST (abort, HO cancel, late and duplicate messages)
# TS 38.413 §8.4.1.3, §8.4.2.3, §8.3.3.2, §10.6; TS 23.502 §4.9.1.3.2, §4.9.1.4; TS 29.502 §5.2.2.3.4.4
# Design: docs/procedures/N2Handover.md §10 (triggers T1-T16 §10.4, late messages L1-L10 §10.5, cancel set §10.3).
# NGAP message lists are exact: every message written to that gNB since the scenario start, in order.

@n2-abort
Feature: N2 handover abort — answer the source once, clean the target once, cancel the prepared PDU sessions
  As the AMF serving an N2 handover that fails after HANDOVER REQUIRED was accepted
  I want one answer to the source, at most one release to the target and hoState CANCELLED to the SMF
  So that no gNB or SMF keeps state of an abandoned handover (TS 38.413 §8.4.1.3; TS 29.502 §5.2.2.3.4.4)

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

  @happy @regression
  Scenario: Successful N2 handover sends no HO cancel and the same messages as before
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the target gNB sends a HANDOVER NOTIFY for the UE
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand, UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the UE RAN UE NGAP ID is 9 and its serving gNB is "gnb-target"
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="OK"} increased by 1

  @error @T1
  Scenario Outline: T1 target HANDOVER FAILURE is relayed to the source, sends no release to the target and cancels both PDU sessions
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the target gNB sends a HANDOVER FAILURE <failure>
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "<cause>" (<value>)
    And the HANDOVER PREPARATION FAILURE <container>
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2HandoverSMFCancel",result="OK"} increased by 2
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request

    Examples:
      | failure                                                                                                                 | cause                                                | value | container                                                                            |
      | with Cause radioNetwork "radio-resources-not-available"                                                                 | radio-resources-not-available                        | 22    | has no Target to Source Failure Transparent Container                                |
      | with Cause radioNetwork "radio-resources-not-available" and a Target to Source Failure Transparent Container "cafe0001" | radio-resources-not-available                        | 22    | carries the Target to Source Failure Transparent Container "cafe0001" as its last IE |
      | without the Cause IE                                                                                                    | ho-failure-in-target-5GC-ngran-node-or-target-system | 7     | has no Target to Source Failure Transparent Container                                |

  @error @T1 @cancel-set
  Scenario: T1 does not cancel a PDU session the SMF already rejected at PREPARING
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the SMF fake now answers the PREPARING request of PDU session id 2 with 404 and no n2SmInfo
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the target gNB sends a HANDOVER FAILURE with Cause radioNetwork "unspecified"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1" and for no other PDU session

  @reject @T2
  Scenario: T2 every PDU session failed by the target releases the target once and cancels the target-failed PDU sessions
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers the HANDOVER_RES_ALLOC_FAIL of PDU session ids 1 and 2 with 403 n2SmInfoType "HANDOVER_PREP_FAIL" and a valid HandoverPreparationUnsuccessfulTransfer
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting no PDU session and failing PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request

  @reject @T2 @cancel-set
  Scenario: T2 with one target-failed and one SMF-rejected PDU session cancels only the target-failed one
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers the HANDOVER_RES_ALLOC_FAIL of PDU session id 1 with 403 n2SmInfoType "HANDOVER_PREP_FAIL" and a valid HandoverPreparationUnsuccessfulTransfer
    And the SMF fake answers PDU session id 2 with 500 and no n2SmInfo
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "2" and failing PDU session ids "1"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1" and for no other PDU session

  @error @T3
  Scenario: T3 HANDOVER COMMAND build failure answers the source, releases the target and cancels, including a PDU session the ACK omitted
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the HANDOVER COMMAND build is made to fail
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the HANDOVER PREPARATION FAILURE carries misc cause "unspecified"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request

  @error @T4
  Scenario: T4 HANDOVER COMMAND write failure tries one HANDOVER PREPARATION FAILURE, releases the target and cancels
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the SCTP write of the HANDOVER COMMAND on gNB "gnb-source" fails
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the HANDOVER PREPARATION FAILURE carries misc cause "unspecified"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the failure is logged with level ERROR
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request

  @error @T5
  Scenario Outline: T5 HANDOVER REQUEST send failure answers the source once, sends nothing to the target and keeps no tombstone
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the HANDOVER REQUEST <failing> is made to fail
    When the AMF handles the HANDOVER REQUIRED
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received no NGAP message
    And the HANDOVER PREPARATION FAILURE carries misc cause "unspecified"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-target" received exactly the NGAP messages "ErrorIndication"
    And the ERROR INDICATION to gNB "gnb-target" has radioNetwork cause "unknown-local-UE-NGAP-ID" and AMF UE NGAP ID 1 and RAN UE NGAP ID 9
    And gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"

    Examples:
      | failing    |
      | build      |
      | SCTP write |

  @error @T9
  Scenario Outline: T9 target association lost before HANDOVER COMMAND fails the preparation and keeps the UE on the source
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the target gNB association is lost by <loss>
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "<target>"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request

    Examples:
      | loss                                   | target                              |
      | SCTP loss                              | HandoverRequest                     |
      | NG RESET reset-all                     | HandoverRequest, NGResetAcknowledge |
      | NG RESET partOfNG-Interface for the UE | HandoverRequest, NGResetAcknowledge |

  @error @T10
  Scenario Outline: T10 target association lost after HANDOVER COMMAND sends nothing more and keeps the UE and its sessions on the source
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF sends a HANDOVER COMMAND to the source gNB
    When the target gNB association is lost by <loss>
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand"
    And gNB "gnb-target" received exactly the NGAP messages "<target>"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="FAILURE"} increased by 1
    And the UE RAN UE NGAP ID is 1 and its serving gNB is "gnb-source"
    And the UE stays in CM-CONNECTED
    And the UE is not registered on the target gNB
    And the UE still holds PDU session ids 1, 2 and 3
    And the SMF fake received no UpdateSMContext with upCnxState "DEACTIVATED"
    And the SMF fake received no DeleteSMContext or ReleaseSMContext request

    Examples:
      | loss                                   | target                              |
      | SCTP loss                              | HandoverRequest                     |
      | NG RESET reset-all                     | HandoverRequest, NGResetAcknowledge |
      | NG RESET partOfNG-Interface for the UE | HandoverRequest, NGResetAcknowledge |

  @error @T11
  Scenario Outline: T11 source association lost after the ACK releases the target once and answers nothing to the source
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session id 1 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the SMF fake blocks the answer for PDU session id 2 until released by the test
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the SMF fake has received the UpdateSMContext requests for PDU session ids 1 and 2
    When the source gNB association is lost by <loss>
    And the test releases the SMF fake answer for PDU session id 2 with 200 n2SmInfoType "HANDOVER_CMD"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "<source>"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="FAILURE"} increased by 1

    Examples:
      | loss               | source             |
      | SCTP loss          |                    |
      | NG RESET reset-all | NGResetAcknowledge |

  @error @T11 @late @L1
  Scenario: T11 source association lost before the ACK releases the target when the late ACK arrives
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the source gNB association is lost by SCTP loss
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received no NGAP message
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And gNB "gnb-source" received no NGAP message
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session

  @error @T12 @late @L1 @L10
  Scenario: T12 source UE release before the ACK cancels first, releases the target on the late ACK and ignores its RELEASE COMPLETE
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the source gNB sends a UE CONTEXT RELEASE REQUEST for the UE
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And every HO cancel was received before the first UpdateSMContext with upCnxState "DEACTIVATED"
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="FAILURE"} increased by 1
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 1 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 1 and radioNetwork cause "handover-cancelled" (5)
    When gNB "gnb-target" delivers a UE CONTEXT RELEASE COMPLETE for AMF UE NGAP ID 1 and RAN UE NGAP ID 1
    And the AMF has finished all queued work of the N2 handover
    Then the UE stays in CM-CONNECTED
    And the UE context is not removed by the RELEASE COMPLETE of the target
    And gNB "gnb-source" received exactly the NGAP messages "UEContextReleaseCommand"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session

  @error @T12
  Scenario: T12 source UE release after the ACK releases the target once
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session id 1 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the SMF fake blocks the answer for PDU session id 2 until released by the test
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the SMF fake has received the UpdateSMContext requests for PDU session ids 1 and 2
    When the source gNB sends a UE CONTEXT RELEASE REQUEST for the UE
    And the test releases the SMF fake answer for PDU session id 2 with 200 n2SmInfoType "HANDOVER_CMD"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="FAILURE"} increased by 1

  @error @T13 @late @L1
  Scenario: T13 second HANDOVER REQUIRED cancels the first before the new PREPARING and never answers the first
    Given target gNB "gnb-target-2" completed NG Setup with the AMF
    And the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the source gNB sends a second HANDOVER REQUIRED towards "gnb-target-2" listing PDU session id 1 with a valid HandoverRequiredTransfer
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received no NGAP message
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And gNB "gnb-target-2" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And every HO cancel was received before the PREPARING request of the second HANDOVER REQUIRED
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="FAILURE"} increased by 1
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And gNB "gnb-source" received no NGAP message
    And gNB "gnb-target-2" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session

  @error @T13
  Scenario: T13 second HANDOVER REQUIRED after the first ACK releases the first target once
    Given target gNB "gnb-target-2" completed NG Setup with the AMF
    And the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session id 1 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the SMF fake blocks the answer for PDU session id 2 until released by the test
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the SMF fake has received the UpdateSMContext requests for PDU session ids 1 and 2
    When the source gNB sends a second HANDOVER REQUIRED towards "gnb-target-2" listing PDU session id 1 with a valid HandoverRequiredTransfer
    And the test releases the SMF fake answer for PDU session id 2 with 200 n2SmInfoType "HANDOVER_CMD"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received no NGAP message
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And gNB "gnb-target-2" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session

  @error @T14
  Scenario: T14 ERROR INDICATION from the pending target before the ACK fails the preparation and the late ACK is released
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    When the target gNB sends an ERROR INDICATION for AMF UE NGAP ID 1
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"

  @error @T14
  Scenario: T14 ERROR INDICATION from the pending target after the ACK releases the target once
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session id 1 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the SMF fake blocks the answer for PDU session id 2 until released by the test
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the SMF fake has received the UpdateSMContext requests for PDU session ids 1 and 2
    When the target gNB sends an ERROR INDICATION for AMF UE NGAP ID 1
    And the test releases the SMF fake answer for PDU session id 2 with 200 n2SmInfoType "HANDOVER_CMD"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,2" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="REJECT"} increased by 1

  @fallback @late @L2
  Scenario: L2 a second ACK while the first is being processed is ignored and does not overwrite the target data
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session id 1 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the SMF fake blocks the answer for PDU session id 2 until released by the test
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the SMF fake has received the UpdateSMContext requests for PDU session ids 1 and 2
    When the target gNB delivers a second HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 10 and a different Target to Source Transparent Container
    And the test releases the SMF fake answer for PDU session id 2 with 200 n2SmInfoType "HANDOVER_CMD"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    And the HANDOVER COMMAND carries the Target to Source Transparent Container of the first ACKNOWLEDGE
    And the pending N2 handover keeps target RAN UE NGAP ID 9
    And a WARN is logged with late_message and action "ignored"

  @fallback @late @L7
  Scenario: L7 a duplicate HANDOVER NOTIFY after success is ignored without release or ERROR INDICATION
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session ids 1 and 2 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a distinct valid HandoverCommandTransfer each
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the target gNB sends a HANDOVER NOTIFY for the UE
    And the AMF has finished all queued work of the N2 handover
    When the target gNB sends a HANDOVER NOTIFY for the UE
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand, UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    And the UE RAN UE NGAP ID is 9 and its serving gNB is "gnb-target"
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="OK"} increased by 1

  @fallback @late @L9
  Scenario Outline: L9 HANDOVER NOTIFY with a <defect> does not claim the pending handover
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake answers PDU session id 1 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the SMF fake blocks the answer for PDU session id 2 until released by the test
    And the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2"
    And the SMF fake has received the UpdateSMContext requests for PDU session ids 1 and 2
    When <notify>
    Then the N2 handover of AMF UE NGAP ID 1 is still pending
    And gNB "gnb-source" received no NGAP message
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    When the test releases the SMF fake answer for PDU session id 2 with 200 n2SmInfoType "HANDOVER_CMD"
    And the target gNB sends a HANDOVER NOTIFY for the UE
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverCommand, UEContextReleaseCommand"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest"
    And the SMF fake received no HO cancel
    And the metric fivegc_procedure_total{nf="AMF",procedure="N2Handover",result="OK"} increased by 1

    Examples:
      | defect                 | notify                                                                                 |
      | phase before COMMANDED | the target gNB sends a HANDOVER NOTIFY for the UE                                      |
      | wrong sender           | gNB "gnb-source" delivers a HANDOVER NOTIFY for AMF UE NGAP ID 1 and RAN UE NGAP ID 9  |
      | wrong RAN UE NGAP ID   | gNB "gnb-target" delivers a HANDOVER NOTIFY for AMF UE NGAP ID 1 and RAN UE NGAP ID 77 |

  @error @cancel-set @timeout
  Scenario: A timed-out PREPARED PDU session is cancelled and an SMF-rejected one is not
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing the PDU session ids "1,2,3" with valid HandoverRequiredTransfers
    And the SMF fake answers the PREPARING request of PDU session id 3 with 200 hoState "PREPARING" n2SmInfoType "PDU_RES_SETUP_REQ" and a valid PDUSessionResourceSetupRequestTransfer
    And the AMF handles the HANDOVER REQUIRED
    And the AMF sends a HANDOVER REQUEST to the target gNB
    And the SMF fake never answers PDU session id 1
    And the SMF fake answers PDU session id 2 with 500 and no n2SmInfo
    And the SMF fake answers PDU session id 3 with 200 hoState "PREPARED" n2SmInfoType "HANDOVER_CMD" and a valid HandoverCommandTransfer
    And the HANDOVER COMMAND build is made to fail
    When the target gNB delivers a HANDOVER REQUEST ACKNOWLEDGE with RAN UE NGAP ID 9 admitting PDU session ids "1,2,3"
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received exactly the NGAP messages "HandoverRequest, UEContextReleaseCommand"
    And the HANDOVER PREPARATION FAILURE carries misc cause "unspecified"
    And the UE CONTEXT RELEASE COMMAND to gNB "gnb-target" carries the UE NGAP ID pair 1 and 9 and radioNetwork cause "handover-cancelled" (5)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1,3" and for no other PDU session

  @reject @T6 @cancel-set @timeout
  Scenario: T6 all PDU sessions fail at PREPARING so only the timed-out one is cancelled
    Given the source gNB sends a HANDOVER REQUIRED towards "gnb-target" listing PDU session ids 1 and 2 each with a distinct valid HandoverRequiredTransfer
    And the SMF fake now answers the PREPARING request of PDU session id 1 with no answer within the test timeout
    And the SMF fake now answers the PREPARING request of PDU session id 2 with 404 and no n2SmInfo
    When the AMF handles the HANDOVER REQUIRED
    And the AMF has finished all queued work of the N2 handover
    Then gNB "gnb-source" received exactly the NGAP messages "HandoverPreparationFailure"
    And gNB "gnb-target" received no NGAP message
    And the HANDOVER PREPARATION FAILURE carries radioNetwork cause "ho-failure-in-target-5GC-ngran-node-or-target-system" (7)
    And the SMF fake received exactly one HO cancel (hoState "CANCELLED", cause "HO_FAILURE") for each of the PDU session ids "1" and for no other PDU session
    And no pending N2 handover state exists for AMF UE NGAP ID 1
