# AMF-013 — SMF side of the N2 handover abort: Nsmf_PDUSession_UpdateSMContext hoState=CANCELLED
# TS 23.502 §4.9.1.4; TS 29.502 §5.2.2.3.4.4, §6.1.6.2.4, §6.1.6.3; design: docs/procedures/N2Handover.md §10.7.
# The handover preparation never touches the UPF, so cancel sends zero PFCP.

@n2-cancel
Feature: SMF N2 handover cancel
  As the SMF serving an AMF that aborts an N2 handover
  I want to clear the handover target data on hoState CANCELLED without touching the user plane
  So that the PDU session stays on the source gNB and later procedures behave normally

  Background:
    Given an SMF with an active PDU session "sm-ctx-1" with PDU session id 1 and a stored UPF PFCP session
    And the PFCP client towards the UPF is a recording fake
    And the fake UPF answers PFCP Session Modification Requests with PFCP Cause 1
    And the AMF management API is a recording fake that accepts PDU session release requests
    And the session UP security enforcement policy is not "Required"

  @happy
  Scenario: Cancel after PREPARING sets HOState NONE with no PFCP
    Given the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARING", n2SmInfoType "HANDOVER_REQUIRED" and a valid HandoverRequiredTransfer
    When the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    Then the SMF responds 200 with a JSON SmContextUpdatedData
    And the response hoState is "CANCELLED"
    And the response has no n2SmInfo
    And the session HOState is "NONE"
    And the session HOTargetGNBIP and HOTargetDLTEID are cleared
    And the session is no longer marked as target-failed
    And the session state is "ACTIVE"
    And the SMF sends zero PFCP messages to the UPF
    And the AMF management API receives no PDU session release request
    And the SMF logs the HO cancel on interface "Nsmf" direction "IN" with previous_ho_state "PREPARING" and ho_state "NONE"

  @happy
  Scenario: Cancel after PREPARED clears the stored target tunnel with no PFCP
    Given the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARING", n2SmInfoType "HANDOVER_REQUIRED" and a valid HandoverRequiredTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARED", n2SmInfoType "HANDOVER_REQ_ACK" and a valid HandoverRequestAcknowledgeTransfer
    When the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    Then the SMF responds 200 with a JSON SmContextUpdatedData
    And the response hoState is "CANCELLED"
    And the response has no n2SmInfo
    And the session HOState is "NONE"
    And the session HOTargetGNBIP and HOTargetDLTEID are cleared
    And the session is no longer marked as target-failed
    And the session state is "ACTIVE"
    And the SMF sends zero PFCP messages to the UPF
    And the AMF management API receives no PDU session release request
    And the SMF logs the HO cancel on interface "Nsmf" direction "IN" with previous_ho_state "PREPARED" and ho_state "NONE"

  @happy @idempotent
  Scenario: A repeated cancel is answered the same way and changes nothing
    Given the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARING", n2SmInfoType "HANDOVER_REQUIRED" and a valid HandoverRequiredTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARED", n2SmInfoType "HANDOVER_REQ_ACK" and a valid HandoverRequestAcknowledgeTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    When the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    Then the SMF responds 200 with a JSON SmContextUpdatedData
    And the response hoState is "CANCELLED"
    And the response has no n2SmInfo
    And the session HOState is "NONE"
    And the session HOTargetGNBIP and HOTargetDLTEID are cleared
    And the session is no longer marked as target-failed
    And the session state is "ACTIVE"
    And the SMF sends zero PFCP messages to the UPF
    And the AMF management API receives no PDU session release request

  @fallback
  Scenario: Cancel after COMPLETED keeps the downlink path on the target
    Given the session "sm-ctx-1" has hoState "PREPARED" and a stored target DL NG-U tunnel
    And the AMF sent UpdateSMContext for "sm-ctx-1" with hoState "COMPLETED" and the SMF answered 200
    When the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    Then the SMF responds 200 with a JSON SmContextUpdatedData
    And the response hoState is "CANCELLED"
    And the response has no n2SmInfo
    And the session HOState is "COMPLETED"
    And exactly one PFCP Session Modification Request has been sent to the UPF in total
    And the session state is "ACTIVE"
    And the SMF logs a WARN for the HO cancel of a completed handover

  @fallback
  Scenario: Cancel on a RELEASING session clears the handover data and sends no PFCP
    Given the session "sm-ctx-1" has hoState "PREPARED" and a stored target DL NG-U tunnel
    And the session "sm-ctx-1" is in state "RELEASING"
    When the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    Then the SMF responds 200 with a JSON SmContextUpdatedData
    And the response hoState is "CANCELLED"
    And the response has no n2SmInfo
    And the session HOState is "NONE"
    And the session HOTargetGNBIP and HOTargetDLTEID are cleared
    And the session state is "RELEASING"
    And the SMF sends zero PFCP messages to the UPF

  @reject
  Scenario: Cancel for an unknown SM context is rejected with 404 CONTEXT_NOT_FOUND
    When the AMF sends UpdateSMContext for "sm-ctx-unknown" with hoState "CANCELLED" and cause "HO_FAILURE"
    Then the SMF responds 404 with Content-Type "application/json" and a SmContextUpdateError with error.cause "CONTEXT_NOT_FOUND"
    And the response has no n2SmInfo
    And the SMF sends zero PFCP messages to the UPF

  @happy @res-alloc-fail
  Scenario: Cancel clears the target-failed flag so a later AN release buffers and notifies
    Given the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARING", n2SmInfoType "HANDOVER_REQUIRED" and a valid HandoverRequiredTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARED", n2SmInfoType "HANDOVER_RES_ALLOC_FAIL" and a valid HandoverResourceAllocationUnsuccessfulTransfer
    And the session is marked as target-failed
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    And the session is no longer marked as target-failed
    And the SMF sent zero PFCP messages to the UPF so far
    When the AMF sends UpdateSMContext for "sm-ctx-1" with upCnxState "DEACTIVATED"
    Then the SMF responds 200
    And within 2 seconds exactly one PFCP Session Modification Request is sent to the UPF
    And that PFCP Session Modification Request carries Update FAR with FAR ID 1 and Apply Action BUFF+NOCP
    And the session state is "IDLE"
    And the AMF management API receives no PDU session release request

  @happy
  Scenario: A new handover after a cancel succeeds and switches the downlink path
    Given the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARING", n2SmInfoType "HANDOVER_REQUIRED" and a valid HandoverRequiredTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARED", n2SmInfoType "HANDOVER_REQ_ACK" and a valid HandoverRequestAcknowledgeTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "CANCELLED" and cause "HO_FAILURE"
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARING", n2SmInfoType "HANDOVER_REQUIRED" and a valid HandoverRequiredTransfer
    And the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "PREPARED", n2SmInfoType "HANDOVER_REQ_ACK" and a valid HandoverRequestAcknowledgeTransfer
    And the SMF sent zero PFCP messages to the UPF so far
    When the AMF sends UpdateSMContext for "sm-ctx-1" with hoState "COMPLETED" and no n2SmInfo
    Then the SMF responds 200 with a JSON SmContextUpdatedData
    And the response hoState is "COMPLETED"
    And exactly one PFCP Session Modification Request is sent to the UPF
    And that PFCP Session Modification Request carries Update FAR with FAR ID 1 and Apply Action FORW
    And the session HOState is "COMPLETED"
