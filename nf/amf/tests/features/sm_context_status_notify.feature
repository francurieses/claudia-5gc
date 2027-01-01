# SM Context Status Notification: Nsmf_PDUSession_SMContextStatusNotify, AMF as consumer [SMF-009]
# (TS 29.502 §5.2.2.2.1, §5.2.2.5.1, §6.1.5.2, §6.1.6.2.2, §6.1.6.2.8; TS 29.500 §6.2.3;
#  TS 23.502 §4.3.4.2, §4.3.2.2.1 step 18)
#
# Runners: @smctx-status-create drives HTTPSMFClient (package main), so it runs from nf/amf/cmd/amf.
# @smctx-status-callback drives the AMF callback route. The catch-all TestFeatures in this directory
# must exclude both tags.
# Design contract: docs/procedures/SMContextStatusNotify.md §4.1, §6.2, §7, §8, §9.

@SMF-009 @smctx-status-notify
Feature: AMF provides smContextStatusUri and accepts SM context status notifications
  As the AMF
  I want to receive a notification when the SMF releases an SM context on its own
  So that I do not keep a PDU session the SMF no longer holds

  # --- CreateSMContext request, SmContextCreateData (docs §4.1) ---

  @smctx-status-create
  Scenario: A rel19 AMF sends the callback URI, serving network and GUAMI
    Given a status-subscribing AMF with release profile "rel19" and a capturing SMF peer
    When the status-subscribing AMF sends CreateSMContext for PDU session 5
    Then the captured SmContextCreateData has a smContextStatusUri that is an absolute https URI ending in "/namf-callback/v1/sm-context-status/imsi-001010000000001/5/{notifyId}"
    And the notifyId in the captured smContextStatusUri is a ULID stored with PDU session 5
    And the captured SmContextCreateData has servingNetwork with the AMF mcc and mnc
    And the captured SmContextCreateData has guami with the AMF plmnId and amfId

  @smctx-status-create
  Scenario Outline: A legacy AMF sends a byte-identical CreateSMContext body
    Given a status-subscribing AMF with <profile> and a capturing SMF peer
    When the status-subscribing AMF sends CreateSMContext for PDU session 5
    Then the captured body is byte-identical to the golden file "<golden>"
    And the captured body has none of "smContextStatusUri", "servingNetwork" and "guami"

    Examples:
      | profile                 | golden                                                  |
      | release profile "rel17" | golden_hr_nonroaming_createsmcontext_rel17.txt          |
      | no release profile      | golden_hr_nonroaming_createsmcontext_noprofile.txt      |

  @smctx-status-create
  Scenario: Every CreateSMContext gets its own notifyId
    Given a status-subscribing AMF with release profile "rel19" and a capturing SMF peer
    When the status-subscribing AMF sends CreateSMContext for PDU session 5 twice
    Then the two captured smContextStatusUri values carry different notifyId values

  # --- Callback, happy path: TS 29.502 §5.2.2.5.1 step 2a ---

  @smctx-status-callback
  Scenario: A matching RELEASED notification removes the PDU session without signalling
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    When the SMF notifies resourceStatus "RELEASED" with cause "REL_DUE_TO_REACTIVATION" for PDU session 1
    Then the status callback answer is 204 with an empty body
    And the status callback AMF no longer holds PDU session 1
    And the status callback AMF still holds PDU session 2
    And the status callback AMF persisted the UE context without PDU session 1
    And the status callback AMF sent no SMF, N1 or N2 message
    And the AMF status-notify log has procedure "SMContextStatusNotify", interface "Nsmf", direction "IN", spec_ref "TS 29.502 §5.2.2.5.1" and result "OK"
    And the AMF counts 1 "SMContextStatusNotify" procedure with result "OK"

  @smctx-status-callback
  Scenario: A RELEASED notification without cause removes the PDU session
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    When the SMF notifies resourceStatus "RELEASED" without cause for PDU session 1
    Then the status callback answer is 204 with an empty body
    And the status callback AMF no longer holds PDU session 1

  @smctx-status-callback
  Scenario: A notification during a network release stops the guard of that PDU session only
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    And a network release is in flight for PDU sessions 1 and 2
    When the SMF notifies resourceStatus "RELEASED" with cause "REL_DUE_TO_REACTIVATION" for PDU session 1
    Then the status callback answer is 204 with an empty body
    And the release guard of PDU session 1 is stopped and never fires
    And the status callback AMF sends no ReleaseSMContext
    And the pending network release of PDU session 2 is untouched

  @smctx-status-callback
  Scenario: A late completion of an old release does not delete a new session on the same PSI
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    And a network release is in flight for PDU sessions 1 and 2
    And PDU session 1 has since been replaced by a new session with a new notifyId
    When the completion of the old network release of PDU session 1 runs
    Then the status callback AMF still holds the new PDU session 1

  # --- Callback rejections (docs §6.2) ---

  @smctx-status-callback
  Scenario: A stale notifyId is answered 404 and the new session is kept
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    And PDU session 1 has since been replaced by a new session with a new notifyId
    When the SMF notifies resourceStatus "RELEASED" with the old notifyId of PDU session 1
    Then the status callback answer is 404 "application/problem+json" with cause "SUBSCRIPTION_NOT_FOUND"
    And the status callback AMF still holds the new PDU session 1
    And the AMF counts 1 "SMContextStatusNotify" procedure with result "REJECT"

  @smctx-status-callback
  Scenario Outline: A notification for an unknown resource is answered 404
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    When the SMF notifies resourceStatus "RELEASED" for <target>
    Then the status callback answer is 404 "application/problem+json" with cause "SUBSCRIPTION_NOT_FOUND"
    And the status callback AMF PDU sessions are unchanged

    Examples:
      | target                                  |
      | an unknown SUPI                         |
      | the unknown PDU session 9               |
      | PDU session 1 with an unknown notifyId  |

  @smctx-status-callback
  Scenario Outline: A resourceStatus other than RELEASED changes nothing
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    When the SMF notifies resourceStatus "<status>" without cause for PDU session 1
    Then the status callback answer is 204 with an empty body
    And the status callback AMF PDU sessions are unchanged

    Examples:
      | status      |
      | UPDATED     |
      | UNUSED_NEW  |

  @smctx-status-callback
  Scenario Outline: A malformed or incomplete notification is answered 400
    Given a status callback AMF holding PDU sessions 1 and 2 each with its own notifyId
    When the SMF POSTs the notification body '<body>' for PDU session 1
    Then the status callback answer is 400 "application/problem+json" with cause "<cause>"
    And the status callback AMF PDU sessions are unchanged

    Examples:
      | body                                  | cause                |
      | {"statusInfo":                        | INVALID_MSG_FORMAT   |
      | {"statusInfo":"RELEASED"}             | INVALID_MSG_FORMAT   |
      | {"statusInfo":{"resourceStatus":1}}   | INVALID_MSG_FORMAT   |
      | {}                                    | MANDATORY_IE_MISSING |
      | {"statusInfo":{}}                     | MANDATORY_IE_MISSING |
      | {"statusInfo":{"resourceStatus":""}}  | MANDATORY_IE_MISSING |
