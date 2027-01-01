# PDU Session Release, SM context release leg: Nsmf_PDUSession_ReleaseSMContext, AMF as consumer [SMF-006]
# (TS 29.502 §5.2.2.4, §6.1.3.3.4.3, Table 6.1.6.3.8-1 Cause; TS 29.500 §5.2.7.2;
#  TS 23.502 §4.2.2.3.2 step 2, §4.2.2.3.3 step 4, §4.3.4.2 step 1c)
#
# Runner: HTTPSMFClient lives in package main, so these scenarios run from nf/amf/cmd/amf; the
# catch-all TestFeatures in this directory must exclude @smctx-release.
# Design contract: docs/procedures/PduSessionRelease.md §4, §5.3, §6, §7, §10.

@SMF-006 @smctx-release
Feature: AMF releases SM contexts with Nsmf_PDUSession_ReleaseSMContext
  As the AMF
  I want to release an SM context with POST .../release and the cause that fits the trigger
  So that the SMF frees the session and any 3GPP conformant SMF can serve the request

  Background:
    Given an AMF release consumer with release profile "rel19" and a recording SMF peer
    And the AMF release consumer holds a UE context with PDU session 1 and its smContextRef

  # --- Happy path and cause per caller: docs §6 ---

  Scenario Outline: The POST release carries the cause of the caller
    When the AMF releases the SM context because <trigger>
    Then the SMF peer received exactly one request, a POST on the release custom operation of that smContextRef
    And the release request is "application/json" SmContextReleaseData with cause "<cause>"
    And the AMF treats the SM context as released

    Examples:
      | trigger                                                                        | cause                             |
      | the UE reports PDU session 1 inactive in the PDU session status                | PDU_SESSION_STATUS_MISMATCH       |
      | the UE reports PDU session 1 inactive while a network release is in flight     | PDU_SESSION_STATUS_MISMATCH       |
      | the UE requests a new PDU session with the already active PDU session identity | REL_DUE_TO_DUPLICATE_SESSION_ID   |
      | a network release with 5GSM cause 39 completes with Release Complete           | REL_DUE_TO_REACTIVATION           |
      | a network release with 5GSM cause 39 ends on the guard timer                   | REL_DUE_TO_REACTIVATION           |
      | a network release with 5GSM cause 39 ends locally after paging expiry          | REL_DUE_TO_REACTIVATION           |
      | the UDM deregisters the UE with reason SUBSCRIPTION_WITHDRAWN                  | REL_DUE_TO_SUBSCRIPTION_CHANGE    |

  Scenario Outline: The cause IE is omitted when no Cause value fits the trigger
    When the AMF releases the SM context because <trigger>
    Then the SMF peer received exactly one request, a POST on the release custom operation of that smContextRef
    And the release request is "application/json" with the body "{}"
    And the AMF treats the SM context as released

    Examples:
      | trigger                                                              |
      | the UE initiates deregistration                                      |
      | the UE initiates the PDU session release                             |
      | a network release with 5GSM cause 36 completes with Release Complete |
      | the UDM deregisters the UE with reason REREGISTRATION_REQUIRED       |
      | a network initiated deregistration completes                         |

  Scenario: Deregistration releases every SM context of the UE with its own POST
    Given the AMF release consumer also holds PDU session 2 with its smContextRef for that UE
    When the AMF releases the SM context because the UE initiates deregistration
    Then the SMF peer received exactly one release POST for each of the 2 smContextRefs
    And the SMF peer received no DELETE request

  # --- Answers to the POST: docs §5.3 ---

  Scenario: A 200 answer is a success and its body is ignored
    Given the SMF peer answers the release POST with 200 and a SmContextReleasedData body
    When the AMF sends ReleaseSMContext for that smContextRef
    Then the AMF release result is success
    And the SMF peer received no DELETE request

  Scenario: An unknown SM context reported as ProblemDetails is tolerated without a DELETE retry
    Given the SMF peer answers the release POST with 404 "application/problem+json" and cause "CONTEXT_NOT_FOUND"
    When the AMF releases the SM context because the UE initiates deregistration
    Then the SMF peer received exactly 1 POST and 0 DELETE requests
    And the AMF treats the SM context as released

  Scenario Outline: An older SMF without the release route gets exactly one DELETE retry
    Given the SMF peer answers the release POST with <status> "<media_type>"
    And the SMF peer answers the DELETE with 204
    When the AMF sends ReleaseSMContext for that smContextRef
    Then the SMF peer received exactly 1 POST and 1 DELETE requests
    And the DELETE request has no body
    And the AMF release result is success
    And the AMF logs the DELETE fallback at WARN

    Examples:
      | status | media_type |
      | 404    | text/plain |
      | 405    | text/plain |

  Scenario: The fallback is not remembered between two releases
    Given the SMF peer answers the release POST with 404 "text/plain"
    And the SMF peer answers the DELETE with 204
    When the AMF sends ReleaseSMContext for that smContextRef
    And the SMF peer is upgraded and answers the release POST with 204
    And the AMF sends ReleaseSMContext for that smContextRef
    Then the SMF peer received exactly 2 POST and 1 DELETE requests

  # --- Error path: SMF failing or unreachable ---

  Scenario Outline: A failing release is returned as an error without a DELETE retry
    Given the SMF peer answers the release POST with <status> "application/problem+json" and cause "<cause>"
    When the AMF sends ReleaseSMContext for that smContextRef
    Then the AMF release result is an error
    And the SMF peer received exactly 1 POST and 0 DELETE requests

    Examples:
      | status | cause                             |
      | 500    | SYSTEM_FAILURE                    |
      | 503    | NF_CONGESTION                     |
      | 404    | RESOURCE_URI_STRUCTURE_NOT_FOUND  |

  Scenario: An unreachable SMF is returned as an error and logged with the spec reference
    Given the SMF peer is not reachable for the release
    When the AMF sends ReleaseSMContext for that smContextRef
    Then the AMF release result is an error
    And the AMF release log has spec_ref "TS 29.502 §5.2.2.4" and result "FAILURE"

  # --- Release profile gating: docs §7 ---

  Scenario Outline: A consumer without the rel19 profile sends the DELETE without body and never a POST
    Given an AMF release consumer with <profile> and a recording SMF peer
    And the SMF peer answers the DELETE with 204
    When the AMF releases the SM context because <trigger>
    Then the SMF peer received exactly 0 POST and 1 DELETE requests
    And the DELETE request has no body
    And the AMF treats the SM context as released

    Examples:
      | profile                 | trigger                                                         |
      | release profile "rel17" | the UE initiates deregistration                                 |
      | release profile "rel17" | the UE reports PDU session 1 inactive in the PDU session status |
      | no release profile      | the UE initiates the PDU session release                        |
