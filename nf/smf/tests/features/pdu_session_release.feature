# PDU Session Release, SM context release leg: Nsmf_PDUSession_ReleaseSMContext, SMF as producer [SMF-006]
# (TS 29.502 §5.2.2.4, §6.1.3.3.4.3, §6.1.6.2.6 SmContextReleaseData, §6.1.6.3.8 Cause, §6.1.7.3;
#  TS 23.502 §4.2.2.3.2 steps 2-5a, §4.3.4.2 step 1c; TS 29.500 §5.2.7.2; TS 29.512 §4.2.5.2;
#  TS 29.244 §7.5.6)
#
# In-process SMF with a PFCP stub UPF, a mock PCF and (home-routed) a mock local SEPP to the H-SMF.
# Design contract: docs/procedures/PduSessionRelease.md §4, §5.1, §5.2, §7, §10.

@SMF-006
Feature: SMF serves Nsmf_PDUSession_ReleaseSMContext
  As an AMF that has decided an SM context must go
  I want to release it with the 3GPP "release" custom operation
  So that the UE address, the SM policy association and the N4 session are freed

  Background:
    Given the SMF under test runs in-process with a recording PFCP stub UPF and a recording mock PCF
    And the SMF under test holds an SM context with an SM policy association and an N4 session

  # --- Happy path: TS 29.502 §5.2.2.4.1 step 2a ---

  Scenario Outline: POST release of a known SM context answers 204 and releases every resource once
    When a consumer POSTs the release custom operation for that SM context with <body>
    Then the release response status is 204 with an empty body
    And the mock PCF has received exactly 1 SM policy delete request
    And the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session
    And the SM context and its UE IP address are freed
    And no N1 or N2 signalling is sent towards the 5G-AN or the UE

    Examples:
      | body                                                                        |
      | no body and no Content-Type                                                 |
      | the JSON object "{}"                                                        |
      | the JSON SmContextReleaseData with cause "PDU_SESSION_STATUS_MISMATCH"      |
      | a multipart/related body with jsonData and binaryDataN2SmInformation parts  |

  Scenario: The received release cause is logged with the procedure fields
    When a consumer POSTs the release custom operation for that SM context with the JSON SmContextReleaseData with cause "REL_DUE_TO_REACTIVATION"
    Then the release response status is 204 with an empty body
    And the SMF release log has procedure "PduSessionRelease", interface "Nsmf", direction "IN", spec_ref "TS 29.502 §5.2.2.4" and cause "REL_DUE_TO_REACTIVATION"

  Scenario: An unknown cause value is accepted because Cause is an extensible enumeration
    When a consumer POSTs the release custom operation for that SM context with the JSON SmContextReleaseData with cause "REL_DUE_TO_FUTURE_REASON"
    Then the release response status is 204 with an empty body
    And the SMF release log has cause "REL_DUE_TO_FUTURE_REASON"
    And the SM context and its UE IP address are freed

  Scenario: Unknown attributes and unsupported optional IEs are accepted and ignored
    When a consumer POSTs the release custom operation for that SM context with the JSON body '{"vsmfReleaseOnly":true,"ismfReleaseOnly":true,"ueTimeZone":"+01:00","futureAttribute":1}'
    Then the release response status is 204 with an empty body
    And the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session

  # --- Error path: peer NF unavailable, TS 29.502 §5.2.2.4; docs §5.1 ---

  Scenario Outline: An unavailable peer NF does not block the local release
    Given the <peer> of the SMF under test does not answer
    When a consumer POSTs the release custom operation for that SM context with the JSON object "{}"
    Then the release response status is 204 with an empty body
    And the SM context and its UE IP address are freed
    And the SMF logs the failed <peer> leg

    Examples:
      | peer |
      | PCF  |
      | UPF  |

  # --- Rejections ---

  Scenario: POST release for an unknown smContextRef answers 404 CONTEXT_NOT_FOUND
    When a consumer POSTs the release custom operation for the unknown smContextRef "does-not-exist" with the JSON object "{}"
    Then the release response status is 404 with Content-Type "application/problem+json"
    And the release ProblemDetails cause is "CONTEXT_NOT_FOUND"
    And the mock PCF has received exactly 0 SM policy delete requests
    And the PFCP stub UPF receives no PFCP Session Deletion Request

  Scenario Outline: A malformed release body is rejected with 400 and the SM context is kept
    When a consumer POSTs the release custom operation for that SM context with <body>
    Then the release response status is 400
    And the release ProblemDetails cause is "INVALID_MSG_FORMAT"
    And the SM context is still held by the SMF under test
    And the mock PCF has received exactly 0 SM policy delete requests
    And the PFCP stub UPF receives no PFCP Session Deletion Request

    Examples:
      | body                                              |
      | the truncated JSON body '{"cause":'               |
      | the JSON body '{"cause":42}'                      |
      | the JSON body '{"vsmfReleaseOnly":"yes"}'         |
      | a multipart/related body without a JSON part      |
      | a truncated multipart/related body                |

  Scenario Outline: A release body with an unsupported media type is rejected with 415 and the SM context is kept
    When a consumer POSTs the release custom operation for that SM context with a body of <media_type>
    Then the release response status is 415
    And the release ProblemDetails has no cause member
    And the SM context is still held by the SMF under test
    And the PFCP stub UPF receives no PFCP Session Deletion Request

    Examples:
      | media_type              |
      | Content-Type text/plain |
      | no Content-Type at all  |

  Scenario: A malformed body is rejected before the SM context is looked up
    When a consumer POSTs the release custom operation for the unknown smContextRef "does-not-exist" with the truncated JSON body '{"cause":'
    Then the release response status is 400
    And the release ProblemDetails cause is "INVALID_MSG_FORMAT"

  # --- Deprecated DELETE alias: docs §5.2, §7 ---

  Scenario: The deprecated DELETE alias releases a known SM context with 204 and logs a warning
    When a consumer sends the deprecated DELETE for that SM context
    Then the release response status is 204 with an empty body
    And the mock PCF has received exactly 1 SM policy delete request
    And the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session
    And the SMF logs a deprecation warning for the DELETE alias

  Scenario: The deprecated DELETE alias still answers 204 for an unknown smContextRef
    When a consumer sends the deprecated DELETE for the unknown smContextRef "does-not-exist"
    Then the release response status is 204 with an empty body
    And the PFCP stub UPF receives no PFCP Session Deletion Request

  # --- Home-routed V-SMF: TS 23.502 §4.2.2.3.2 steps 2-4; TS 29.502 §5.2.2.9 ---

  @home_routed
  Scenario: vsmfReleaseOnly true releases in the V-SMF only and still deletes the V-UPF session
    Given the SMF under test is a V-SMF holding a home-routed SM context
    When a consumer POSTs the release custom operation for that SM context with the JSON body '{"vsmfReleaseOnly":true}'
    Then the release response status is 204 with an empty body
    And the mock local SEPP has received no N16 release request
    And the PFCP stub UPF receives a PFCP Session Modification Request updating the UL FAR with Apply Action DROP
    And the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session
    And the SM context and its UE IP address are freed

  @home_routed
  Scenario Outline: A release without vsmfReleaseOnly true also releases at the H-SMF
    Given the SMF under test is a V-SMF holding a home-routed SM context
    When a consumer POSTs the release custom operation for that SM context with the JSON body '<json>'
    Then the release response status is 204 with an empty body
    And the mock local SEPP has received exactly 1 N16 release request for the pduSessionRef
    And the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session

    Examples:
      | json                      |
      | {}                        |
      | {"vsmfReleaseOnly":false} |

  @home_routed
  Scenario: vsmfReleaseOnly true skips N16 while a UE-initiated release is still in progress
    Given the SMF under test is a V-SMF holding a home-routed SM context
    And a UE-initiated release of that home-routed session is still in progress
    When a consumer POSTs the release custom operation for that SM context with the JSON body '{"vsmfReleaseOnly":true}'
    Then the release response status is 204 with an empty body
    And the mock local SEPP receives no N16 release request after the release operation
    And the PFCP stub UPF eventually receives exactly 1 PFCP Session Deletion Request for that session

  @home_routed @error
  Scenario: An unreachable H-SMF does not block the V-SMF release
    Given the SMF under test is a V-SMF holding a home-routed SM context
    And the H-SMF behind the mock local SEPP does not answer
    When a consumer POSTs the release custom operation for that SM context with the JSON object "{}"
    Then the release response status is 204 with an empty body
    And the PFCP stub UPF receives exactly 1 PFCP Session Deletion Request for the SEID of that session
    And the SM context and its UE IP address are freed
