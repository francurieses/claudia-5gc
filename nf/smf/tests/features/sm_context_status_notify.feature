# SM Context Status Notification: Nsmf_PDUSession_SMContextStatusNotify, SMF as notifier [SMF-009]
# (TS 29.502 §5.2.2.2.1, §5.2.2.5.1, §6.1.5.2, §6.1.6.2.2, §6.1.6.2.8, §6.1.6.3.8;
#  TS 23.502 §4.3.4.2, §4.3.2.2.1 step 18; TS 29.500 §6.2.3, §6.10.9.1)
#
# In-process SMF with a PFCP stub UPF and a recording mock AMF that serves the management release
# route, N1N2MessageTransfer and the smContextStatusUri callback over TLS.
# Design contract: docs/procedures/SMContextStatusNotify.md §5, §6.1, §6.3, §7, §9.

@SMF-009 @smctx-status-notify
Feature: SMF notifies the AMF when it releases an SM context on its own
  As an SMF that removed an SM context without a ReleaseSMContext request
  I want to POST an SM context status notification to the smContextStatusUri
  So that the AMF drops the PDU session and no release is ever signalled twice

  Background:
    Given a notifying SMF with a recording PFCP stub UPF and a recording status-callback AMF

  # --- Cases c and d: the SMF releases locally after a UPF outage (docs §5) ---

  Scenario Outline: A failed AMF management release route ends in one status notification
    Given a notifiable SM context created with a smContextStatusUri
    And the AMF management release route fails with <failure>
    When the SMF releases that SM context because the UPF restarted
    Then the status-callback AMF receives exactly 1 notification POST on that smContextStatusUri
    And the notification body has resourceStatus "RELEASED" and cause "REL_DUE_TO_REACTIVATION"
    And the notification is sent as "application/json" with an "X-Correlation-Id" header
    And the notified SM context and its UE IP address are gone
    And the SMF status-notify log has procedure "SMContextStatusNotify", interface "Nsmf", direction "OUT", spec_ref "TS 29.502 §5.2.2.5.1" and result "OK"
    And the SMF counts 1 "SMContextStatusNotify" procedure with result "OK"

    Examples:
      | failure           |
      | a transport error |
      | status 500        |
      | status 503        |
      | status 403        |

  Scenario: AMF management release route answering 404 releases locally without a notification
    Given a notifiable SM context created with a smContextStatusUri
    And the AMF management release route fails with status 404
    When the SMF releases that SM context because the UPF restarted
    Then the notified SM context and its UE IP address are gone
    And the status-callback AMF receives no notification

  Scenario: Release guard expiry after an accepted management release sends one notification
    Given a notifiable SM context created with a smContextStatusUri
    And the AMF management release route accepts but no ReleaseSMContext follows
    When the SMF release guard for that SM context expires
    Then the status-callback AMF receives exactly 1 notification POST on that smContextStatusUri
    And the notification body has resourceStatus "RELEASED" and cause "REL_DUE_TO_REACTIVATION"

  # --- Cases a and b: the AMF owns the release (docs §2.1, §7) ---

  Scenario: Management release followed by ReleaseSMContext from the AMF sends no notification
    Given a notifiable SM context created with a smContextStatusUri
    And the AMF management release route accepts and the AMF then POSTs release for that SM context
    When the SMF releases that SM context because the UPF restarted
    And the SMF release guard period has passed
    Then the notified SM context and its UE IP address are gone
    And the status-callback AMF receives no notification

  Scenario: AMF initiated ReleaseSMContext sends no status notification
    Given a notifiable SM context created with a smContextStatusUri
    When the AMF POSTs release for that notifiable SM context
    Then the AMF release of the notifiable SM context is answered with 204
    And the status-callback AMF receives no notification

  Scenario: Guard expiry racing with a late AMF release signals the release only once
    Given a notifiable SM context created with a smContextStatusUri
    And the AMF management release route accepts but no ReleaseSMContext follows
    When the SMF release guard expiry and an AMF release POST run concurrently for that SM context
    Then exactly one of the AMF release answer 204 or one status notification has signalled the release
    And the notified SM context and its UE IP address are gone

  # --- Case g: CreateSMContext collision (TS 29.502 §5.2.2.2.1) ---

  Scenario Outline: A colliding CreateSMContext notifies the old smContextStatusUri
    Given a notifiable SM context created with a smContextStatusUri
    When the AMF creates an SM context for the same SUPI and PDU session ID with <new_uri>
    Then the colliding CreateSMContext is answered with 201
    And the status-callback AMF receives exactly 1 notification POST on the old smContextStatusUri
    And the notification body has resourceStatus "RELEASED" and cause "REL_DUE_TO_DUPLICATE_SESSION_ID"
    And the status-callback AMF receives no notification on any new smContextStatusUri

    Examples:
      | new_uri                       |
      | a different smContextStatusUri |
      | no smContextStatusUri          |

  Scenario: A colliding CreateSMContext with the same smContextStatusUri sends no notification
    Given a notifiable SM context created with a smContextStatusUri
    When the AMF creates an SM context for the same SUPI and PDU session ID with the same smContextStatusUri
    Then the colliding CreateSMContext is answered with 201
    And the status-callback AMF receives no notification

  # --- Case h: secondary authentication rejected after the 201 (TS 23.502 §4.3.2.2.1 step 18) ---

  Scenario Outline: A secondary authentication reject notifies after the N1 reject
    Given a notifiable SM context pending secondary authentication with a smContextStatusUri
    And the N1N2MessageTransfer of the PDU SESSION ESTABLISHMENT REJECT <push>
    When the DN-AAA rejects the pending secondary authentication
    Then the status-callback AMF receives the 5GSM cause 29 reject before the status notification
    And the status-callback AMF receives exactly 1 notification POST on that smContextStatusUri
    And the notification body has resourceStatus "RELEASED" and no cause

    Examples:
      | push      |
      | succeeds  |
      | fails     |

  Scenario: Two concurrent AUTHENTICATION COMPLETE rejects notify only once
    Given a notifiable SM context pending secondary authentication with a smContextStatusUri
    When two AUTHENTICATION COMPLETE messages rejected by the DN-AAA are processed concurrently
    Then the status-callback AMF receives exactly 1 notification POST on that smContextStatusUri

  # --- Legacy AMF and URI validation (docs §6.1) ---

  Scenario: An SM context created without smContextStatusUri is never notified
    Given a notifiable SM context created without a smContextStatusUri by a legacy AMF
    And the AMF management release route fails with status 500
    When the SMF releases that SM context because the UPF restarted
    Then the notified SM context and its UE IP address are gone
    And the status-callback AMF receives no notification

  Scenario Outline: An invalid smContextStatusUri is rejected and the existing context is untouched
    Given a notifiable SM context created with a smContextStatusUri
    When the AMF creates an SM context for the same SUPI and PDU session ID with smContextStatusUri <value>
    Then the colliding CreateSMContext is answered with 400 and cause "<cause>"
    And the ProblemDetails names the invalid parameter "/smContextStatusUri"
    And the original SM context and its UE IP address are still held
    And the PFCP stub UPF has received no session deletion for the original SM context
    And the status-callback AMF receives no notification

    Examples:
      | value                               | cause                  |
      | "http://amf.example/callback"       | MANDATORY_IE_INCORRECT |
      | "/namf-callback/v1/relative"        | MANDATORY_IE_INCORRECT |
      | "https:///no-host"                  | MANDATORY_IE_INCORRECT |
      | ""                                  | MANDATORY_IE_INCORRECT |
      | 42                                  | INVALID_MSG_FORMAT     |

  # --- Delivery (docs §6.3; TS 29.500 §6.2.3, §6.10.9.1) ---

  Scenario: A 307 redirect is followed with the same method and body
    Given a notifiable SM context created with a smContextStatusUri
    And the status callback answers 307 to an https Location that answers 204
    When the SMF sends the status notification for that SM context
    Then the redirect target receives 1 POST with the same notification body
    And the status notification ends with result "OK"

  Scenario Outline: The answer to the notification decides the retries and the result
    Given a notifiable SM context created with a smContextStatusUri
    And the status callback answers <answers>
    When the SMF sends the status notification for that SM context
    Then the status callback was attempted <attempts> times
    And the status notification ends with result "<result>"
    And the SMF counts 1 "SMContextStatusNotify" procedure with result "<result>"
    And the notified SM context and its UE IP address are gone

    Examples:
      | answers                                  | attempts | result  |
      | 404 with cause "SUBSCRIPTION_NOT_FOUND"  | 1        | REJECT  |
      | 400 with cause "RESOURCE_CONTEXT_NOT_FOUND" | 1     | REJECT  |
      | 503 on every attempt                     | 3        | FAILURE |
      | 503 once and then 204                    | 2        | OK      |
      | 403                                      | 1        | FAILURE |

  Scenario: A redirect to an http Location is refused
    Given a notifiable SM context created with a smContextStatusUri
    And the status callback answers 307 to an http Location
    When the SMF sends the status notification for that SM context
    Then the http redirect target receives no request
    And the status callback was attempted 1 times
    And the status notification ends with result "FAILURE"

  Scenario: A hanging status callback does not delay the release
    Given a notifiable SM context created with a smContextStatusUri
    And the status callback does not answer
    And the AMF management release route fails with status 500
    When the SMF releases that SM context because the UPF restarted
    Then the notified SM context and its UE IP address are gone before the status callback answers
