# UE Policy Delivery, PCF side (TS 23.502 §4.2.4.3, §4.16.11; TS 29.525 §4.2.2, §4.2.5;
# TS 29.518 §5.2.2.3; TS 24.501 Annex D)
# Design contract: docs/procedures/UEPolicyDelivery.md §4-§6, §8, §11.
#
# In-process (test-functional): real PCF SBI server, mock NRF, mock AMF (Namf_Communication), mock UDR.
# Unless a scenario says otherwise, the SUPI is "imsi-001010000000001", the PCF is configured with a
# short test T3501, a short retry interval and a small retry limit, and the mock AMF answers Subscribe
# with 201 and Transfer with 200 N1_N2_TRANSFER_INITIATED. Durations are multiples of those values.
# "Push attributes" are notificationUri, guami and servingNfId.

@ue-policy
Feature: PCF delivers the UE policy through the AMF
  As a PCF
  I want to push MANAGE UE POLICY COMMAND with Namf_Communication and supervise it with T3501
  So that the UE gets its URSP rules and legacy AMFs keep working

  Background:
    Given a PCF instance with short UE policy delivery timers
    And a mock NRF that returns the mock AMF profile for its NF instance ID
    And the NRF profile list also holds another AMF instance listed first
    And a URSP default rule is configured for DNN "internet" with precedence 255

  # --- Normal case and mode selection (§2.1, §6) ---

  Scenario Outline: Push mode answers 201 without uePolicy, subscribes and transfers exactly once (<profile>)
    Given the PCF runs with profile "<profile>"
    When the AMF creates a UE policy association with all push attributes
    Then the PCF responds with status 201 and a Location header
    And the 201 body has no "uePolicy"
    And the mock AMF receives one N1N2MessageSubscribe with n1MessageClass "UPDP" and a n1NotifyCallbackUri
    And the mock AMF receives one N1N2MessageTransfer after the Subscribe
    And the Transfer is multipart/related with n1MessageClass "UPDP" and a n1n2FailureTxfNotifURI
    And the Transfer has no "pduSessionId"
    And the binary part has content type "application/vnd.3gpp.5gnas" and is a MANAGE UE POLICY COMMAND
    And the PTI of the command is between 0x80 and 0xFE
    When the mock AMF notifies MANAGE UE POLICY COMPLETE with the same PTI
    Then the notification is answered with status 204
    And the delivery for the SUPI is marked "delivered"
    And the mock AMF receives no further N1N2MessageTransfer for 3 times T3501

    Examples:
      | profile |
      | rel17   |
      | rel19   |

  Scenario Outline: A legacy AMF without "<attribute>" gets uePolicy in the 201 and no push
    When the AMF creates a UE policy association without "<attribute>"
    Then the PCF responds with status 201
    And the 201 body carries "uePolicy" byte-identical to the legacy encoding with PTI 0x80
    And the mock AMF receives no N1N2MessageSubscribe and no N1N2MessageTransfer for 2 times T3501

    Examples:
      | attribute       |
      | notificationUri |
      | guami           |
      | servingNfId     |

  Scenario Outline: servingPlmn is accepted as "<form>"
    When the AMF creates a UE policy association with all push attributes and servingPlmn as "<form>"
    Then the PCF responds with status 201
    And the mock AMF receives one N1N2MessageTransfer

    Examples:
      | form   |
      | object |
      | string |

  Scenario: No UE policy to deliver gives no subscription and no transfer
    Given the PCF has no URSP rule for the SUPI
    When the AMF creates a UE policy association with all push attributes
    Then the PCF responds with status 201
    And the mock AMF receives no N1N2MessageSubscribe and no N1N2MessageTransfer for 2 times T3501

  # --- UDR data (udr-policy-data.md) ---

  Scenario: The per-subscriber URSP rules of the UDR are pushed
    Given the mock UDR holds a URSP override for the SUPI with DNN "ims" and precedence 10
    When the AMF creates a UE policy association with all push attributes
    Then the pushed UE policy holds the rule for DNN "ims" and not the rule for DNN "internet"

  Scenario: Without a UDR override the configured default rules are pushed
    Given the mock UDR holds no UE policy data for the SUPI
    When the AMF creates a UE policy association with all push attributes
    Then the pushed UE policy holds the configured default rule for DNN "internet"

  # --- Transfer results (§5, §8) ---

  Scenario: 409 during registration is retried after retryAfter with the same PTI
    Given the mock AMF answers the first Transfer with 409 "TEMPORARY_REJECT_REGISTRATION_ONGOING" and retryAfter 1 second
    And the mock AMF answers the next Transfer with 200
    When the AMF creates a UE policy association with all push attributes
    Then the mock AMF receives a second Transfer not earlier than 1 second after the first
    And both Transfers carry the same PTI and the same container
    When the mock AMF notifies MANAGE UE POLICY COMPLETE with the same PTI
    Then the delivery for the SUPI is marked "delivered"
    And the mock AMF received exactly 2 Transfers

  Scenario Outline: A retryable Transfer result "<result>" is retried up to the retry limit
    Given the mock AMF answers every Transfer with "<result>"
    When the AMF creates a UE policy association with all push attributes
    Then the PCF responds with status 201
    And the delivery for the SUPI becomes "undelivered"
    And the number of Transfers equals the first attempt plus the retry limit
    And all Transfers carry the same PTI
    And the mock AMF receives no further N1N2MessageTransfer for 3 times T3501
    And the PCF logs a WARN for the undelivered UE policy
    And the UE policy association still exists

    Examples:
      | result                |
      | 409                   |
      | 429                   |
      | 500                   |
      | 503                   |
      | transport error       |

  Scenario Outline: A final Transfer result <status> stops the delivery without a retry
    Given the mock AMF answers every Transfer with status <status>
    When the AMF creates a UE policy association with all push attributes
    Then the delivery for the SUPI becomes "undelivered"
    And the mock AMF received exactly 1 Transfer after 3 times T3501
    And the UE policy association still exists

    Examples:
      | status |
      | 403    |
      | 404    |
      | 504    |

  Scenario Outline: An AMF that cannot be used ends the delivery as undelivered after a successful 201 (<failure>)
    Given <failure>
    When the AMF creates a UE policy association with all push attributes
    Then the PCF responds with status 201
    And the 201 body has no "uePolicy"
    And the delivery for the SUPI becomes "undelivered" within the bounded retry time
    And the mock AMF receives no N1N2MessageTransfer
    And the PCF logs a WARN for the undelivered UE policy

    Examples:
      | failure                                 |
      | the NRF does not know the serving AMF   |
      | the NRF is unreachable                  |
      | the mock AMF is unreachable             |
      | the mock AMF answers 503 to every Subscribe |

  Scenario: A UE unreachable with 504 gets the policy at the next Create
    Given the mock AMF answers the first Transfer with status 504 and cause "UE_NOT_REACHABLE"
    And the mock AMF answers the next Transfer with 200
    When the AMF creates a UE policy association with all push attributes
    Then the delivery for the SUPI becomes "undelivered"
    When the AMF creates a new UE policy association for the same SUPI
    Then the mock AMF receives a second Transfer

  Scenario: A failure notification after a 202 stops T3501 and the next Create delivers
    Given the mock AMF answers the first Transfer with 202 "ATTEMPTING_TO_REACH_UE" and a Location
    And the mock AMF answers the next Transfer with 200
    When the AMF creates a UE policy association with all push attributes
    And the mock AMF posts a failure notification "UE_NOT_RESPONDING" to the n1n2FailureTxfNotifURI with that Location as n1n2MsgDataUri
    Then the notification is answered with status 204
    And the delivery for the SUPI becomes "undelivered"
    And the mock AMF received exactly 1 Transfer after 3 times T3501
    And the UE policy association still exists
    When the AMF creates a new UE policy association for the same SUPI
    Then the mock AMF receives a second Transfer

  # --- UE answers (§5) ---

  Scenario: A MANAGE UE POLICY COMMAND REJECT finishes the delivery without a repeat
    When the AMF creates a UE policy association with all push attributes
    And the mock AMF notifies MANAGE UE POLICY COMMAND REJECT with the same PTI, PLMN "00101", UPSC 1, failed instruction order 1 and cause 111
    Then the notification is answered with status 204
    And the PCF logs a WARN with the UPSI, instruction order 1 and UPD cause 111
    And the delivery for the SUPI is finished
    And the mock AMF received exactly 1 Transfer after 3 times T3501

  Scenario Outline: An uplink container with <defect> is ignored
    When the AMF creates a UE policy association with all push attributes
    And the mock AMF notifies a UE policy container with <defect>
    Then the notification is answered with status 204
    And the delivery for the SUPI is still "in progress"
    And the mock AMF receives a T3501 retransmission with the original PTI

    Examples:
      | defect                        |
      | an unknown PTI                |
      | the reserved PTI 0x00         |
      | an unknown message type       |
      | a length of one octet         |

  # --- T3501 (TS 24.501 §D.2.1.5 a) ---

  Scenario: T3501 retransmits 4 times with the same PTI and aborts on the 5th expiry
    Given the mock AMF answers every Transfer with 200
    When the AMF creates a UE policy association with all push attributes
    Then the mock AMF receives exactly 5 Transfers within 6 times T3501
    And consecutive Transfers are at least T3501 apart
    And all Transfers carry the same PTI and the same container
    And the delivery for the SUPI becomes "undelivered"
    And the mock AMF receives no further N1N2MessageTransfer for 2 times T3501

  # --- Association changes (§5) ---

  Scenario: A duplicate Create with the same content adopts the delivery
    When the AMF creates a UE policy association with all push attributes
    And the AMF creates a new UE policy association for the same SUPI before the UE answers
    Then the mock AMF receives no immediate second Transfer within half of T3501
    And the mock AMF received at least one N1N2MessageSubscribe for the current UE context
    When T3501 expires once
    Then the retransmitted Transfer carries the PTI of the first Transfer
    When the mock AMF notifies MANAGE UE POLICY COMPLETE with the same PTI
    Then the delivery for the SUPI is marked "delivered"

  Scenario: A duplicate Create with different content aborts the old delivery and uses a new PTI
    When the AMF creates a UE policy association with all push attributes
    And the URSP rules of the SUPI change
    And the AMF creates a new UE policy association for the same SUPI before the UE answers
    Then the mock AMF receives a second Transfer with a different PTI and the new content
    When the mock AMF notifies MANAGE UE POLICY COMPLETE with the first PTI
    Then the delivery for the SUPI is still "in progress"

  Scenario: Delete unsubscribes and later answers and failure notifications get 204
    Given the mock AMF answers every Transfer with 202 "ATTEMPTING_TO_REACH_UE" and a Location
    When the AMF creates a UE policy association with all push attributes
    And the AMF deletes the UE policy association
    Then the delete response status is 204
    And the mock AMF receives one N1N2MessageUnSubscribe for the subscription it issued
    When the mock AMF notifies MANAGE UE POLICY COMPLETE with the same PTI
    Then the notification is answered with status 204
    When the mock AMF posts a failure notification "FAILURE_CAUSE_UNSPECIFIED" to the n1n2FailureTxfNotifURI with that Location as n1n2MsgDataUri
    Then the notification is answered with status 204
    And the mock AMF received exactly 1 Transfer after 3 times T3501
