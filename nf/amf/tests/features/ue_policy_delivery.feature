# UE Policy Delivery, AMF side (TS 23.502 §4.2.4.3, §4.16.11; TS 29.518 §5.2.2.3;
# TS 29.525 §4.2.2, §4.2.5; TS 24.501 §5.4.5, Annex D)
# Design contract: docs/procedures/UEPolicyDelivery.md §4, §6-§8, §11.
#
# In-process: real AMF SBI server and NAS handler, mock PCF, mock gNB/UE, mock SMF.
# Unless a scenario says otherwise, the SUPI is "imsi-001010000000001", the UE is 5GMM-REGISTERED and
# CM-CONNECTED, the AMF uses a short test paging guard, and the Namf_Communication paths are under
# /namf-comm/v1/ue-contexts/{supi}. "UPDP transfer" is a multipart/related N1N2MessageTransfer with
# n1MessageClass "UPDP", a binary UE policy container and a n1n2FailureTxfNotifURI.
# Runner: every scenario is tagged @ue-policy; select it in a dedicated strict runner and exclude
# it from the catch-all TestFeatures.

@ue-policy
Feature: AMF relays the UE policy container between PCF and UE
  As an AMF
  I want to relay UE policy containers without reading them
  So that the PCF can manage the UE policy

  # --- N1N2MessageTransfer by UE state (§7) ---

  Scenario Outline: A UPDP transfer to a CM-CONNECTED UE is delivered once (<profile>)
    Given the AMF runs release profile "<profile>"
    When the PCF sends a UPDP transfer
    Then the answer is 200 with cause "N1_N2_TRANSFER_INITIATED"
    And the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05
    And the payload container is byte-identical to the transferred container
    And the DL NAS TRANSPORT has no PDU session ID
    And no paging is sent

    Examples:
      | profile |
      | rel17   |
      | rel19   |

  Scenario: A UPDP transfer while the registration is ongoing is rejected with retryAfter
    Given the UE registration is ongoing and the REGISTRATION COMPLETE is not yet processed
    When the PCF sends a UPDP transfer
    Then the answer is 409 with error cause "TEMPORARY_REJECT_REGISTRATION_ONGOING"
    And errInfo.retryAfter is greater than 0
    And the UE receives no NAS message
    And no paging is sent
    When the REGISTRATION COMPLETE is processed
    Then the UE receives no DL NAS TRANSPORT

  Scenario Outline: A UPDP transfer to a CM-IDLE UE is stored, paged and delivered once after "<return>" (<profile>)
    Given the AMF runs release profile "<profile>"
    And the UE is CM-IDLE
    When the PCF sends a UPDP transfer
    Then the answer is 202 with cause "ATTEMPTING_TO_REACH_UE" and a Location header
    And the gNB receives one PAGING for the UE
    And the UE receives no NAS message
    When the UE returns with a "<return>"
    Then the UE receives the "<accept>" before exactly one DL NAS TRANSPORT with payload container type 0x05
    And the payload container is byte-identical to the transferred container
    And the PCF receives no failure notification after 3 times the paging guard

    Examples:
      | profile | return               | accept              |
      | rel17   | Service Request      | Service Accept      |
      | rel19   | Service Request      | Service Accept      |
      | rel19   | Registration Request | Registration Accept |

  Scenario: A second UPDP transfer while one is stored gets 409 and only the first is delivered
    Given the UE is CM-IDLE
    And the PCF has sent a UPDP transfer answered with 202
    When the PCF sends a second UPDP transfer with a different container
    Then the answer is 409 with error cause "HIGHER_PRIORITY_REQUEST_ONGOING"
    And errInfo.retryAfter is greater than 0
    When the UE returns with a "Service Request"
    Then the UE receives exactly one DL NAS TRANSPORT with the first container

  Scenario: Paging for SM data does not block a UPDP transfer
    Given the UE is CM-IDLE and is being paged for SM data
    When the PCF sends a UPDP transfer
    Then the answer is 202 with cause "ATTEMPTING_TO_REACH_UE" and a Location header
    When the UE returns with a "Service Request"
    Then the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05

  # --- Failure notification (§7, §8) ---

  Scenario: Paging guard expiry sends one failure notification
    Given the UE is CM-IDLE
    And the PCF has sent a UPDP transfer answered with 202
    When the paging guard expires
    Then the PCF receives exactly one failure notification with cause "UE_NOT_RESPONDING"
    And its n1n2MsgDataUri equals the Location of the 202
    When the UE returns with a "Service Request"
    Then the UE receives no DL NAS TRANSPORT

  Scenario: Removing the UE context sends one failure notification
    Given the UE is CM-IDLE
    And the PCF has sent a UPDP transfer answered with 202
    When the UE context is removed
    Then the PCF receives exactly one failure notification with cause "FAILURE_CAUSE_UNSPECIFIED"
    And its n1n2MsgDataUri equals the Location of the 202
    And the PCF receives no second failure notification after 3 times the paging guard

  Scenario Outline: A UPDP transfer for a UE that is <state> fails
    Given the UE is <state>
    When the PCF sends a UPDP transfer
    Then the answer is <status> with error cause "<cause>"
    And the UE receives no NAS message
    And no paging is sent

    Examples:
      | state          | status | cause             |
      | unknown        | 404    | CONTEXT_NOT_FOUND |
      | not registered | 504    | UE_NOT_REACHABLE  |

  Scenario Outline: A transfer with <defect> is rejected
    When the PCF sends a UPDP transfer with <defect>
    Then the answer is 400
    And the UE receives no NAS message

    Examples:
      | defect                              |
      | a malformed multipart body          |
      | no binary N1 part                   |
      | a contentId that matches no part    |

  # --- Uplink relay (§7) ---

  Scenario Outline: An uplink <message> is notified unchanged to the UPDP subscriber
    Given the PCF has subscribed with n1MessageClass "UPDP" and a n1NotifyCallbackUri
    When the UE sends an UL NAS TRANSPORT with payload container type 0x05 carrying <message>
    Then the PCF receives one N1MessageNotify as multipart/related
    And it carries n1MessageClass "UPDP" and the n1NotifySubscriptionId of the subscription
    And the binary part is byte-identical to the uplink container

    Examples:
      | message                          |
      | MANAGE UE POLICY COMPLETE        |
      | MANAGE UE POLICY COMMAND REJECT  |
      | an unknown message type          |

  Scenario: An uplink container without a subscription is only logged
    Given no UPDP subscription exists for the UE
    When the UE sends an UL NAS TRANSPORT with payload container type 0x05 carrying MANAGE UE POLICY COMPLETE
    Then the PCF receives no N1MessageNotify
    And the AMF logs the UE policy container
    And the NAS connection of the UE stays up

  Scenario: A failed N1MessageNotify does not affect the NAS connection
    Given the PCF has subscribed with n1MessageClass "UPDP" and a n1NotifyCallbackUri
    And the PCF callback answers 500
    When the UE sends an UL NAS TRANSPORT with payload container type 0x05 carrying MANAGE UE POLICY COMPLETE
    Then the AMF logs the failed notification
    And the NAS connection of the UE stays up

  # --- N1N2MessageSubscribe / UnSubscribe (§7) ---

  Scenario: Subscribe and unsubscribe
    When the PCF subscribes with n1MessageClass "UPDP" and a n1NotifyCallbackUri
    Then the answer is 201 with a Location header
    And the last segment of Location equals n1n2NotifySubscriptionId
    When the PCF deletes that subscription
    Then the answer is 204
    When the UE sends an UL NAS TRANSPORT with payload container type 0x05 carrying MANAGE UE POLICY COMPLETE
    Then the PCF receives no N1MessageNotify

  Scenario: Subscriptions are removed with the UE context
    Given the PCF has subscribed with n1MessageClass "UPDP" and a n1NotifyCallbackUri
    When the UE context is removed
    And the PCF deletes that subscription
    Then the answer is 404

  Scenario: Unsubscribe of an unknown subscription
    When the PCF deletes the subscription "no-such-subscription"
    Then the answer is 404

  Scenario Outline: Subscribe with <input> fails with <status>
    When the PCF subscribes with <input>
    Then the answer is <status>

    Examples:
      | input                      | status |
      | an unknown UE              | 404    |
      | no n1MessageClass          | 400    |
      | no n1NotifyCallbackUri     | 400    |

  # --- UE policy association and upgrade matrix (§4.1, §6) ---

  Scenario Outline: The Create request carries the push attributes (<profile>)
    Given the AMF runs release profile "<profile>"
    When the AMF creates the UE policy association at registration
    Then the Create body carries "notificationUri", "supi" and "guami"
    And "servingNfId" is the NF instance ID the AMF registered in the NRF
    And "suppFeat" is "0"
    And "servingPlmn" is an object with mcc and mnc

    Examples:
      | profile |
      | rel17   |
      | rel19   |

  Scenario: An older PCF that returns uePolicy in the 201 gets exactly one delivery
    Given the mock PCF answers the Create with 201 and a uePolicy
    When the UE registers
    Then the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05 carrying that uePolicy
    When the UE sends MANAGE UE POLICY COMPLETE
    Then the PCF receives no N1MessageNotify

  Scenario: An older PCF that answers 400 to the servingPlmn object gets one repeat without it
    Given the mock PCF answers 400 to a Create with servingPlmn and 201 with a uePolicy otherwise
    When the UE registers
    Then the mock PCF received exactly 2 Create requests
    And the second Create has no "servingPlmn" and is otherwise equal to the first
    And the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05

  Scenario Outline: A Create answered with <status> is not repeated
    Given the mock PCF answers every Create with <status>
    When the UE registers
    Then the mock PCF received exactly <count> Create requests
    And the registration succeeds

    Examples:
      | status | count |
      | 400    | 2     |
      | 500    | 1     |
      | 503    | 1     |

  Scenario: A new PCF without uePolicy sends nothing until the push
    Given the mock PCF answers the Create with 201 and no uePolicy
    When the UE registers
    Then the UE receives no DL NAS TRANSPORT
    When the PCF sends a UPDP transfer
    Then the UE receives exactly one DL NAS TRANSPORT with payload container type 0x05

  Scenario: push-policies with a PCF in push mode answers 204 without sending NAS itself
    Given the mock PCF answers the Create with 201 and no uePolicy
    When the operator posts push-policies for the UE
    Then the answer is 204
    And the UE receives no DL NAS TRANSPORT

  # --- Regression (§7) ---

  Scenario Outline: An SM-class transfer is unchanged for a <cm> UE
    Given the UE is <cm> with an inactive PDU session
    When the SMF sends an N1N2MessageTransfer of class SM
    Then the answer and the signalling are those of the existing SM transfer for <cm>
    And the PCF receives no failure notification

    Examples:
      | cm           |
      | CM-CONNECTED |
      | CM-IDLE      |
