# Subscriber Data Update Notification to AMF: Nudm_SDM ModificationNotification, am-data [AMF-038]
# (TS 29.503 §5.2.2.5.2, §6.1.5.2; TS 23.502 §4.5.1, §4.2.4.2; TS 23.501 §5.15.5.2.2, §5.3.4.1.1;
#  TS 24.501 §5.4.4, §5.5.2.3; TS 38.413 §8.3.4, §9.2.2.7, §9.2.5.2; TS 29.502 §5.2.2.4;
#  TS 29.571 §5.2.4.8-9)
# Design contract: docs/procedures/SdmModificationNotification.md §1.1, §5, §6, §7.1, §7.3, §8.
#
# Runners: every scenario tagged @sdm-notify runs from nf/amf/tests/features (in-process callback
# route, mock UDM/SMF/gNB/UE). @sdm-notify-get drives the real Nudm_SDM_Get client of package main
# (status check of the answer), so it runs from nf/amf/cmd/amf. The catch-all TestFeatures in this
# directory must exclude both tags, and dedicated runners must select them.
#
# Unless a scenario says otherwise, the AMF runs release profile "rel19", UE "imsi-001010000000001"
# is 5GMM-REGISTERED and CM-CONNECTED, its stored am-data has subscribedUeAmbr uplink "1 Gbps"
# downlink "2 Gbps" and default S-NSSAIs 01-000001 and 01-000002 (SST-SD), both in the Allowed NSSAI,
# and the gNB already holds the UE-AMBR.

@AMF-038 @sdm-notification
Feature: AMF applies am-data changes notified by the UDM
  As the AMF
  I want to re-fetch am-data when the UDM notifies a change
  So that the UE context, the UE, the NG-RAN and the SMF follow the subscription

  # --- UE-AMBR (TS 23.502 §4.5.1; TS 38.413 §8.3.4) ---

  @sdm-notify
  Scenario: A UE-AMBR change in CM-CONNECTED sends UE CONTEXT MODIFICATION REQUEST
    Given the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM notifies a REPLACE of "/subscribedUeAmbr" for the current SDM subscription
    Then the SDM callback answer is 204 with an empty body
    And the AMF sends one Nudm_SDM_Get for am-data of "imsi-001010000000001"
    And the gNB receives one UE CONTEXT MODIFICATION REQUEST with procedure code 40
    And that request has exactly the IEs AMF UE NGAP ID, RAN UE NGAP ID and UE Aggregate Maximum Bit Rate in this order
    And the UE Aggregate Maximum Bit Rate is uplink 500000000 bit/s and downlink 800000000 bit/s
    When the gNB answers UE CONTEXT MODIFICATION RESPONSE
    Then the UE context holds UE-AMBR uplink "500 Mbps" downlink "800 Mbps" and marks it sent to the RAN
    And the UE receives no NAS message
    And the AMF counts 1 "UEContextModification" procedure with result "OK"
    And the AMF counts 1 "SdmModificationNotification" procedure with result "OK"

  @sdm-notify
  Scenario Outline: A failed UE context modification keeps the subscribed UE-AMBR for the next setup
    Given the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM notifies a REPLACE of "/subscribedUeAmbr" for the current SDM subscription
    And the gNB <outcome> to the UE CONTEXT MODIFICATION REQUEST
    Then the UE context holds UE-AMBR uplink "500 Mbps" downlink "800 Mbps" and marks it not sent to the RAN
    And the AMF sends no second UE CONTEXT MODIFICATION REQUEST
    When the next PDU session resource setup is performed for the UE
    Then the PDU SESSION RESOURCE SETUP REQUEST carries UE-AMBR uplink 500000000 bit/s and downlink 800000000 bit/s

    Examples:
      | outcome                                   |
      | answers UE CONTEXT MODIFICATION FAILURE   |
      | does not answer before the supervision timer |

  @sdm-notify
  Scenario: A UE-AMBR change in CM-IDLE is stored without paging and sent in the next Initial Context Setup
    Given the SDM-notified UE is CM-IDLE
    And the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM notifies a REPLACE of "/subscribedUeAmbr" for the current SDM subscription
    Then the SDM callback answer is 204 with an empty body
    And no PAGING and no UE CONTEXT MODIFICATION REQUEST is sent
    When the UE sends a SERVICE REQUEST that re-activates a PDU session
    Then the INITIAL CONTEXT SETUP REQUEST carries UE-AMBR uplink 500000000 bit/s and downlink 800000000 bit/s

  # --- NSSAI (TS 23.501 §5.15.5.2.2; TS 23.502 §4.2.4.2; TS 24.501 §5.4.4) ---

  @sdm-notify
  Scenario: Case a - an added subscribed slice updates the Configured NSSAI only
    Given the UDM now returns default S-NSSAIs "01-000001, 01-000002, 01-000003"
    When the UDM notifies an ADD on "/nssai/defaultSingleNssais" for the current SDM subscription
    Then the UE receives a CONFIGURATION UPDATE COMMAND with security header type 2
    And the command has Configuration update indication octet "D1" and Network slicing indication octet "91"
    And the command has Allowed NSSAI "01-000001, 01-000002" and Configured NSSAI "01-000001, 01-000002, 01-000003"
    And the DOWNLINK NAS TRANSPORT carries the Allowed NSSAI IE "01-000001, 01-000002"
    And T3555 is running
    When the UE sends CONFIGURATION UPDATE COMPLETE
    Then T3555 is stopped
    And no PDU session is released and no UE CONTEXT RELEASE COMMAND is sent

  @sdm-notify
  Scenario: Case b - a removed slice reduces the Allowed NSSAI and its session is released only after COMPLETE
    Given the UE has PDU session 1 on slice 01-000001 and PDU session 2 on slice 01-000002
    And the UDM now returns default S-NSSAIs "01-000001"
    When the UDM notifies a REMOVE on "/nssai/defaultSingleNssais/1" for the current SDM subscription
    Then the command has Configuration update indication octet "D1" and Network slicing indication octet "91"
    And the command has Allowed NSSAI "01-000001" and Configured NSSAI "01-000001"
    And the command has no Rejected NSSAI IE
    And the DOWNLINK NAS TRANSPORT carries the Allowed NSSAI IE "01-000001"
    And no PDU SESSION RESOURCE RELEASE COMMAND and no SM context release has been sent yet
    When the UE sends CONFIGURATION UPDATE COMPLETE
    Then the UE receives PDU SESSION RELEASE COMMAND for PDU session 2 with 5GSM cause 36
    When the UE sends PDU SESSION RELEASE COMPLETE for PDU session 2
    Then the SMF receives one SM context release for PDU session 2 with cause "REL_DUE_TO_SLICE_NOT_AVAILABLE"
    And PDU session 1 is kept
    And the NAS signalling connection is kept and no registration is requested

  @sdm-notify
  Scenario: Case c - no allowed slice left requests registration and releases the AN connection
    Given the UE has PDU session 1 on slice 01-000001
    And the UDM now returns default S-NSSAIs "01-000003"
    When the UDM notifies a REPLACE of "/nssai" for the current SDM subscription
    Then the command has Configuration update indication octet "D3" and Network slicing indication octet "91"
    And the command has Configured NSSAI "01-000003" and no Allowed NSSAI IE
    And the DOWNLINK NAS TRANSPORT has no Allowed NSSAI IE
    And the UE context Allowed NSSAI is empty
    And a PDU SESSION ESTABLISHMENT REQUEST from the UE is rejected
    And no SM context release has been sent yet
    When the UE sends CONFIGURATION UPDATE COMPLETE
    Then the gNB receives UE CONTEXT RELEASE COMMAND with cause nas "normal-release"
    When the gNB sends UE CONTEXT RELEASE COMPLETE
    Then the SMF receives one SM context release for PDU session 1 with cause "REL_DUE_TO_SLICE_NOT_AVAILABLE"

  @sdm-notify
  Scenario: Case d - a subscription without any S-NSSAI de-registers the UE with 5GMM cause 62
    Given the UDM now returns am-data without the "nssai" attribute in a valid 200 answer
    When the UDM notifies a REMOVE on "/nssai" for the current SDM subscription
    Then the UE receives DEREGISTRATION REQUEST for 3GPP access with 5GMM cause 62 and "re-registration not required"
    And the Rejected NSSAI lists "01-000001, 01-000002" with cause "not available in the current PLMN or SNPN"
    And the UE receives no CONFIGURATION UPDATE COMMAND

  @sdm-notify
  Scenario: T3555 retransmits four times and aborts on the fifth expiry, still releasing sessions on removed slices
    Given T3555 is configured as 100 ms
    And the UE has PDU session 2 on slice 01-000002
    And the UDM now returns default S-NSSAIs "01-000001"
    When the UDM notifies a REPLACE of "/nssai" for the current SDM subscription
    And the UE never sends CONFIGURATION UPDATE COMPLETE
    Then the UE receives the CONFIGURATION UPDATE COMMAND 5 times with strictly increasing downlink NAS COUNT
    And no sixth CONFIGURATION UPDATE COMMAND is sent after the fifth expiry
    And the SMF receives one SM context release for PDU session 2 with cause "REL_DUE_TO_SLICE_NOT_AVAILABLE"
    And the UE context still has the configuration update pending
    And the AMF counts 1 "UEConfigurationUpdate" procedure with result "FAILURE"

  @sdm-notify
  Scenario: An NSSAI change in CM-IDLE is delivered after the Service Accept
    Given the SDM-notified UE is CM-IDLE
    And the UE has PDU session 2 on slice 01-000002
    And the UDM now returns default S-NSSAIs "01-000001"
    When the UDM notifies a REPLACE of "/nssai" for the current SDM subscription
    Then no PAGING is sent and no SM context release is sent
    And the UE context Allowed NSSAI is "01-000001"
    When the UE sends a SERVICE REQUEST with uplink data status for PDU session 2
    Then the user plane of PDU session 2 is not re-activated
    And the SERVICE ACCEPT is sent before the CONFIGURATION UPDATE COMMAND
    And the command has Allowed NSSAI "01-000001" and Configuration update indication octet "D1"
    When the UE sends CONFIGURATION UPDATE COMPLETE
    Then PDU session 2 is released with cause "REL_DUE_TO_SLICE_NOT_AVAILABLE" at the SMF

  @sdm-notify
  Scenario: An NSSAI change in CM-IDLE is carried in the Registration Accept of a mobility registration
    Given the SDM-notified UE is CM-IDLE
    And the UDM now returns default S-NSSAIs "01-000001"
    When the UDM notifies a REPLACE of "/nssai" for the current SDM subscription
    And the UE sends a mobility registration updating REGISTRATION REQUEST
    Then the REGISTRATION ACCEPT has Allowed NSSAI "01-000001", Configured NSSAI "01-000001" and Network slicing indication octet "91"
    And the configuration update stays pending until REGISTRATION COMPLETE
    When the UE sends REGISTRATION COMPLETE
    Then the configuration update is no longer pending
    And no separate CONFIGURATION UPDATE COMMAND is sent

  # --- RAT and core network type restriction (TS 23.501 §5.3.4.1.1; TS 24.501 §5.5.2.3, Annex A.2) ---

  @sdm-notify
  Scenario Outline: An NR restriction de-registers a connected UE with 5GMM cause 15
    Given the UDM now returns am-data with <restriction>
    When the UDM notifies a REPLACE of "" for the current SDM subscription
    Then the UE receives DEREGISTRATION REQUEST for 3GPP access with 5GMM cause 15 and "re-registration not required"
    And the UDM receives Nudm_UECM_Deregistration for the AMF registration
    And no UE CONTEXT MODIFICATION REQUEST is sent

    Examples:
      | restriction                        |
      | ratRestrictions ["NR"]             |
      | primaryRatRestrictions ["NR"]      |
      | allowedRATs ["EUTRA"]              |

  @sdm-notify
  Scenario: An NR restriction in CM-IDLE de-registers implicitly
    Given the SDM-notified UE is CM-IDLE
    And the UDM now returns am-data with ratRestrictions ["NR"]
    When the UDM notifies an ADD on "/ratRestrictions" for the current SDM subscription
    Then no PAGING and no DEREGISTRATION REQUEST is sent
    And the UE is 5GMM-DEREGISTERED in the AMF

  @sdm-notify
  Scenario: An initial registration with NR restricted is rejected with 5GMM cause 15
    Given the UDM returns am-data with ratRestrictions ["NR"] for "imsi-001010000000002"
    When UE "imsi-001010000000002" performs a non-emergency initial registration
    Then the UE receives REGISTRATION REJECT with 5GMM cause 15
    And the AMF rolls back its UDM registration

  @sdm-notify
  Scenario Outline: A restriction that does not cover NR causes no signalling
    Given the UDM now returns am-data with <restriction>
    When the UDM notifies a REPLACE of "" for the current SDM subscription
    Then the SDM callback answer is 204 with an empty body
    And the UE stays 5GMM-REGISTERED
    And the AMF sends no NGAP or NAS message and no SM context request
    And the UE context <stored>

    Examples:
      | restriction                             | stored                                          |
      | ratRestrictions ["EUTRA"]               | stores the RAT restriction "EUTRA"              |
      | coreNetworkTypeRestrictions ["5GC"]     | has no core network type restriction "5GC"      |
      | coreNetworkTypeRestrictions ["EPC"]     | stores the core network type restriction "EPC"  |

  # --- Change encodings (TS 29.571 §5.2.4.8-9; TS 29.503 §5.2.2.5.2 NOTE 1) ---

  @sdm-notify
  Scenario Outline: Every change operation and both body shapes lead to the same re-fetch and follow-up
    Given the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM notifies operation "<op>" in body shape "<shape>" for am-data
    Then the SDM callback answer is 204 with an empty body
    And the AMF sends one Nudm_SDM_Get for am-data of "imsi-001010000000001"
    And the gNB receives one UE CONTEXT MODIFICATION REQUEST with uplink 500000000 bit/s and downlink 800000000 bit/s

    Examples:
      | op      | shape           |
      | ADD     | notifyItems     |
      | REPLACE | notifyItems     |
      | REMOVE  | notifyItems     |
      | MOVE    | notifyItems     |
      | ADD     | resourceChanges |
      | REPLACE | resourceChanges |
      | REMOVE  | resourceChanges |
      | MOVE    | resourceChanges |

  @sdm-notify
  Scenario: A duplicate notification produces exactly one follow-up
    Given the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM notifies a REPLACE of "/subscribedUeAmbr" for the current SDM subscription
    And the gNB answers UE CONTEXT MODIFICATION RESPONSE
    And the UDM sends the identical notification again
    Then both SDM callback answers are 204
    And the gNB has received exactly 1 UE CONTEXT MODIFICATION REQUEST
    And the UE receives no NAS message

  @sdm-notify
  Scenario: Ten notifications for a busy UE are coalesced
    Given the serial queue of the UE is busy
    And the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM sends 10 am-data notifications before the queue is released
    And the queue is released
    Then all 10 SDM callback answers are 204
    And the AMF sends exactly 1 Nudm_SDM_Get and exactly 1 UE CONTEXT MODIFICATION REQUEST

  # --- Error paths: UDM unavailable on the re-fetch (TS 29.503 §5.2.2.2) ---

  @sdm-notify-get
  Scenario Outline: A failed Nudm_SDM_Get leaves the stored subscription unchanged
    Given <roaming> UE whose UDM answers the am-data Get with <failure>
    When the UDM notifies a REPLACE of "/nssai" for the current SDM subscription
    Then the SDM callback answer is 204 with an empty body
    And the AMF makes 3 Nudm_SDM_Get attempts and then gives up
    And the stored am-data and Allowed NSSAI are unchanged
    And the AMF sends no NGAP or NAS message and no SM context request
    And the AMF counts 1 "SdmModificationNotification" procedure with result "FAILURE"

    Examples:
      | roaming       | failure                                |
      | a non-roaming | 404 with a JSON problem details body   |
      | a non-roaming | 500 with a JSON problem details body   |
      | a non-roaming | no answer before the client timeout    |
      | a roaming     | 500 with a JSON problem details body   |

  # --- Rejections (TS 29.503 Table 6.1.5.2-3; TS 29.500 §5.2.7.2) ---

  @sdm-notify
  Scenario Outline: A notification that matches no current subscription or UE is answered 404
    When the UDM sends an am-data notification with <target>
    Then the SDM callback answer is 404 "application/problem+json" with cause "CONTEXT_NOT_FOUND"
    And the AMF sends no Nudm_SDM_Get
    And the AMF counts 1 "SdmModificationNotification" procedure with result "REJECT"

    Examples:
      | target                                                        |
      | an unknown subscriptionId                                     |
      | the current subscriptionId and the SUPI "imsi-001010000000009" |
      | no subscriptionId and the unknown SUPI "imsi-001010000000009"  |

  @sdm-notify
  Scenario Outline: A malformed or incomplete notification is answered 400 and nothing is applied
    When the UDM POSTs the SDM notification with <defect>
    Then the SDM callback answer is 400 "application/problem+json" with cause "<cause>"
    And the AMF sends no Nudm_SDM_Get

    Examples:
      | defect                                          | cause                |
      | truncated JSON                                  | INVALID_MSG_FORMAT   |
      | neither "notifyItems" nor "resourceChanges"     | MANDATORY_IE_MISSING |
      | a notify item without "resourceId"              | MANDATORY_IE_MISSING |
      | a change without "op"                           | MANDATORY_IE_MISSING |
      | a change without "path"                         | MANDATORY_IE_MISSING |
      | a "MOVE" change without "from"                  | MANDATORY_IE_MISSING |
      | an "ADD" change without the "newValue" key      | MANDATORY_IE_MISSING |

  @sdm-notify
  Scenario: A notification for a resource other than am-data is ignored
    When the UDM notifies a REPLACE on the "sm-data" resource for the current SDM subscription
    Then the SDM callback answer is 204 with an empty body
    And the AMF sends no Nudm_SDM_Get
    And the AMF sends no NGAP or NAS message and no SM context request

  # --- Concurrency (design §7.3) ---

  @sdm-notify
  Scenario: A notification during a pending N2 handover is applied when the handover ends
    Given an N2 handover of the UE is pending
    And the UDM now returns subscribedUeAmbr uplink "500 Mbps" downlink "800 Mbps"
    When the UDM notifies a REPLACE of "/subscribedUeAmbr" for the current SDM subscription
    Then the SDM callback answer is 204 with an empty body
    And while the handover is pending the AMF sends no Nudm_SDM_Get and no UE CONTEXT MODIFICATION REQUEST
    When the N2 handover ends
    Then the gNB serving the UE receives one UE CONTEXT MODIFICATION REQUEST with uplink 500000000 bit/s and downlink 800000000 bit/s

  @sdm-notify
  Scenario: A deferred notification is dropped when the UE is removed
    Given an N2 handover of the UE is pending
    When the UDM notifies a REPLACE of "/subscribedUeAmbr" for the current SDM subscription
    And the UE is removed from the AMF before the handover ends
    Then the AMF sends no Nudm_SDM_Get, no NGAP or NAS message and no SM context request

  # --- Release profile gate (design §1) ---

  @sdm-notify
  Scenario: A rel17 AMF only answers 204
    Given the AMF runs release profile "rel17"
    And the UDM now returns default S-NSSAIs "01-000003" and ratRestrictions ["NR"]
    When the UDM notifies a REPLACE of "" in body shape "resourceChanges"
    Then the SDM callback answer is 204 with an empty body
    And the AMF sends no NGAP or NAS message
    And the AMF sends no request to the UDM or the SMF
    And the UE context is unchanged
