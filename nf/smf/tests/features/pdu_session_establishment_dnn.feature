# PDU Session Establishment -- DNN authorization at the SMF (SMF-015)
# (TS 24.501 §6.4.1.4.1 5GSM cause #27 "missing or unknown DNN", §8.3.3 PDU SESSION ESTABLISHMENT REJECT;
#  TS 23.502 §4.3.2.2.1 steps 3-5; TS 29.503 §6.1.3.8.1 (sm-data, Wildcard DNN "*");
#  TS 29.502 §6.1.6.2.4 / Table 6.1.7.3-1 SmContextCreateError; TS 23.003 §9.1 DNN NI + OI)
#
# Scope: in-process SMF (non-roaming path, no hSmfUri) with httptest UDM and PCF mocks and a fake
# UPF PFCP peer on a loopback UDP socket. Observable outcomes: HTTP status of
# POST /nsmf-pdusession/v1/sm-contexts, SmContextCreateError cause, n1SmMsg bytes, IP pool
# allocation counters, number of PFCP Session Establishment Requests, UDM/PCF request counts.
# Doc: docs/procedures/PduSessionEstablishment.md.

Feature: PDU Session Establishment DNN authorization at the SMF
  As the SMF
  I want to reject PDU sessions whose DNN is not configured or not subscribed
  So that no IP address, SM policy or PFCP session is spent on an unauthorised DNN (TS 23.502 §4.3.2.2.1 step 4)

  Background:
    Given an SMF with IP pools for DNNs "internet" and "ims"
    And a fake UPF PFCP peer listening on a loopback UDP socket
    And a fake PCF recording SM policy create requests
    And a fake UDM serving sm-data for "imsi-001010000000001"
    And the UE requests S-NSSAI SST 1 SD "010203"

  Scenario: Subscribed and configured DNN "ims" is accepted with an IP from the ims pool
    Given the UDM sm-data for S-NSSAI SST 1 SD "010203" subscribes DNN "ims"
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 5 PTI 1 with DNN "ims"
    Then the SMF responds with HTTP status 201
    And the UE IPv4 address belongs to the "ims" pool
    And the "ims" pool has 1 allocated address
    And the fake UPF received 1 PFCP Session Establishment Request
    And the fake PCF received 1 SM policy create request
    And the UDM received a sm-data request with query parameter "dnn=ims"

  Scenario: DNN not configured on the SMF is rejected with DNN_NOT_SUPPORTED and 5GSM cause 27
    Given the UDM sm-data for S-NSSAI SST 1 SD "010203" subscribes DNN "internet"
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 5 PTI 7 with DNN "unknown.example"
    Then the SMF responds with HTTP status 403
    And the SmContextCreateError cause is "DNN_NOT_SUPPORTED"
    And the n1SmMsg is the PDU SESSION ESTABLISHMENT REJECT bytes "2E 05 07 C3 1B"
    And the UDM received 0 sm-data requests
    And the fake PCF received 0 SM policy create requests
    And the fake UPF received 0 PFCP Session Establishment Requests
    And every IP pool has 0 allocated addresses

  Scenario: Configured DNN absent from sm-data for the slice is rejected with DNN_DENIED and 5GSM cause 27
    Given the UDM sm-data for S-NSSAI SST 1 SD "010203" subscribes DNN "internet" only
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 6 PTI 3 with DNN "ims"
    Then the SMF responds with HTTP status 403
    And the SmContextCreateError cause is "DNN_DENIED"
    And the n1SmMsg is the PDU SESSION ESTABLISHMENT REJECT bytes "2E 06 03 C3 1B"
    And the fake PCF received 0 SM policy create requests
    And the fake UPF received 0 PFCP Session Establishment Requests
    And every IP pool has 0 allocated addresses

  Scenario: UDM answers 404 for the DNN and the slice holds no matching entry is rejected with DNN_DENIED
    Given the UDM answers 404 Not Found to every sm-data request
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 6 PTI 4 with DNN "ims"
    Then the SMF responds with HTTP status 403
    And the SmContextCreateError cause is "DNN_DENIED"
    And the n1SmMsg is the PDU SESSION ESTABLISHMENT REJECT bytes "2E 06 04 C3 1B"
    And the fake UPF received 0 PFCP Session Establishment Requests
    And every IP pool has 0 allocated addresses

  Scenario: Wildcard DNN "*" subscription accepts a configured DNN not listed explicitly
    Given the UDM sm-data for S-NSSAI SST 1 SD "010203" subscribes only the Wildcard DNN "*"
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 5 PTI 1 with DNN "ims"
    Then the SMF responds with HTTP status 201
    And the UE IPv4 address belongs to the "ims" pool
    And the fake UPF received 1 PFCP Session Establishment Request
    And the fake PCF received 1 SM policy create request

  Scenario: Wildcard DNN "*" subscription does not accept a DNN not configured on the SMF
    Given the UDM sm-data for S-NSSAI SST 1 SD "010203" subscribes only the Wildcard DNN "*"
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 5 PTI 9 with DNN "unknown.example"
    Then the SMF responds with HTTP status 403
    And the SmContextCreateError cause is "DNN_NOT_SUPPORTED"
    And the n1SmMsg is the PDU SESSION ESTABLISHMENT REJECT bytes "2E 05 09 C3 1B"
    And the fake UPF received 0 PFCP Session Establishment Requests
    And every IP pool has 0 allocated addresses

  Scenario: UDM unavailable during DNN authorization fails open with the operator default QoS
    Given the UDM answers 500 Internal Server Error to every sm-data request
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 5 PTI 1 with DNN "internet"
    Then the SMF responds with HTTP status 201
    And the UE IPv4 address belongs to the "internet" pool
    And the session QoS is the operator default 5QI and Session-AMBR
    And the fake UPF received 1 PFCP Session Establishment Request
    And the SMF logs a WARN for the sm-data lookup failure

  Scenario Outline: DNN case and Operator Identifier are ignored when matching the configured internet pool
    Given the UDM sm-data for S-NSSAI SST 1 SD "010203" subscribes DNN "internet"
    When the AMF sends CreateSMContext for "imsi-001010000000001" PSI 5 PTI 1 with DNN "<dnn>"
    Then the SMF responds with HTTP status 201
    And the UE IPv4 address belongs to the "internet" pool
    And the fake UPF received 1 PFCP Session Establishment Request

    Examples:
      | dnn                           |
      | Internet                      |
      | INTERNET                      |
      | internet.mnc001.mcc001.gprs   |
      | Internet.mnc001.mcc001.gprs   |
