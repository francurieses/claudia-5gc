Feature: Nbsf_Management_Register — PCF endpoint in the PcfBinding (TS 29.521 §4.2.2.2)
  As a consumer discovering the serving PCF through the BSF
  I want the PcfBinding to carry the port of the PCF SBI
  So that the PCF can be reached when it does not listen on the default port

  # pcfIpEndPoints entries follow TS 29.510 §6.1.6.2.5 (IpEndPoint, NOTE 2-5).
  # apiRoot and default port: TS 29.500 §6.1.

  Background:
    Given a PCF instance with default configuration
    And the PCF SBI FQDN is "pcf" and it listens on a free local port
    And a mock BSF is available for Nbsf_Management_Register

  Scenario: Wildcard SBI address yields a port-only IpEndPoint next to pcfFqdn
    Given the PCF runs with profile "rel19"
    And the PCF sbi.address is "0.0.0.0:8006"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding pcfIpEndPoints has exactly one entry with port 8006
    And the PcfBinding pcfIpEndPoints entry has no "ipv4Address" attribute
    And the PcfBinding does not contain "0.0.0.0"

  Scenario: Specific IPv4 SBI address is carried in the IpEndPoint with the port
    Given the PCF runs with profile "rel19"
    And the PCF sbi.address is "192.0.2.10:8006"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding pcfIpEndPoints has exactly one entry with port 8006
    And the PcfBinding pcfIpEndPoints entry has "ipv4Address" equal to "192.0.2.10"

  Scenario: SBI address without a port omits pcfIpEndPoints and keeps pcfFqdn
    Given the PCF runs with profile "rel19"
    And the PCF sbi.address is "0.0.0.0"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding has no "pcfIpEndPoints" attribute

  Scenario: Legacy rel17 profile sends a PcfBinding without pcfIpEndPoints
    Given the PCF runs with profile "rel17"
    And the PCF sbi.address is "0.0.0.0:8006"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding has no "pcfIpEndPoints" attribute

  Scenario: BSF register error does not fail the SM policy create
    Given the PCF runs with profile "rel19"
    And the PCF sbi.address is "0.0.0.0:8006"
    And the mock BSF answers 500 to Nbsf_Management_Register
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
