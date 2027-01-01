Feature: Nbsf_Management_Register — PCF recoveryTime and rejected bindings
  As a BSF holding bindings of a PCF that may restart
  I want each register to carry the PCF recoveryTime and pcfId
  So that a stale binding can be told apart from a current one

  # TS 29.521 §4.2.2.2, Table 5.6.2.2-1 (recoveryTime); TS 23.527 §6.4.2.
  # See docs/procedures/binding-support.md.

  Background:
    Given a PCF instance with default configuration
    And the PCF SBI FQDN is "pcf" and it listens on a free local port
    And the PCF nfInstanceId is "11111111-1111-4111-8111-111111111111"
    And a mock BSF is available for Nbsf_Management_Register

  Scenario: One PCF process sends the same recoveryTime on every register
    Given the PCF runs with profile "rel19"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding attribute "pcfId" equals "11111111-1111-4111-8111-111111111111"
    And the PcfBinding recoveryTime is an RFC 3339 date-time in UTC
    When the SMF creates an SM policy for "imsi-001010000000002" on dnn "internet" with ipv4Address "10.60.0.2"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding recoveryTime equals that of the previous PcfBinding

  Scenario: A restarted PCF with the same pcfId sends a strictly newer recoveryTime
    Given the PCF runs with profile "rel19"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding recoveryTime is an RFC 3339 date-time in UTC
    When the PCF restarts at least one second later with the same nfInstanceId
    And the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding attribute "pcfId" equals "11111111-1111-4111-8111-111111111111"
    And the PcfBinding recoveryTime is strictly newer than that of the previous PcfBinding

  Scenario: Legacy rel17 profile sends a PcfBinding without recoveryTime
    Given the PCF runs with profile "rel17"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PcfBinding has no "recoveryTime" attribute

  Scenario Outline: BSF rejects the register with 403 - <case>
    Given the PCF runs with profile "rel19"
    And the mock BSF rejects Nbsf_Management_Register with 403 EXISTING_BINDING_INFO_FOUND and bindingId "<bindingId>"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PCF logs the Nbsf_Management_Register outcome with result "REJECT" and cause "EXISTING_BINDING_INFO_FOUND"
    And no Nbsf_Management_Register log line has result "OK"
    When the SMF deletes that SM policy
    Then the delete response status is 204
    And the mock BSF receives no Nbsf_Management_Deregister request

    Examples:
      | case                            | bindingId     |
      | 403 body without a bindingId    |               |
      | 403 body carrying a bindingId   | binding-stale |

  Scenario: Accepted binding is deregistered when the SM policy is deleted
    Given the PCF runs with profile "rel19"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PCF logs the Nbsf_Management_Register outcome with result "OK"
    When the SMF deletes that SM policy
    Then the delete response status is 204
    And the mock BSF receives Nbsf_Management_Deregister for bindingId "binding-1"

  Scenario: BSF unavailable does not fail the SM policy create
    Given the PCF runs with profile "rel19"
    And the mock BSF answers 500 to Nbsf_Management_Register
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet" with ipv4Address "10.60.0.1"
    Then the create response status is 201
    And the mock BSF receives a PcfBinding with pcfFqdn "pcf"
    And the PCF logs the Nbsf_Management_Register outcome with result "FAILURE"
