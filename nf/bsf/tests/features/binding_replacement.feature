Feature: Nbsf_Management_Register — replacing a stale PCF binding after a PCF restart
  As a restarted PCF registering a binding for a UE IP that is still bound
  I want the BSF to replace my stale binding
  So that consumers discover the current PCF endpoint

  # recoveryTime: TS 29.521 §4.2.2.2, Table 5.6.2.2-1; TS 23.527 §6.4.2.
  # Replacement itself is a project design decision (TS 29.521 does not define it),
  # see docs/procedures/binding-support.md. Collision key: (ipv4Addr, ipDomain).
  # In the register step an empty pcfId or recoveryTime means the attribute is omitted.

  Background:
    Given a clean BSF instance is running
    And the NRF is available and accepts NF registrations
    And the BSF has registered with nfType "BSF" in the NRF

  Scenario: Same PCF with a newer recoveryTime replaces its binding under a new bindingId
    Given the BSF runs with profile "rel19"
    When the PCF registers a binding for ipv4Addr "10.60.0.20" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:00:00Z" and SBI port 8006
    Then the BSF responds with status 201 Created
    And the binding ID for ipv4Addr "10.60.0.20" has been stored
    When the PCF registers a binding for ipv4Addr "10.60.0.20" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:05:00Z" and SBI port 9006
    Then the BSF responds with status 201 Created
    And the response Location header contains "/nbsf-management/v1/pcfBindings/"
    And the response Location header carries a bindingId different from the stored one
    When the consumer sends a Discovery request with query ipv4Addr "10.60.0.20"
    Then the BSF responds with status 200 OK
    And the discovered PcfBinding has pcfId "11111111-1111-4111-8111-111111111111", recoveryTime "2026-12-26T10:05:00Z" and SBI port 9006
    When the PCF sends a Deregister request for the stored binding ID
    Then the BSF responds with status 404
    When the consumer sends a Discovery request with query ipv4Addr "10.60.0.20"
    Then the BSF responds with status 200 OK
    And the discovered PcfBinding has pcfId "11111111-1111-4111-8111-111111111111", recoveryTime "2026-12-26T10:05:00Z" and SBI port 9006

  Scenario: Binding stored without recoveryTime by a legacy PCF is replaced after the PCF upgrade
    Given the BSF runs with profile "rel19"
    When the PCF registers a binding for ipv4Addr "10.60.0.21" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "" and SBI port 8006
    Then the BSF responds with status 201 Created
    And the binding ID for ipv4Addr "10.60.0.21" has been stored
    When the PCF registers a binding for ipv4Addr "10.60.0.21" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:05:00Z" and SBI port 9006
    Then the BSF responds with status 201 Created
    And the response Location header carries a bindingId different from the stored one
    When the consumer sends a Discovery request with query ipv4Addr "10.60.0.21"
    Then the BSF responds with status 200 OK
    And the discovered PcfBinding has pcfId "11111111-1111-4111-8111-111111111111", recoveryTime "2026-12-26T10:05:00Z" and SBI port 9006
    When the PCF sends a Deregister request for the stored binding ID
    Then the BSF responds with status 404

  Scenario Outline: Register on a bound UE IP is rejected and the binding is unchanged - <case>
    Given the BSF runs with profile "<profile>"
    When the PCF registers a binding for ipv4Addr "10.60.0.22" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:00:00Z" and SBI port 8006
    Then the BSF responds with status 201 Created
    And the binding ID for ipv4Addr "10.60.0.22" has been stored
    When the PCF registers a binding for ipv4Addr "10.60.0.22" with pcfId "<pcfId>" recoveryTime "<recoveryTime>" and SBI port 9006
    Then the BSF responds with status 403
    And the cause is "EXISTING_BINDING_INFO_FOUND"
    When the consumer sends a Discovery request with query ipv4Addr "10.60.0.22"
    Then the BSF responds with status 200 OK
    And the discovered PcfBinding has pcfId "11111111-1111-4111-8111-111111111111", recoveryTime "2026-12-26T10:00:00Z" and SBI port 8006
    When the PCF sends a Deregister request for the stored binding ID
    Then the BSF responds with status 204 No Content

    Examples:
      | case                          | profile | pcfId                                | recoveryTime         |
      | different pcfId, newer time   | rel19   | 22222222-2222-4222-8222-222222222222 | 2026-12-26T10:05:00Z |
      | equal recoveryTime            | rel19   | 11111111-1111-4111-8111-111111111111 | 2026-12-26T10:00:00Z |
      | older recoveryTime            | rel19   | 11111111-1111-4111-8111-111111111111 | 2026-12-26T09:55:00Z |
      | missing recoveryTime          | rel19   | 11111111-1111-4111-8111-111111111111 |                      |
      | malformed recoveryTime        | rel19   | 11111111-1111-4111-8111-111111111111 | not-a-date-time      |
      | request without pcfId         | rel19   |                                      | 2026-12-26T10:05:00Z |
      | legacy rel17 BSF, newer time  | rel17   | 11111111-1111-4111-8111-111111111111 | 2026-12-26T10:05:00Z |

  Scenario: Replacement touches only the colliding binding of the restarted PCF
    Given the BSF runs with profile "rel19"
    When the PCF registers a binding for ipv4Addr "10.60.0.23" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:00:00Z" and SBI port 8006
    Then the BSF responds with status 201 Created
    When the PCF registers a binding for ipv4Addr "10.60.0.24" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:00:00Z" and SBI port 8006
    Then the BSF responds with status 201 Created
    And the binding ID for ipv4Addr "10.60.0.24" has been stored
    When the PCF registers a binding for ipv4Addr "10.60.0.23" with pcfId "11111111-1111-4111-8111-111111111111" recoveryTime "2026-12-26T10:05:00Z" and SBI port 9006
    Then the BSF responds with status 201 Created
    When the consumer sends a Discovery request with query ipv4Addr "10.60.0.24"
    Then the BSF responds with status 200 OK
    And the discovered PcfBinding has pcfId "11111111-1111-4111-8111-111111111111", recoveryTime "2026-12-26T10:00:00Z" and SBI port 8006
    When the PCF sends a Deregister request for the stored binding ID
    Then the BSF responds with status 204 No Content
