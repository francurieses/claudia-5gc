# URSP traffic descriptor encoding, PCF side (TS 24.526 §5.2, Table 5.2.1; TS 23.003 §9.1;
# TS 23.502 §4.2.4.3; TS 29.525 §4.2.2)
#
# DNN component = type 0x88 | length (1 octet) | DNN as APN labels, one component per DNN,
# placed after the port ranges (0x51) and before the connection capabilities (0x90).
# A rule that cannot be encoded as configured is left out, never widened to match-all.
#
# In-process (test-functional), same harness and defaults as ursp.feature. A quoted traffic
# descriptor '{...}' uses the keys of the PCF config "traffic_descriptor". Expected hex strings
# are the whole traffic descriptor field of one URSP rule.

@ue-policy
Feature: PCF encodes the URSP traffic descriptor as configured
  As a PCF
  I want every traffic descriptor component encoded or its rule left out
  So that the UE never applies a URSP rule to more traffic than intended

  Background:
    Given a PCF instance with short UE policy delivery timers
    And a mock NRF that returns the mock AMF profile for its NF instance ID
    And the NRF profile list also holds another AMF instance listed first
    And a URSP default rule is configured for DNN "internet" with precedence 255

  Scenario Outline: A DNN-only traffic descriptor is pushed as a DNN component and not as match-all (<profile>)
    Given the PCF runs with profile "<profile>"
    When the AMF creates a UE policy association with all push attributes
    Then the PCF responds with status 201
    And the pushed UE policy holds URSP rules with precedence "255" in this order
    And the pushed URSP rule of precedence 255 has traffic descriptor "880908696e7465726e6574"

    Examples:
      | profile |
      | rel17   |
      | rel19   |

  Scenario: A legacy AMF gets the DNN component in the 201 uePolicy
    When the AMF creates a UE policy association without "notificationUri"
    Then the PCF responds with status 201
    And the 201 uePolicy holds URSP rules with precedence "255" in this order
    And the 201 uePolicy URSP rule of precedence 255 has traffic descriptor "880908696e7465726e6574"

  Scenario Outline: DNN components are encoded one per DNN and in position among other components (<case>)
    Given the configured URSP rules also hold precedence 10 with traffic descriptor '<descriptor>'
    When the AMF creates a UE policy association with all push attributes
    Then the pushed UE policy holds URSP rules with precedence "10,255" in this order
    And the pushed URSP rule of precedence 10 has traffic descriptor "<hex>"

    Examples:
      | case                  | descriptor                                                                                                     | hex                                                  |
      | two DNNs              | {dnns: [internet, ims]}                                                                                        | 880908696e7465726e6574880403696d73                   |
      | between port and caps | {dnns: [internet], protocol_ids: [17], port_ranges: [{low: 5000, high: 5100}], conn_capabilities: [1]}         | 301151138813ec880908696e7465726e6574900101           |

  Scenario: A configured port range is encoded as a remote port range component
    Given the configured URSP rules also hold precedence 10 with traffic descriptor '{port_ranges: [{low: 8000, high: 8080}]}'
    When the AMF creates a UE policy association with all push attributes
    Then the pushed UE policy holds URSP rules with precedence "10,255" in this order
    And the pushed URSP rule of precedence 10 has traffic descriptor "511f401f90"

  Scenario: An explicit match-all traffic descriptor is still encoded as match-all
    Given the configured URSP rules also hold precedence 200 with traffic descriptor '{match_all: true}'
    When the AMF creates a UE policy association with all push attributes
    Then the pushed UE policy holds URSP rules with precedence "200,255" in this order
    And the pushed URSP rule of precedence 200 has traffic descriptor "01"

  Scenario Outline: A rule with <defect> is rejected and the other rules are delivered in order
    Given the configured URSP rules also hold precedence 10 with traffic descriptor '<descriptor>'
    And the configured URSP rules also hold precedence 20 with traffic descriptor '{dnns: [ims]}'
    When the AMF creates a UE policy association with all push attributes
    Then the PCF responds with status 201
    And the pushed UE policy holds URSP rules with precedence "20,255" in this order
    And the pushed URSP rule of precedence 20 has traffic descriptor "880403696d73"
    And the PCF logs a WARN with result "REJECT" and a reason for the URSP rule of precedence 10

    Examples:
      | defect                              | descriptor                                  |
      | no traffic descriptor component     | {}                                          |
      | match-all and another component     | {match_all: true, dnns: [internet]}         |
      | an empty DNN                        | {dnns: [""]}                                |
      | a DNN with an empty label           | {dnns: [internet..mnc001]}                  |
      | an empty FQDN next to a valid DNN   | {dnns: [internet], fqdns: [""]}             |
      | an invalid IPv4 address             | {ipv4_addrs: [10.0.0.300]}                  |
      | an invalid IPv4 prefix length       | {ipv4_addrs: [10.0.0.0/33]}                 |
      | a port range with low above high    | {port_ranges: [{low: 9000, high: 8000}]}    |

  Scenario Outline: A UDR override with only rejected rules gives no UE policy and no fall-back (<amf>)
    Given the mock UDR holds a URSP override for the SUPI whose only rule has precedence 10 and traffic descriptor '{match_all: true, dnns: [ims]}'
    When <create>
    Then the PCF responds with status 201
    And the 201 body has no "uePolicy"
    And the mock AMF receives no N1N2MessageSubscribe and no N1N2MessageTransfer for 2 times T3501
    And the PCF logs a WARN with result "REJECT" and a reason for the URSP rule of precedence 10

    Examples:
      | amf        | create                                                              |
      | push mode  | the AMF creates a UE policy association with all push attributes    |
      | legacy AMF | the AMF creates a UE policy association without "notificationUri"   |
