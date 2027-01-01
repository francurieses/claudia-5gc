@AMF-039 @overload-control
Feature: Overload Control — NGAP OVERLOAD START / STOP and NAS congestion back-off (TS 38.413 §8.7.7, §8.7.8; TS 24.501 §5.3.9)
  As an AMF under signalling load
  I want to restrict traffic at the NG-RAN nodes and back off UEs with 5GMM cause #22 and T3346
  So that AUSF and UDM are protected until the load recovers

  # Design: docs/procedures/OverloadControl.md. Load = INITIAL UE MESSAGEs of all gNBs in the sliding window.
  # Time is a fake clock: it moves only in "N seconds pass", which runs the 1 s ticker once per second.
  # Each scenario starts at second 0. The Background config applies unless a scenario replaces it.

  Background:
    Given overload control is configured with start_threshold 10, stop_threshold 4, window_secs 10, stop_hold_secs 10, t3346_min_secs 900 and t3346_max_secs 1800
    And the Overload Action is "reject-rrc-cr-signalling" and the traffic load reduction percentage is 0
    And a gNB named "gnb-a" is NG_READY
    And a gNB named "gnb-b" is NG_READY

  # TS 23.501 §5.19.5; docs/procedures/OverloadControl.md §1 (default off), §9 T1
  Scenario: Default configuration with thresholds off sends no overload message and registration goes on to authentication
    Given overload control is left at its default configuration with start_threshold 0
    When gNB "gnb-a" delivers 200 INITIAL UE MESSAGEs within 1 second
    And UE "imsi-001010000000001" sends an initial REGISTRATION REQUEST with SUCI and RRC Establishment Cause "mo-Signalling" via gNB "gnb-a"
    And 30 seconds pass
    Then no OVERLOAD START or OVERLOAD STOP is sent to any gNB
    And UE "imsi-001010000000001" receives an AUTHENTICATION REQUEST
    And UE "imsi-001010000000001" receives no REGISTRATION REJECT

  # TS 38.413 §8.7.7.2, §9.2.6.14, §9.3.1.105; TS 23.501 §5.19.5.2
  Scenario: Reaching the start threshold sends exactly one OVERLOAD START with the spec IE list to each NG_READY gNB
    When gNB "gnb-a" delivers 9 INITIAL UE MESSAGEs within 1 second
    Then no OVERLOAD START or OVERLOAD STOP is sent to any gNB
    When gNB "gnb-a" delivers 1 INITIAL UE MESSAGEs within 1 second
    Then gNB "gnb-a" receives exactly 1 OVERLOAD START
    And gNB "gnb-b" receives exactly 1 OVERLOAD START
    And the OVERLOAD START is an initiatingMessage with procedure code 22, criticality "ignore" and SCTP PPID 60
    And the OVERLOAD START IE list is exactly:
      | id | criticality | value                                                          |
      | 2  | reject      | AMF Overload Response: Overload Action reject-rrc-cr-signalling |
    And the OVERLOAD START APER bytes are "00 16 40 08 00 00 01 00 02 00 01 10"
    When gNB "gnb-a" delivers 20 INITIAL UE MESSAGEs within 1 second
    Then gNB "gnb-a" receives exactly 1 OVERLOAD START
    And gNB "gnb-b" receives exactly 1 OVERLOAD START

  # TS 38.413 §8.7.1.1, §8.7.7.2; docs/procedures/OverloadControl.md D5, §9 T2
  Scenario: A gNB with an SCTP association but no NG Setup gets neither OVERLOAD START nor OVERLOAD STOP
    Given a gNB named "gnb-c" has an SCTP association without NG Setup
    When gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    And 25 seconds pass
    Then gNB "gnb-a" receives exactly 1 OVERLOAD STOP
    And gNB "gnb-c" receives no OVERLOAD START
    And gNB "gnb-c" receives no OVERLOAD STOP

  # TS 23.501 §5.19.5.2; docs/procedures/OverloadControl.md D4, §3
  Scenario: A count between the stop and start thresholds causes neither OVERLOAD STOP nor a second OVERLOAD START
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When 5 seconds pass
    And gNB "gnb-a" delivers 6 INITIAL UE MESSAGEs within 1 second
    And 8 seconds pass
    Then gNB "gnb-a" receives exactly 1 OVERLOAD START
    And gNB "gnb-a" receives no OVERLOAD STOP
    When gNB "gnb-a" delivers 4 INITIAL UE MESSAGEs within 1 second
    Then gNB "gnb-a" receives exactly 1 OVERLOAD START
    And gNB "gnb-a" receives no OVERLOAD STOP

  # docs/procedures/OverloadControl.md D4, §3 (RECOVERING to OVERLOADED resets the hold timer), §9 T4
  Scenario: A rebound above the stop threshold inside the hold time restarts the hold without any new message
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When 15 seconds pass
    And gNB "gnb-a" delivers 6 INITIAL UE MESSAGEs within 1 second
    And 9 seconds pass
    Then gNB "gnb-a" receives no OVERLOAD STOP
    When 9 seconds pass
    Then gNB "gnb-a" receives no OVERLOAD STOP
    And gNB "gnb-a" receives exactly 1 OVERLOAD START
    When 4 seconds pass
    Then gNB "gnb-a" receives exactly 1 OVERLOAD STOP

  # TS 38.413 §8.7.8.2, §9.2.6.15; TS 23.501 §5.19.5.2
  Scenario: OVERLOAD STOP is sent only after the full hold time and only to gNBs that got OVERLOAD START
    Given a gNB named "gnb-c" has an SCTP association without NG Setup
    And gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When 18 seconds pass
    Then no OVERLOAD STOP is sent to any gNB
    When 4 seconds pass
    Then gNB "gnb-a" receives exactly 1 OVERLOAD STOP
    And gNB "gnb-b" receives exactly 1 OVERLOAD STOP
    And gNB "gnb-c" receives no OVERLOAD STOP
    And the OVERLOAD STOP is an initiatingMessage with procedure code 23, criticality "reject" and SCTP PPID 60
    And the OVERLOAD STOP IE container is present and empty
    And the OVERLOAD STOP APER bytes are "00 17 00 03 00 00 00"

  # TS 38.413 §9.2.6.14, §9.3.1.106 (Traffic Load Reduction Indication)
  Scenario: A configured traffic load reduction percentage is sent after the AMF Overload Response
    Given the traffic load reduction percentage is 50
    When gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    Then gNB "gnb-a" receives exactly 1 OVERLOAD START
    And the OVERLOAD START IE list is exactly:
      | id | criticality | value                                                          |
      | 2  | reject      | AMF Overload Response: Overload Action reject-rrc-cr-signalling |
      | 9  | ignore      | AMF Traffic Load Reduction Indication: 50                      |
    And the OVERLOAD START APER bytes are "00 16 40 0D 00 00 02 00 02 00 01 10 00 09 40 01 62"

  # TS 38.413 §8.7.1.1, §8.7.7.2; docs/procedures/OverloadControl.md §2.2
  Scenario: A gNB completing NG Setup during overload gets OVERLOAD START after the NG SETUP RESPONSE
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When a gNB named "gnb-c" completes NG Setup
    Then gNB "gnb-c" receives an NG SETUP RESPONSE followed by exactly 1 OVERLOAD START
    And gNB "gnb-a" receives exactly 1 OVERLOAD START

  # TS 38.413 §8.7.1.1 (NG Setup clears the AMF overload state at the NG-RAN node)
  Scenario: A repeated NG Setup during overload is followed by a new OVERLOAD START after the NG SETUP RESPONSE
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    And gNB "gnb-a" receives exactly 1 OVERLOAD START
    When gNB "gnb-a" sends NG SETUP REQUEST again on the same association
    Then the messages sent to gNB "gnb-a" since that NG SETUP REQUEST are NG SETUP RESPONSE then OVERLOAD START
    And gNB "gnb-b" receives exactly 1 OVERLOAD START

  # TS 24.501 §5.3.9, §5.5.1.2.5, §8.2.9.2; TS 38.413 §8.3.3
  Scenario Outline: SUCI initial registration during overload is rejected plain with 5GMM cause 22 and T3346
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When UE "imsi-001010000000001" sends an initial REGISTRATION REQUEST with SUCI and RRC Establishment Cause "<cause>" via gNB "gnb-a"
    Then UE "imsi-001010000000001" receives a plain REGISTRATION REJECT with 5GMM cause 22
    And the REGISTRATION REJECT carries T3346 (IEI 0x5F) between 900 and 1800 seconds in a whole number of minutes
    And the AUSF and the UDM receive no request
    And the AMF sends UE CONTEXT RELEASE COMMAND with Cause nas "normal-release" for that UE
    And after UE CONTEXT RELEASE COMPLETE the AMF holds no UE context for that registration

    Examples:
      | cause            |
      | mo-Signalling    |
      | mo-ExceptionData |
      | notAvailable     |

  # TS 24.501 §5.3.9, §5.5.1.2.5 (error path: AUSF unreachable must not change the congestion reject)
  Scenario: With the AUSF unreachable a registration during overload still gets the overload back-off without an AUSF call
    Given the AUSF is unreachable
    And gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When UE "imsi-001010000000001" sends an initial REGISTRATION REQUEST with SUCI and RRC Establishment Cause "mo-Signalling" via gNB "gnb-a"
    Then UE "imsi-001010000000001" receives a plain REGISTRATION REJECT with 5GMM cause 22
    And the REGISTRATION REJECT carries T3346 (IEI 0x5F) between 900 and 1800 seconds in a whole number of minutes
    And no connection to the AUSF is attempted

  # TS 24.501 §5.5.1.3.5, §5.3.7; TS 23.501 §5.19.7.2
  Scenario: An integrity verified periodic registration update is rejected protected and the UE context is kept
    Given UE "imsi-001010000000001" is 5GMM-REGISTERED and CM-IDLE with an active NAS security context
    And gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When UE "imsi-001010000000001" sends an integrity protected periodic REGISTRATION REQUEST with RRC Establishment Cause "mo-Signalling" via gNB "gnb-a"
    Then UE "imsi-001010000000001" receives an integrity protected and ciphered REGISTRATION REJECT with 5GMM cause 22
    And the REGISTRATION REJECT carries T3346 (IEI 0x5F) between 900 and 1800 seconds in a whole number of minutes
    And the AUSF and the UDM receive no request
    And the AMF sends UE CONTEXT RELEASE COMMAND with Cause nas "normal-release" for that UE
    And after UE CONTEXT RELEASE COMPLETE the UE "imsi-001010000000001" is CM-IDLE, RM-REGISTERED and keeps its NAS security context

  # TS 24.501 §5.3.9 a), c), e), f); TS 23.501 §5.19.7.2
  Scenario Outline: A registration with an exempt RRC Establishment Cause is processed during overload
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When UE "imsi-001010000000001" sends an initial REGISTRATION REQUEST with SUCI and RRC Establishment Cause "<cause>" via gNB "gnb-a"
    Then UE "imsi-001010000000001" receives an AUTHENTICATION REQUEST
    And UE "imsi-001010000000001" receives no REGISTRATION REJECT

    Examples:
      | cause              |
      | emergency          |
      | highPriorityAccess |
      | mps-PriorityAccess |
      | mcs-PriorityAccess |
      | mt-Access          |

  # TS 24.501 §5.3.9 a)
  Scenario: A registration of type emergency is not rejected with 5GMM cause 22 during overload
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When UE "imsi-001010000000001" sends an emergency REGISTRATION REQUEST with SUCI and RRC Establishment Cause "mo-Signalling" via gNB "gnb-a"
    Then the emergency REGISTRATION REQUEST reaches normal registration handling
    And UE "imsi-001010000000001" receives no REGISTRATION REJECT with 5GMM cause 22

  # TS 24.501 §5.3.9 d), e); TS 23.501 §5.19.7.2
  Scenario Outline: SERVICE REQUEST and DEREGISTRATION REQUEST are processed during overload
    Given UE "imsi-001010000000001" is 5GMM-REGISTERED and CM-IDLE with an active NAS security context
    And gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    When UE "imsi-001010000000001" sends an integrity protected <request> via gNB "gnb-a"
    Then UE "imsi-001010000000001" receives <answer>
    And UE "imsi-001010000000001" receives no reject with 5GMM cause 22

    Examples:
      | request                                | answer                 |
      | SERVICE REQUEST                        | a SERVICE ACCEPT       |
      | DEREGISTRATION REQUEST, not switch off | a DEREGISTRATION ACCEPT |

  # TS 38.413 §8.7.8.2; TS 24.501 §5.3.9
  Scenario: After OVERLOAD STOP the registration of a previously rejected UE is processed
    Given gNB "gnb-a" delivers 10 INITIAL UE MESSAGEs within 1 second
    And UE "imsi-001010000000001" sends an initial REGISTRATION REQUEST with SUCI and RRC Establishment Cause "mo-Signalling" via gNB "gnb-a"
    And UE "imsi-001010000000001" receives a plain REGISTRATION REJECT with 5GMM cause 22
    When 25 seconds pass
    Then gNB "gnb-a" receives exactly 1 OVERLOAD STOP
    When UE "imsi-001010000000001" sends an initial REGISTRATION REQUEST with SUCI and RRC Establishment Cause "mo-Signalling" via gNB "gnb-a"
    Then UE "imsi-001010000000001" receives an AUTHENTICATION REQUEST
