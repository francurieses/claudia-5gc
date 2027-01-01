Feature: NG Setup — served Tracking Area enforcement and unserved-TAI registration reject (AMF-046)
  As an operator
  I want the AMF to accept only gNBs that broadcast a served PLMN/TAC and to reject UEs from unserved TAs
  So that a misconfigured RAN is visible at NG Setup instead of failing later at registration

  Background:
    Given the AMF gNB registry is empty
    And the AMF serves PLMN "001"/"01" with served_tacs [1]

  # TS 38.413 §8.7.1.2 — every Supported TA Item is served: unchanged NG SETUP RESPONSE
  Scenario: NG Setup with a fully served PLMN and TAC is accepted
    Given a gNB with ID 1 (32 bits) named "gnb-a" connects from "172.30.1.20" port 48211
    When the gNB sends an NG Setup Request broadcasting PLMN "001"/"01" with TACs 1
    Then the AMF answers with an NG SETUP RESPONSE
    And gNB "gnb-a" has state "NG_READY"
    And gNB "gnb-a" supported TA list contains only TAC 1

  # TS 38.413 §8.7.1.2 — partial match: accepted, unserved TAs dropped (doc §5 row 3)
  Scenario: NG Setup with a partially served TA list is accepted and keeps only the served TAC
    Given a gNB with ID 2 (32 bits) named "gnb-b" connects from "172.30.1.21" port 48212
    When the gNB sends an NG Setup Request broadcasting PLMN "001"/"01" with TACs 1 and 99
    Then the AMF answers with an NG SETUP RESPONSE
    And gNB "gnb-b" has state "NG_READY"
    And gNB "gnb-b" supported TA list contains only TAC 1

  # TS 38.413 §8.7.1.3, §9.3.1.2, §9.3.1.56 — no TA served
  Scenario: NG Setup with no served TAC is rejected with NG SETUP FAILURE
    Given a gNB with ID 3 (32 bits) named "gnb-c" connects from "172.30.1.22" port 48213
    When the gNB sends an NG Setup Request broadcasting PLMN "001"/"01" with TACs 99
    Then the AMF answers with an NG SETUP FAILURE
    And the NG SETUP FAILURE has Cause misc "unknown-PLMN-or-SNPN"
    And the NG SETUP FAILURE has Time to Wait "v10s"
    And gNB "gnb-c" has state "SCTP_UP"
    And the gNB list contains 0 NG_READY gNBs

  # TS 38.413 §8.7.1.4 — AMF does not identify any broadcast PLMN (shall reject)
  Scenario: NG Setup with an unserved PLMN is rejected with NG SETUP FAILURE
    Given a gNB with ID 4 (32 bits) named "gnb-d" connects from "172.30.1.23" port 48214
    When the gNB sends an NG Setup Request broadcasting PLMN "999"/"99" with TACs 1
    Then the AMF answers with an NG SETUP FAILURE
    And the NG SETUP FAILURE has Cause misc "unknown-PLMN-or-SNPN"
    And the NG SETUP FAILURE has Time to Wait "v10s"
    And gNB "gnb-d" has state "SCTP_UP"

  # TS 24.501 §5.5.1.2.5 (#15) — reject before authentication
  Scenario: Initial Registration from an unserved TAI is rejected with 5GMM cause 15
    Given a gNB named "gnb-a" is NG_READY
    When a UE sends an initial Registration Request with user location TAI PLMN "001"/"01" TAC 99
    Then the AMF sends a Registration Reject with 5GMM cause 15
    And no TAI list sent to the UE contains TAC 99
    And no AUSF authentication is started

  # TS 24.501 §5.5.1.2.2, TS 23.502 §4.2.2.2.2 — served TA behaviour unchanged
  Scenario: Initial Registration from a served TAI proceeds to authentication
    Given a gNB named "gnb-a" is NG_READY
    When a UE sends an initial Registration Request with user location TAI PLMN "001"/"01" TAC 1
    Then the AMF starts AUSF authentication
    And every TAI list sent to the UE contains only served TACs

  # TS 24.501 §5.5.1.3.5 (#15), doc §1.3 — update procedures get the same check
  Scenario Outline: Registration update from an unserved TAI is rejected with 5GMM cause 15
    Given a gNB named "gnb-a" is NG_READY
    When a UE sends a "<type>" Registration Request with user location TAI PLMN "001"/"01" TAC 99
    Then the AMF sends a Registration Reject with 5GMM cause 15
    And no TAI list sent to the UE contains TAC 99

    Examples:
      | type                  |
      | mobility updating     |
      | periodic updating     |
