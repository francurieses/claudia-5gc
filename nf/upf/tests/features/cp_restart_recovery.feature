# UPF deletes the PFCP sessions of a restarted CP function (SMF) - orphan cleanup
#
# Spec refs: TS 29.244 §6.2.6 (PFCP Association Setup), §6.2.6.2.2 (UP function behaviour),
#            §7.4.4.1 (Association Setup messages),
#            §8.2.65 (Recovery Time Stamp), TS 23.007 §19A (restoration procedures).
# Step definitions: cp_restart_recovery_steps_test.go (build tag `functional`).

Feature: UPF CP-function restart detection via Recovery Time Stamp
  As a UPF
  I want to compare the Recovery Time Stamp a CP function advertises with the one I stored
  So that sessions orphaned by an SMF restart are deleted, a Heartbeat with an unchanged stamp keeps them,
  and a repeated Association Setup (without PFCP Session Retention Information) deletes them

  Scenario: SMF restarts with a new Recovery Time Stamp, the UPF drops its old sessions
    Given a UPF PFCP server with an SMF associated with Recovery Time Stamp "T0"
    And the SMF has 2 established PFCP sessions
    When the SMF sends a PFCP Association Setup Request with Recovery Time Stamp "T1"
    Then the UPF holds 0 PFCP sessions

  Scenario: SMF re-associates with the same Recovery Time Stamp, the UPF deletes its old sessions
    Given a UPF PFCP server with an SMF associated with Recovery Time Stamp "T0"
    And the SMF has 2 established PFCP sessions
    When the SMF sends a PFCP Association Setup Request with Recovery Time Stamp "T0"
    Then the UPF holds 0 PFCP sessions

  Scenario: A session established after the re-association is kept
    Given a UPF PFCP server with an SMF associated with Recovery Time Stamp "T0"
    And the SMF has 2 established PFCP sessions
    When the SMF sends a PFCP Association Setup Request with Recovery Time Stamp "T0"
    And the SMF has 1 established PFCP sessions
    Then the UPF holds 1 PFCP sessions

  Scenario: A Heartbeat Request with the same Recovery Time Stamp keeps the sessions
    Given a UPF PFCP server with an SMF associated with Recovery Time Stamp "T0"
    And the SMF has 2 established PFCP sessions
    When the SMF sends a PFCP Heartbeat Request with Recovery Time Stamp "T0"
    Then the UPF holds 2 PFCP sessions

  Scenario: A Heartbeat Request with a later Recovery Time Stamp reveals the SMF restart
    Given a UPF PFCP server with an SMF associated with Recovery Time Stamp "T0"
    And the SMF has 2 established PFCP sessions
    When the SMF sends a PFCP Heartbeat Request with Recovery Time Stamp "T1"
    Then the UPF holds 0 PFCP sessions
