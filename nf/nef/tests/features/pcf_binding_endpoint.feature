Feature: AsSessionWithQoS — PCF apiRoot built from the discovered PcfBinding (TS 29.521 §4.2.2.2)
  As a NEF relaying an AF session with required QoS
  I want to build the PCF apiRoot from pcfFqdn and pcfIpEndPoints
  So that a PCF listening on a non-default port is reached

  # IpEndPoint: TS 29.510 §6.1.6.2.5 NOTE 2-5. apiRoot and default port: TS 29.500 §6.1.

  Background:
    Given a clean NEF instance is running
    And the NRF is available and accepts NF registrations
    And the NEF has registered with nfType "NEF" in the NRF
    And a mock BSF is available for Nbsf_Management_Discovery
    And a mock PCF is available for Npcf_PolicyAuthorization
    And a valid OAuth2 bearer token with scope "3gpp-as-session-with-qos" for scsAsId "af-001"

  Scenario: pcfFqdn with a port-only IpEndPoint uses the FQDN and that port
    Given the mock BSF returns for ipv4Addr "10.60.0.1" a PcfBinding with pcfFqdn "pcf" and pcfIpEndPoints port 8006
    And the mock PCF returns 201 Created with appSessionId "appsess-001" for a Npcf_PolicyAuthorization_Create request
    When the AF sends a POST to "/3gpp-as-session-with-qos/v1/af-001/subscriptions" with ueIpv4Addr "10.60.0.1" qosReference "GBR-VIDEO-LOW" and notificationDestination "https://af.example.com/notify"
    Then the NEF responds with status 201 Created
    And the NEF called the PCF at base URI "https://pcf:8006"

  Scenario: pcfFqdn is kept for TLS when the IpEndPoint also has an ipv4Address
    Given the mock BSF returns for ipv4Addr "10.60.0.1" a PcfBinding with pcfFqdn "pcf" and pcfIpEndPoints ipv4Address "192.0.2.10" port 8006
    And the mock PCF returns 201 Created with appSessionId "appsess-001" for a Npcf_PolicyAuthorization_Create request
    When the AF sends a POST to "/3gpp-as-session-with-qos/v1/af-001/subscriptions" with ueIpv4Addr "10.60.0.1" qosReference "GBR-VIDEO-LOW" and notificationDestination "https://af.example.com/notify"
    Then the NEF responds with status 201 Created
    And the NEF called the PCF at base URI "https://pcf:8006"

  Scenario: Legacy binding with pcfFqdn and no pcfIpEndPoints uses the default port
    Given the mock BSF returns for ipv4Addr "10.60.0.1" a PcfBinding with pcfFqdn "pcf" and no pcfIpEndPoints
    And the mock PCF returns 201 Created with appSessionId "appsess-001" for a Npcf_PolicyAuthorization_Create request
    When the AF sends a POST to "/3gpp-as-session-with-qos/v1/af-001/subscriptions" with ueIpv4Addr "10.60.0.1" qosReference "GBR-VIDEO-LOW" and notificationDestination "https://af.example.com/notify"
    Then the NEF responds with status 201 Created
    And the NEF called the PCF at base URI "https://pcf"

  Scenario: Binding without pcfFqdn uses the IpEndPoint address and port
    Given the mock BSF returns for ipv4Addr "10.60.0.1" a PcfBinding with no pcfFqdn and pcfIpEndPoints ipv4Address "192.0.2.10" port 8006
    And the mock PCF returns 201 Created with appSessionId "appsess-001" for a Npcf_PolicyAuthorization_Create request
    When the AF sends a POST to "/3gpp-as-session-with-qos/v1/af-001/subscriptions" with ueIpv4Addr "10.60.0.1" qosReference "GBR-VIDEO-LOW" and notificationDestination "https://af.example.com/notify"
    Then the NEF responds with status 201 Created
    And the NEF called the PCF at base URI "https://192.0.2.10:8006"

  Scenario: Binding with no pcfFqdn and only a port-only IpEndPoint is unusable
    Given the mock BSF returns for ipv4Addr "10.60.0.1" a PcfBinding with no pcfFqdn and pcfIpEndPoints port 8006
    When the AF sends a POST to "/3gpp-as-session-with-qos/v1/af-001/subscriptions" with ueIpv4Addr "10.60.0.1" qosReference "GBR-VIDEO-LOW" and notificationDestination "https://af.example.com/notify"
    Then the NEF responds with status 500
    And the cause is "SYSTEM_FAILURE"
    And the mock PCF received no request

  Scenario: AF delete is relayed to the PCF apiRoot used at create
    Given the mock BSF returns for ipv4Addr "10.60.0.1" a PcfBinding with pcfFqdn "pcf" and pcfIpEndPoints port 8006
    And the mock PCF returns 201 Created with appSessionId "appsess-001" for a Npcf_PolicyAuthorization_Create request
    And the mock PCF returns 204 No Content for a Npcf_PolicyAuthorization_Delete request
    And an AsSessionWithQoS subscription has been created for scsAsId "af-001" with ueIpv4Addr "10.60.0.1" qosReference "GBR-VIDEO-LOW" and the subscriptionId has been stored
    When the AF sends a DELETE to "/3gpp-as-session-with-qos/v1/af-001/subscriptions/{subscriptionId}" using the stored subscriptionId
    Then the NEF responds with status 204 No Content
    And the mock PCF received a POST to "/npcf-policyauthorization/v1/app-sessions/appsess-001/delete"
    And the NEF sent the PCF delete to base URI "https://pcf:8006"
