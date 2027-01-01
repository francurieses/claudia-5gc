Feature: Nudr_DataRepository Policy Data — SM Policy Data resource (TS 29.504 §5.2.13 / TS 29.519)
  As a PCF
  I want to read and write SM policy data through the UDR
  So that per-subscriber/per-DNN QoS policy is repository-backed and survives a PCF restart

  Background:
    Given a clean UDR instance is running

  Scenario: Provision and retrieve SM policy data
    When the PCF PUTs SM policy data for "imsi-001010000000001" slice "1-000001" dnn "internet" with 5qi 7
    Then the policy-data response status is 204
    When the PCF GETs SM policy data for "imsi-001010000000001"
    Then the policy-data response status is 200
    And the SM policy data has 5qi 7 for slice "1-000001" dnn "internet"

  Scenario: PATCH merges a new slice without dropping existing ones
    Given SM policy data for "imsi-001010000000001" slice "1-000001" dnn "internet" with 5qi 7 is provisioned
    When the PCF PATCHes SM policy data for "imsi-001010000000001" slice "2-000001" dnn "ims" with 5qi 1
    Then the policy-data response status is 204
    When the PCF GETs SM policy data for "imsi-001010000000001"
    Then the policy-data response status is 200
    And the SM policy data has 5qi 7 for slice "1-000001" dnn "internet"
    And the SM policy data has 5qi 1 for slice "2-000001" dnn "ims"

  Scenario: GET SM policy data for an unprovisioned subscriber is 404
    When the PCF GETs SM policy data for "imsi-001019999999999"
    Then the policy-data response status is 404

  Scenario: PATCH UE policy set updates the URSP rule precedence
    Given UE policy set for "imsi-001010000000001" with precedence 10 is provisioned
    When the PCF PATCHes UE policy set for "imsi-001010000000001" with precedence 5
    Then the policy-data response status is 204
    When the PCF GETs UE policy set for "imsi-001010000000001"
    Then the policy-data response status is 200
    And the UE policy set precedence is 5

  # TS 29.519 §5.2.4, §5.2.5; TS 29.504 Table 6.1.6-2. The canonical resource is
  # /policy-data/ues/{ueId}/... ; the paths without "ues" are deprecated aliases
  # over the same store.

  Scenario Outline: Canonical ues path serves PUT and GET of <resource>
    When the UDR receives "PUT" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '<body>'
    Then the policy-data response status is 204
    When the UDR receives "GET" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>"
    Then the policy-data response status is 200
    And the policy-data response body contains '<expected>'

    Examples:
      | resource      | body                                                                                                                             | expected        |
      | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     | "precedence":10 |
      | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} | "5qi":7         |

  Scenario Outline: <method> <resource> not found on the canonical path is 404 DATA_NOT_FOUND
    When the UDR receives "<method>" on "/nudr-dr/v2/policy-data/ues/imsi-001019999999999/<resource>" with body '<body>'
    Then the policy-data response status is 404
    And the policy-data response is a ProblemDetails with cause "DATA_NOT_FOUND"

    Examples:
      | method | resource      | body                                                                                                                             |
      | GET    | ue-policy-set |                                                                                                                                  |
      | GET    | sm-data       |                                                                                                                                  |
      | PATCH  | ue-policy-set | {"precedence":5}                                                                                                                 |
      | PATCH  | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |

  Scenario Outline: <method> <resource> with a malformed body is rejected with 400
    Given the UDR receives "PUT" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '<valid>'
    When the UDR receives "<method>" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '{not-json'
    Then the policy-data response status is 400
    And the policy-data response is a ProblemDetails with cause "MANDATORY_IE_INCORRECT"

    Examples:
      | method | resource      | valid                                                                                                                            |
      | PUT    | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     |
      | PUT    | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |
      | PATCH  | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     |
      | PATCH  | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |

  Scenario Outline: <method> <resource> with a failing store is 500 SYSTEM_FAILURE
    Given the UDR policy-data store is failing
    When the UDR receives "<method>" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '<body>'
    Then the policy-data response status is 500
    And the policy-data response is a ProblemDetails with cause "SYSTEM_FAILURE"

    Examples:
      | method | resource      | body                                                                                                                             |
      | GET    | ue-policy-set |                                                                                                                                  |
      | GET    | sm-data       |                                                                                                                                  |
      | PUT    | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     |
      | PUT    | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |
      | PATCH  | ue-policy-set | {"precedence":5}                                                                                                                 |
      | PATCH  | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |

  Scenario Outline: Data written on the deprecated path is read on the canonical path (<resource>)
    When the UDR receives "PUT" on "/nudr-dr/v2/policy-data/imsi-001010000000001/<resource>" with body '<body>'
    Then the policy-data response status is 204
    When the UDR receives "GET" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>"
    Then the policy-data response status is 200
    And the policy-data response is byte-identical to "GET" on "/nudr-dr/v2/policy-data/imsi-001010000000001/<resource>"

    Examples:
      | resource      | body                                                                                                                             |
      | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     |
      | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |

  Scenario Outline: Data written on the canonical path is read on the deprecated path (<resource>)
    When the UDR receives "PUT" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '<body>'
    Then the policy-data response status is 204
    When the UDR receives "GET" on "/nudr-dr/v2/policy-data/imsi-001010000000001/<resource>"
    Then the policy-data response status is 200
    And the policy-data response is byte-identical to "GET" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>"

    Examples:
      | resource      | body                                                                                                                             |
      | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     |
      | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |

  Scenario Outline: Deprecated path answers <method> <resource> errors like the canonical path
    Given the UDR receives "PUT" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '<valid>'
    When the UDR receives "<method>" on "/nudr-dr/v2/policy-data/imsi-001010000000001/<resource>" with body '{not-json'
    Then the policy-data response status is 400
    And the policy-data response is byte-identical to "<method>" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/<resource>" with body '{not-json'

    Examples:
      | method | resource      | valid                                                                                                                            |
      | PUT    | ue-policy-set | {"precedence":10,"rules":[]}                                                                                                     |
      | PATCH  | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} |

  Scenario Outline: Deprecated path keeps its 404 cause for <method> <resource>
    When the UDR receives "<method>" on "/nudr-dr/v2/policy-data/imsi-001019999999999/<resource>" with body '<body>'
    Then the policy-data response status is 404
    And the policy-data response is a ProblemDetails with cause "<cause>"

    Examples:
      | method | resource      | body                                                                                                                             | cause                            |
      | GET    | ue-policy-set |                                                                                                                                  | RESOURCE_URI_STRUCTURE_NOT_FOUND |
      | GET    | sm-data       |                                                                                                                                  | DATA_NOT_FOUND                   |
      | PATCH  | ue-policy-set | {"precedence":5}                                                                                                                 | DATA_NOT_FOUND                   |
      | PATCH  | sm-data       | {"smPolicySnssaiData":{"1-000001":{"snssai":{"sst":1,"sd":"000001"},"smPolicyDnnData":{"internet":{"dnn":"internet","5qi":7}}}}} | DATA_NOT_FOUND                   |

  Scenario: DELETE on the deprecated ue-policy-set path removes the data for both paths
    Given the UDR receives "PUT" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set" with body '{"precedence":10,"rules":[]}'
    When the UDR receives "DELETE" on "/nudr-dr/v2/policy-data/imsi-001010000000001/ue-policy-set"
    Then the policy-data response status is 204
    When the UDR receives "GET" on "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set"
    Then the policy-data response status is 404
    And the policy-data response is a ProblemDetails with cause "DATA_NOT_FOUND"
    When the UDR receives "GET" on "/nudr-dr/v2/policy-data/imsi-001010000000001/ue-policy-set"
    Then the policy-data response status is 404
    And the policy-data response is a ProblemDetails with cause "RESOURCE_URI_STRUCTURE_NOT_FOUND"
