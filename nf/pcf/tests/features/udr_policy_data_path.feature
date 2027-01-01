Feature: Nudr_DataRepository policy data path used by the PCF (TS 29.519 §5.2.4, §5.2.5)
  As a PCF working with new and old UDRs
  I want to use the /policy-data/ues/{ueId}/ resources with a fallback
  So that UE policy and SM policy data keep working during an upgrade

  # N36, TS 29.504 Table 6.1.6-2. "new" UDR: serves the canonical and the
  # deprecated paths. "old" UDR: serves only the deprecated paths and answers
  # 404 text/plain (Go mux) on the canonical ones. A 404 whose media type is not
  # application/problem+json is repeated once on the deprecated path.

  Background:
    Given a PCF instance with default configuration
    And a URSP policy is configured for the UE

  # The mock UDR data is: UE policy set with one rule for DNN "ims"; SM data 5QI 7 for dnn "internet".

  Scenario Outline: UE policy is read on the canonical path (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds policy data for "imsi-001010000000001"
    When a consumer sends POST "/npcf-ue-policy-control/v1/policies" with a valid UE policy association create body
    Then the PCF responds with status 201
    And the delivered UE policy is the per-subscriber one from the UDR
    And the mock UDR received exactly these requests
      | method | path                                                           | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: SM policy data is read on the canonical path (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds policy data for "imsi-001010000000001"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet"
    Then the create response status is 201
    And the decision 5QI is 7
    And the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: SM policy data is written on the canonical path (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds no policy data
    When a per-subscriber override sets 5QI 7 for "imsi-001010000000001"
    Then the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |
      | PUT    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data |         |
    And the mock UDR stored SM policy data with 5qi 7

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: No UE policy data on a new UDR gives the default URSP without a legacy request (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds no policy data
    When a consumer sends POST "/npcf-ue-policy-control/v1/policies" with a valid UE policy association create body
    Then the PCF responds with status 201
    And the delivered UE policy is the configured default URSP
    And the mock UDR received exactly these requests
      | method | path                                                           | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: No SM policy data on a new UDR gives the default 5QI without a legacy request (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds no policy data
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet"
    Then the create response status is 201
    And the decision 5QI is 9
    And the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: UDR 500 on the UE policy read gives the default URSP without a legacy request (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds policy data for "imsi-001010000000001"
    And the mock UDR answers 500 on every policy-data request
    When a consumer sends POST "/npcf-ue-policy-control/v1/policies" with a valid UE policy association create body
    Then the PCF responds with status 201
    And the delivered UE policy is the configured default URSP
    And the mock UDR received exactly these requests
      | method | path                                                           | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: UDR 500 on the SM data read gives the default 5QI without a legacy request (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds policy data for "imsi-001010000000001"
    And the mock UDR answers 500 on every policy-data request
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet"
    Then the create response status is 201
    And the decision 5QI is 9
    And the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: UDR 500 on the SM data write is logged without a legacy request (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "new" UDR holds no policy data
    And the mock UDR answers 500 to PUT sm-data
    When a per-subscriber override sets 5QI 7 for "imsi-001010000000001"
    Then the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |
      | PUT    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data |         |
    And the PCF logs an N36 failure "UDR PutSmPolicyData failed"

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: UDR unreachable during the UE policy read gives the default URSP (<profile>)
    Given the PCF runs with profile "<profile>"
    And the UDR is unreachable
    When a consumer sends POST "/npcf-ue-policy-control/v1/policies" with a valid UE policy association create body
    Then the PCF responds with status 201
    And the delivered UE policy is the configured default URSP

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: UE policy read falls back to the deprecated path on an old UDR (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "old" UDR holds policy data for "imsi-001010000000001"
    When a consumer sends POST "/npcf-ue-policy-control/v1/policies" with a valid UE policy association create body
    Then the PCF responds with status 201
    And the delivered UE policy is the per-subscriber one from the UDR
    And the mock UDR received exactly these requests
      | method | path                                                           | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set | <query> |
      | GET    | /nudr-dr/v2/policy-data/imsi-001010000000001/ue-policy-set     | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: SM data read falls back to the deprecated path on an old UDR (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "old" UDR holds policy data for "imsi-001010000000001"
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet"
    Then the create response status is 201
    And the decision 5QI is 7
    And the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |
      | GET    | /nudr-dr/v2/policy-data/imsi-001010000000001/sm-data     | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: SM data write falls back to the deprecated path on an old UDR (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "old" UDR holds no policy data
    When a per-subscriber override sets 5QI 7 for "imsi-001010000000001"
    Then the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |
      | GET    | /nudr-dr/v2/policy-data/imsi-001010000000001/sm-data     | <query> |
      | PUT    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data |         |
      | PUT    | /nudr-dr/v2/policy-data/imsi-001010000000001/sm-data     |         |
    And the mock UDR stored SM policy data with 5qi 7

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: Old UDR without UE policy data gives the default URSP (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "old" UDR holds no policy data
    When a consumer sends POST "/npcf-ue-policy-control/v1/policies" with a valid UE policy association create body
    Then the PCF responds with status 201
    And the delivered UE policy is the configured default URSP
    And the mock UDR received exactly these requests
      | method | path                                                           | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set | <query> |
      | GET    | /nudr-dr/v2/policy-data/imsi-001010000000001/ue-policy-set     | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: Old UDR without SM data gives the default 5QI (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "old" UDR holds no policy data
    When the SMF creates an SM policy for "imsi-001010000000001" on dnn "internet"
    Then the create response status is 201
    And the decision 5QI is 9
    And the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |
      | GET    | /nudr-dr/v2/policy-data/imsi-001010000000001/sm-data     | <query> |

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |

  Scenario Outline: Write fails when the deprecated path also answers 404 (<profile>)
    Given the PCF runs with profile "<profile>"
    And a mock "old" UDR holds no policy data
    And the mock UDR has no sm-data write resource
    When a per-subscriber override sets 5QI 7 for "imsi-001010000000001"
    Then the mock UDR received exactly these requests
      | method | path                                                     | query   |
      | GET    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data | <query> |
      | GET    | /nudr-dr/v2/policy-data/imsi-001010000000001/sm-data     | <query> |
      | PUT    | /nudr-dr/v2/policy-data/ues/imsi-001010000000001/sm-data |         |
      | PUT    | /nudr-dr/v2/policy-data/imsi-001010000000001/sm-data     |         |
    And the PCF logs an N36 failure "UDR PutSmPolicyData failed"

    Examples:
      | profile | query       |
      | rel17   |             |
      | rel19   | supp-feat=0 |
