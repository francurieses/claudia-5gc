<!-- tier: public -->
# PDU Session Establishment: DNN authorization at the SMF (TS 23.502 §4.3.2.2.1 / TS 24.501 §6.4.1 — SMF, AMF, UDM)

**NFs:** SMF (primary), AMF (relay only, no change), UDM (Nudm_SDM sm-data)
**Spec:** TS 23.502 §4.3.2.2.1 (UE-requested PDU Session Establishment, non-roaming and LBO) steps 1–5 ·
TS 24.501 §6.4.1.4.1 (UE-requested PDU session establishment not accepted by the network), §8.3.3
(PDU SESSION ESTABLISHMENT REJECT), §9.11.4.2 (5GSM cause) · TS 29.502 §5.2.2.2.1, §6.1.6.2.4
(SmContextCreateError), Table 6.1.7.3-1 (application errors) · TS 29.503 §5.2.2.2 (Nudm_SDM_Get),
§6.1.3.8 (SessionManagementSubscriptionData resource), §6.1.6.2.8 (SessionManagementSubscriptionData type) ·
TS 29.571 `Dnn` · TS 23.003 §9.1 (DNN = Network Identifier + optional Operator Identifier)
**Release:** Rel-17 and Rel-19 profiles behave identically (§7.6).

> **Clause-number notes.**
> - In TS 29.503 V19.7.0, **§6.1.6.2.7 is `SnssaiInfo`**; the `SessionManagementSubscriptionData` type
>   (whose `dnnConfigurations` map may use the Wildcard DNN as key) is **§6.1.6.2.8**. New code and logs
>   cite §6.1.6.2.8 for the data type and §6.1.3.8 for the resource. (Existing SMF logs cite §6.1.6.2.7.)
> - In TS 23.502 §4.3.2.2.1 the validity check is **step 4** ("The SMF checks the validity of the UE
>   request … whether the UE request is compliant with the user subscription and with local policies";
>   "If the UE request is considered as not valid, the SMF decides to not accept to establish the PDU
>   Session") and the rejection is carried in **step 5** (Nsmf_PDUSession_CreateSMContext Response with
>   N1 SM container (PDU Session Reject (Cause))).

## 1. Overview

### 1.1 Procedure

UE-requested PDU Session Establishment, non-roaming (and local breakout), TS 23.502 §4.3.2.2.1. This
document gives a short outline of the already implemented flow (steps 1–11) and details only the **DNN
authorization** check that the SMF runs on `Nsmf_PDUSession_CreateSMContext`.

### 1.2 Problem fixed

Before this change the SMF never validated the DNN on the non-roaming path: a DNN without a configured IP
pool silently fell back to the `internet` pool (`nf/smf/internal/server/server.go:775-777`), and a DNN not
in the subscriber's sm-data was accepted (the UDM sm-data fetch only fed QoS). An unknown or unsubscribed
DNN must instead be rejected with 5GSM cause **#27 "missing or unknown DNN"** (TS 24.501 §6.4.1.4.1,
§9.11.4.2: "the DNN could not be resolved").

### 1.3 Trigger

The AMF receives an UL NAS TRANSPORT carrying a PDU SESSION ESTABLISHMENT REQUEST and calls
`Nsmf_PDUSession_CreateSMContext` on the SMF **without** `hSmfUri` (non-roaming / LBO). The DNN in the
request is either the UE-provided DNN or, only when the UE omitted the DNN IE, the subscribed default DNN
substituted by the AMF (`nf/amf/internal/nas/nas.go:3131`).

### 1.4 Decided behaviour (summary)

| # | Rule |
|---|---|
| D1 | Scope: non-roaming path only. The V-SMF branch (`hSmfUri` present) and the H-SMF (already rejects, `nf/smf/internal/server/hr_hsmf.go:250-270`) are unchanged. The check runs **after** the home-routed branch and **before** any resource: IP allocation, PCF SM policy, PFCP, secondary authentication. |
| D2 | DNN normalisation: strip the Operator Identifier (`stripDNNOperatorID`), then case-insensitive match against configured DNNs (same as `hrPoolFor`, `hr_hsmf.go:426`). |
| D3 | DNN has no IP pool on this SMF → **403** `SmContextCreateError`, cause **`DNN_NOT_SUPPORTED`**, `n1SmMsg` = PDU SESSION ESTABLISHMENT REJECT with 5GSM cause **#27**. |
| D4 | DNN configured but not subscribed → **403** `DNN_DENIED` + #27. Determined with Nudm_SDM_Get sm-data (§3.2). |
| D5 | QoS: exact DNN entry → its `5gQosProfile` / `sessionAmbr` (as today); accepted via Wildcard DNN `"*"` → the wildcard entry's profile; otherwise operator default. |
| D6 | No `peers.udm` configured → subscription check skipped. UDM transport error / 5xx → **fail-open**: WARN + metric, session proceeds with operator-default QoS (deliberate availability choice, unchanged from today). |
| D7 | On reject: no PFCP, no IP, no SM policy, no SM context stored. Metric `PDUSessionTotal{result="REJECT"}`; one canonical log line (§7.5). |
| D8 | AMF: no behaviour change; it already relays `SmContextCreateError.n1SmMsg` inside a DL NAS TRANSPORT (`nas.go:3186`). |
| D9 | Release paths: `releaseSessionLocal` (`server.go:1816-1819`) keeps the `internet`-pool fallback **only** for sessions restored from the store; the fallback in `secondary_auth.go:535-537` is removed. |
| D10 | Not capability-gated (the pre-fix acceptance was a defect); accepted sessions are byte-identical on N1, N2, N4, N7, N10 and Nsmf. |

## 2. Sequence diagrams

### 2.1 Outline of the existing flow (TS 23.502 §4.3.2.2.1 steps 1–11)

Steps 1–3 (UE → AMF → SMF), 4 (sm-data + validity check), 5 (CreateSMContext response), 6 (optional
secondary authentication), 7 (PCF selection + SM Policy Association), 8–10 (UPF selection, N4 Session
Establishment), 11 (Namf_Communication_N1N2MessageTransfer with N1 PDU SESSION ESTABLISHMENT ACCEPT and N2
PDU Session Resource Setup Request Transfer). In this implementation the SMF returns the N1 Accept and the
N2 transfer directly in the CreateSMContext response; the AMF sends them on N2/N1. The DNN check below
sits inside step 4 and its rejection is step 5.

### 2.2 DNN authorization: happy path and both reject branches

```mermaid
sequenceDiagram
    autonumber
    participant UE
    participant gNB
    participant AMF
    participant SMF
    participant UDM
    participant PCF
    participant UPF

    UE->>gNB: RRC / UL NAS
    gNB->>AMF: N2 UPLINK NAS TRANSPORT (NAS-PDU)
    Note over UE,AMF: N1 UL NAS TRANSPORT (PDU session ID, Payload container type=N1 SM,<br/>DNN [O], S-NSSAI [O], Request type=initial) carrying<br/>PDU SESSION ESTABLISHMENT REQUEST (EPD 0x2E, PSI, PTI, MT 0xC1) [M]
    Note over AMF: step 2: SMF selection. DNN IE absent: subscribed default DNN [C]<br/>DNN IE present: UE DNN used as-is
    AMF->>SMF: N11 POST /nsmf-pdusession/v1/sm-contexts<br/>SmContextCreateData (supi, dnn, sNssai, pduSessionId, n1SmMsg), no hSmfUri [M]
    Note over SMF: supportedFeatures negotiation, PFCP association gate,<br/>stale-session release, home-routed branch skipped (no hSmfUri)
    Note over SMF: step 4 (a): dnnNI = stripDNNOperatorID(dnn),<br/>case-insensitive match against configured IP pools

    alt (A) DNN not configured on this SMF
        Note over SMF: no IP / PCF / PFCP / SM context
        SMF-->>AMF: N11 403 SmContextCreateError<br/>error.cause=DNN_NOT_SUPPORTED, n1SmMsg=PDU SESSION ESTABLISHMENT REJECT<br/>(EPD 0x2E, PSI, PTI, MT 0xC3, 5GSM cause #27)
        AMF->>gNB: N2 DOWNLINK NAS TRANSPORT
        gNB->>UE: N1 DL NAS TRANSPORT (PCT=N1 SM, PDU session ID)<br/>[PDU SESSION ESTABLISHMENT REJECT #27]
    else DNN configured
        opt peers.udm configured [C]
            SMF->>UDM: N10 GET /nudm-sdm/v2/{supi}/sm-data?dnn={dnn}&single-nssai={snssai} [M]
            UDM-->>SMF: 200 SmSubsData or 404
            opt first answer has no dnnConfigurations entry matching dnnNI (incl. 404) [C]
                SMF->>UDM: N10 GET /nudm-sdm/v2/{supi}/sm-data?single-nssai={snssai}
                UDM-->>SMF: 200 SmSubsData or 404
            end
        end
        alt (B) not subscribed: no entry for the slice, 404, or entries without dnnNI and without "*"
            Note over SMF: no IP / PCF / PFCP / SM context
            SMF-->>AMF: N11 403 SmContextCreateError<br/>error.cause=DNN_DENIED, n1SmMsg=PDU SESSION ESTABLISHMENT REJECT (MT 0xC3, #27)
            AMF->>gNB: N2 DOWNLINK NAS TRANSPORT
            gNB->>UE: N1 DL NAS TRANSPORT [PDU SESSION ESTABLISHMENT REJECT #27]
        else (C) accepted: exact DNN, Wildcard DNN "*", no peers.udm, or UDM unavailable (fail-open, WARN)
            Note over SMF: QoS source: exact entry / "*" entry / operator default
            SMF->>SMF: allocate UE IPv4/IPv6 from the DNN pool
            opt DNN requires secondary authentication [C]
                Note over SMF: step 6: PDU session authentication (unchanged)
            end
            SMF->>PCF: N7 Npcf_SMPolicyControl_Create [C]
            PCF-->>SMF: 201 SmPolicyDecision
            SMF->>UPF: N4 PFCP Session Establishment Request [M]
            UPF-->>SMF: N4 PFCP Session Establishment Response (Cause=1)
            SMF-->>AMF: N11 201 SmContextCreatedData<br/>+ n1SmMsg (PDU SESSION ESTABLISHMENT ACCEPT, MT 0xC2) + n2SmInfo
            AMF->>gNB: N2 PDU SESSION RESOURCE SETUP REQUEST (NAS-PDU + Setup Request Transfer)
            gNB->>UE: N1 DL NAS TRANSPORT [PDU SESSION ESTABLISHMENT ACCEPT]
        end
    end
```

Branch (B) with peers.udm unset is unreachable (D6). In branch (C) the "UDM unavailable" case is a
transport error or a 5xx on either GET.

## 3. Spec reference table

### 3.1 Flow steps

| Step | TS Reference | Message / Operation | Direction | Mandatory? |
|------|-------------|---------------------|-----------|------------|
| 1 | TS 23.502 §4.3.2.2.1 step 1; TS 24.501 §8.3.1, §8.7.1 (UL NAS TRANSPORT) | PDU SESSION ESTABLISHMENT REQUEST in UL NAS TRANSPORT | UE→AMF | Yes |
| 2 | TS 23.502 §4.3.2.2.1 step 2; TS 23.501 §6.3.2 | SMF selection; default DNN substituted only when the UE omitted the DNN IE | AMF | Yes (substitution conditional) |
| 3 | TS 23.502 §4.3.2.2.1 step 3; TS 29.502 §5.2.2.2.1 | Nsmf_PDUSession_CreateSMContext Request | AMF→SMF | Yes |
| 4a | TS 23.502 §4.3.2.2.1 step 4 ("local policies"); TS 23.003 §9.1 | DNN normalisation + configured-DNN check | SMF | Yes |
| 4b | TS 23.502 §4.3.2.2.1 step 4; TS 29.503 §5.2.2.2, §6.1.3.8 | Nudm_SDM_Get sm-data (dnn + single-nssai) | SMF→UDM | Conditional (peers.udm set) |
| 4c | TS 29.503 §6.1.3.8.1, §6.1.6.2.8 (Wildcard DNN key) | Nudm_SDM_Get sm-data (single-nssai only), only when 4b did not return the DNN | SMF→UDM | Conditional |
| 4d | TS 23.502 §4.3.2.2.1 step 4 ("compliant with the user subscription") | Subscription decision: exact DNN > Wildcard DNN > reject | SMF | Yes (when 4b ran) |
| 5-rej | TS 23.502 §4.3.2.2.1 step 5; TS 29.502 §6.1.6.2.4, Table 6.1.7.3-1; TS 24.501 §6.4.1.4.1, §8.3.3 | Nsmf_PDUSession_CreateSMContext Response 403 SmContextCreateError + PDU SESSION ESTABLISHMENT REJECT #27 | SMF→AMF | Yes (on reject) |
| 5-rej' | TS 24.501 §8.7.2 (DL NAS TRANSPORT); TS 38.413 §8.6.2 | DL NAS TRANSPORT carrying the reject | AMF→UE | Yes (on reject) |
| 5-ok | TS 23.502 §4.3.2.2.1 step 5 | Nsmf_PDUSession_CreateSMContext Response 201 | SMF→AMF | Yes (on accept) |
| 6 | TS 23.502 §4.3.2.2.1 step 6, §4.3.2.3 | PDU session authentication (secondary) | SMF↔UE/DN | Conditional |
| 7 | TS 23.502 §4.3.2.2.1 step 7b; TS 29.512 §5.2.2.2 | Npcf_SMPolicyControl_Create | SMF→PCF | Conditional (dynamic PCC) |
| 8–10 | TS 23.502 §4.3.2.2.1 steps 8–10; TS 29.244 §7.5.2 | PFCP Session Establishment | SMF↔UPF | Yes |
| 11 | TS 23.502 §4.3.2.2.1 step 11 | N1 Accept + N2 Setup Request Transfer (returned in step 5-ok in this implementation) | SMF→AMF | Yes |

### 3.2 Subscription decision (step 4b–4d)

| UDM outcome | Decision | Cause / QoS |
|---|---|---|
| GET #1 200 with an entry whose `dnnConfigurations` has a key equal (case-insensitive) to dnnNI | accept | that entry's `5gQosProfile` / `sessionAmbr`. Exact DNN takes precedence over the Wildcard DNN; TS 29.503 states this rule explicitly only for SMF registration (§5.3.2.2.4 step 2c: "Subscription information associated to a specific DNN (if any) shall take precedence over subscription information associated to the Wildcard DNN"); applied here by analogy |
| GET #1 404, or 200 without dnnNI → GET #2 200 with an entry having dnnNI | accept | that entry's profile (GET #2 carries `single-nssai` only, so it returns every DNN of the slice incl. `"*"`; the SMF matches case-insensitively) |
| GET #2 200 with an entry having key `"*"` | accept | the `"*"` entry's profile |
| GET #2 404, 200 empty, or entries without dnnNI and without `"*"` | reject | 403 `DNN_DENIED` + #27 |
| peers.udm empty | accept (skip) | operator default |
| transport error / 5xx / undecodable body on GET #1 or #2 | accept (fail-open) | operator default, WARN + metric |
| other 4xx (not 404) | fail-open, as 5xx (WARN + metric) | — |

TS 29.503 §6.1.3.8.1: "UDM will only recognize subscribed DNNs in this resource … Any request for
non-subscribed DNN will be rejected with 404 Not Found". So GET #1 for an unsubscribed DNN may return 404
(not only 200 without the DNN); both lead to GET #2.

## 4. Mandatory IEs table

### 4.1 SmContextCreateError (TS 29.502 §6.1.6.2.4; Rel-19 OpenAPI `TS29502_Nsmf_PDUSession.yaml` `SmContextCreateError`)

| Message | IE Name | Type | Presence | TS Reference |
|---------|---------|------|----------|--------------|
| SmContextCreateError | `error` | ExtProblemDetails | Mandatory (`required`) | TS 29.502 §6.1.6.2.4 |
| SmContextCreateError | `error.status` | integer = 403 | Mandatory for this procedure | TS 29.571 ProblemDetails; TS 29.502 Table 6.1.7.3-1 |
| SmContextCreateError | `error.cause` | string `DNN_NOT_SUPPORTED` ("The DNN is not supported by the SMF") or `DNN_DENIED` ("The subscriber does not have the necessary subscription to access the DNN") | Mandatory for this procedure | TS 29.502 Table 6.1.7.3-1 |
| SmContextCreateError | `error.detail` | string (human-readable, normalised DNN) | Optional | TS 29.571 ProblemDetails |
| SmContextCreateError | `n1SmMsg` | RefToBinaryData (spec); this project carries the base64 5GSM message in the JSON body, as the existing association-gate reject does (`restart_recovery.go:264-276`) | Conditional, present here | TS 29.502 §6.1.6.2.4 (base64-in-JSON is a pre-existing project deviation, unchanged) |
| SmContextCreateError | `n2SmInfo`, `n2SmInfoType`, `recoveryTime` | — | Absent | TS 29.502 §6.1.6.2.4 |

### 4.2 PDU SESSION ESTABLISHMENT REJECT (TS 24.501 §8.3.3, Table 8.3.3.1.1)

| Message | IE Name | Type | Presence | TS Reference |
|---------|---------|------|----------|--------------|
| PDU SESSION ESTABLISHMENT REJECT | Extended protocol discriminator | V, 1 octet = 0x2E (5GSM) | M | TS 24.501 §9.2 |
| PDU SESSION ESTABLISHMENT REJECT | PDU session ID | V, 1 octet = PSI of the request | M | TS 24.501 §9.4 |
| PDU SESSION ESTABLISHMENT REJECT | PTI | V, 1 octet = PTI of the request (octet 3 of `n1SmMsg`) | M | TS 24.501 §9.6 |
| PDU SESSION ESTABLISHMENT REJECT | Message type | V, 1 octet = 0xC3 | M | TS 24.501 §9.7 |
| PDU SESSION ESTABLISHMENT REJECT | 5GSM cause | V, 1 octet = 27 (0x1B) "missing or unknown DNN" | M | TS 24.501 §9.11.4.2 |
| PDU SESSION ESTABLISHMENT REJECT | Back-off timer value (IEI 37), Allowed SSC mode, EAP message, Re-attempt indicator, … | — | O, not sent | TS 24.501 §8.3.3.1 |

Encoded size: 5 octets `2E <PSI> <PTI> C3 1B`. Built with `nas.WrapPDUSessionEstablishmentRejectBody(psi, pti, 27, nil)`
(`shared/nas/secondary_auth.go:129`). No Back-off timer is sent: per TS 24.501 §6.4.1.4.3 the UE then
applies its own handling for #27 (it may decide not to retry the same [PLMN, DNN] automatically,
implementation option). No Back-off timer is sent (out of scope).

### 4.3 Inputs read from SmContextCreateData (TS 29.502 §6.1.6.2.2)

| Message | IE Name | Type | Presence | TS Reference |
|---------|---------|------|----------|--------------|
| SmContextCreateData | `supi` | Supi | C (always present from this AMF) | TS 29.502 §6.1.6.2.2 |
| SmContextCreateData | `dnn` | Dnn (NI, optionally with OI) | C (present for initial request) | TS 29.502 §6.1.6.2.2; TS 29.571 |
| SmContextCreateData | `sNssai` | Snssai | C | TS 29.502 §6.1.6.2.2 (the SMF reads the key `snssai`; pre-existing, unchanged) |
| SmContextCreateData | `pduSessionId` | integer | C | TS 29.502 §6.1.6.2.2 |
| SmContextCreateData | `n1SmMsg` | RefToBinaryData | C | TS 29.502 §6.1.6.2.2 |
| SmContextCreateData | `hSmfUri` | Uri | absent on this path | TS 29.502 Table 6.1.6.2.2-1 |

## 5. Error cases

| Trigger | 5GMM/SM Cause | NF | Response |
|---------|--------------|-----|----------|
| dnnNI matches no configured IP pool | 5GSM #27 | SMF | 403 SmContextCreateError `DNN_NOT_SUPPORTED` + PDU SESSION ESTABLISHMENT REJECT; AMF relays it in DL NAS TRANSPORT |
| UDM: no sm-data entry for the S-NSSAI (GET #2 200 empty or 404) | 5GSM #27 | SMF | 403 `DNN_DENIED` + REJECT #27 (decided; the H-SMF maps this case to `SNSSAI_DENIED`/`SUBSCRIPTION_DENIED` + #33, see note below) |
| UDM: entries for the S-NSSAI without dnnNI and without `"*"` | 5GSM #27 | SMF | 403 `DNN_DENIED` + REJECT #27 |
| UDM 404 on both GETs (no sm-data for the SUPI) | 5GSM #27 | SMF | 403 `DNN_DENIED` + REJECT #27 (decided) |
| UDM transport error, timeout, 5xx, undecodable body | — | SMF | **Accept** with operator-default QoS; WARN log + failure metric (fail-open, D6) |
| peers.udm not configured | — | SMF | Accept, subscription check skipped |
| UE omitted DNN, AMF substitutes subscribed default which this SMF does not serve | 5GSM #27 | SMF | 403 `DNN_NOT_SUPPORTED` + REJECT #27 (same as row 1) |
| UE omitted DNN and no subscribed default exists (AMF sends empty `dnn`) | 5GSM #27 | SMF | Empty dnnNI matches no pool → 403 `DNN_NOT_SUPPORTED` + #27 (unreachable today: the AMF defaults an absent DNN to `internet`) |
| Home-routed request (`hSmfUri` present) | — | V-SMF / H-SMF | Unchanged; H-SMF rejects per its own mapping |

Note on the slice-not-subscribed case: TS 29.502 Table 6.1.7.3-1 also defines `SNSSAI_DENIED` ("does not
have the necessary subscription to access the SNSSAI") and TS 24.501 has #70 "missing or unknown DNN in a
slice". The decided mapping uses `DNN_DENIED` + #27 for every not-subscribed outcome on the non-roaming path,
which is spec-permitted (§6.4.1.4.1 lists #27; "typically indicates one of") but less precise than the
H-SMF. Decision: keep DNN_DENIED/#27 here (the request names a DNN the subscription does not grant on that slice).

## 6. NF interaction map

- `AMF → SMF: Nsmf_PDUSession_CreateSMContext (POST /nsmf-pdusession/v1/sm-contexts)` — operation
  `PostSmContexts`, `TS29502_Nsmf_PDUSession.yaml`; responses 201 `SmContextCreatedData`, 403
  `SmContextCreateError`.
- `SMF → UDM: Nudm_SDM_Get (GET /nudm-sdm/v2/{supi}/sm-data?dnn={dnn}&single-nssai={snssai})` — operation
  `GetSmData`, `TS29503_Nudm_SDM.yaml:764`; query `single-nssai` is `application/json` Snssai, `dnn` is Dnn.
  Byte-identical to today's request (`qos.go:58`).
- `SMF → UDM: Nudm_SDM_Get (GET /nudm-sdm/v2/{supi}/sm-data?single-nssai={snssai})` — only when GET #1 did
  not return the DNN. Note: TS 29.503 §6.1.3.8.1 describes the wildcard retrieval as the SMF putting the
  Wildcard DNN in the `dnn` query parameter (when the AMF indicated wildcard selection); querying without
  `dnn` is also valid (the parameter is optional) and returns the wildcard entry together with any others.
- `SMF → PCF: Npcf_SMPolicyControl_Create (POST /npcf-smpolicycontrol/v1/sm-policies)` — accept path only,
  unchanged.
- `SMF → UPF: PFCP Session Establishment (N4)` — accept path only, unchanged.
- AMF: no new SBI calls; `SMContextCreateError` relay already implemented (`nas.go:3184-3201`).

## 7. Implementation notes

### 7.1 Where (SMF `nf/smf/internal/server/`)

- `server.go` `handleCreateSMContext` (`:666`): insert the DNN authorization **after** the home-routed
  branch (`:764-771`) and **before** the IP pool lookup (`:773`). Replace the `internet` fallback
  (`:775-784`, including the `422 DNN_NOT_SERVED` branch) with the D3 reject. Use the matched pool's
  configured name for `ipv6Pools[...]` and `secondaryAuthRequired(...)` lookups. Decision: Session.DNN keeps the UE-supplied string (N1/N2/log bytes unchanged); the configured name is used only for pool lookups.
- Reuse `stripDNNOperatorID` (`hr_types.go:370`) and the case-insensitive pool lookup `hrPoolFor`
  (`hr_hsmf.go:426`); consider renaming it to a neutral `poolForDNN` since both paths use it.
- Subscription check: extend `fetchSubscribedQoS` (`qos.go:53`) or add a sibling returning
  `(q *subscribedQoS, decision, err)`; model GET #2 and the entry scan on `fetchHRSmData`
  (`hr_hsmf.go:464-556`), but with the non-roaming error policy: transport/5xx → fail-open (H-SMF fails
  closed with 500). Match `dnnConfigurations` keys case-insensitively against dnnNI; key `"*"` is the
  Wildcard DNN. Precedence: exact key in any entry > `"*"` > reject.
- QoS precedence stays **PCF override > UDM sm-data > operator default**;
  `qosSource` = `UDM_SUBSCRIPTION` for exact and wildcard matches.
- Reject writer: same shape as `passAssociationGate` (`restart_recovery.go:253-280`): PTI from octet 3 of
  `n1SmMsg`, `nas.WrapPDUSessionEstablishmentRejectBody(psi, pti, 27, nil)`, JSON body
  `{"error":{status,cause,detail},"n1SmMsg":<base64>}`, `Content-Type: application/json`, status 403.
  Reuse `causeDNNNotSupported` / `causeDNNDenied` / `n1smCauseMissingOrUnknownDNN` from `hr_types.go`
  (`:100`, `:124`). A shared helper with the association gate is welcome; the gate's own bytes (500 / #26)
  must not change.
- The establishment lock (`lockEstablishment`) and `releaseStaleSessions` run before the check
  (`:757-759`): a rejected re-establishment for an existing PSI therefore still releases the old session
  (TS 23.502 §4.3.2.2.1 step 1 semantics, unchanged).

### 7.2 Release paths (D9)

- `releaseSessionLocal` (`server.go:1810`): keep the `internet` fallback, documented as applying only to
  sessions restored from the store whose DNN is no longer configured (a new session can no longer exist
  without a pool).
- `secondary_auth.go:535-537`: remove the `internet` fallback in `rejectSecondaryAuth`; the pending session
  always has a matched pool after this change.

### 7.3 State / persistence

No new state, Redis keys or DB columns. On reject nothing is written to `smf_sessions`, no SEID/TEID is
consumed (allocation happens after the check, `server.go:826-827`), and the active-session gauge is not
touched.

### 7.4 Metrics

- `metrics.PDUSessionTotal.WithLabelValues("SMF", <dnn>, "REJECT")` on both rejects.. Decision: a DNN_NOT_SUPPORTED reject is labelled `dnn="unknown"` (bounded cardinality)
- Fail-open: e.g. `metrics.ProcedureTotal.WithLabelValues("SMF", "SmDataFetch", "FAILURE")` (name to
  confirm against `shared/observability` metric conventions).

### 7.5 Log line (reject)

`logging.NewProcedureLogger(ctx, "PduSessionEstablishment")`, fields: `nf=SMF`, `procedure=PduSessionEstablishment`,
`interface=Nsmf`, `direction=OUT`, `result=REJECT`, `cause=DNN_NOT_SUPPORTED|DNN_DENIED`, `cause_5gsm=27`,
`supi`, `pdu_session_id`, `dnn` (as received) and `dnn_ni`, `snssai_sst`/`snssai_sd`, `correlation_id`,
`spec_ref="TS 24.501 §6.4.1.4.1; TS 29.502 Table 6.1.7.3-1; TS 23.502 §4.3.2.2.1 step 4"`.
Fail-open WARN: `interface=N10`, `direction=IN`, `result=FAILURE`, `spec_ref="TS 29.503 §5.2.2.2"`.
Note the handler logger today uses `procedure=SmContextCreate` (`server.go:672`); build the reject line
from the base logger to avoid duplicate keys (slog JSON does not de-duplicate).

### 7.6 Release profile

Not gated by `shared/capability` / `release:` profile: rel17 and rel19 behave the same (the pre-fix
acceptance was a defect). Guard D10 with the existing golden tests
(`GOWORK=off go test ./nf/smf/internal/server/ -run 'Feature|Golden'`) plus a test asserting the GET #1 URL
is unchanged for an accepted session.

### 7.7 Encoding rules

- NAS (N1): the reject is built with `shared/nas` (TS 24.501 §8.3.3 V-format, 5 octets); the AMF wraps it
  in a ciphered DL NAS TRANSPORT (5GMM, `shared/nas`).
- NGAP (N2): only the AMF's existing DOWNLINK NAS TRANSPORT via `shared/ngap` (APER); no N2 SM info on reject.
- PFCP (N4): none on reject.

### 7.8 Tests to plan

Unit (`internal/server`): unknown DNN → 403 `DNN_NOT_SUPPORTED`, n1 `2E psi pti C3 1B`, no PFCP / PCF / pool
allocation; DNN with OI and mixed case → accepted; exact DNN; wildcard-only → accepted with the `"*"`
profile; exact + wildcard → exact profile; slice entries without DNN → `DNN_DENIED`; 404/404 →
`DNN_DENIED`; UDM 503 / connection refused → accepted, WARN + metric; no peers.udm → accepted. godog
feature under `nf/smf/tests/features/` (happy + both rejects). Live: UERANSIM UE with an unconfigured
`apn` → AMF log `SMF rejected PDU session establishment`, `cause_5gsm=27`.

## Conformance Notes — 2026-12-02

**Verdict**: CONFORMANT

### Findings
| # | Severity | Finding | TS Clause | Recommendation |
|---|----------|---------|-----------|----------------|
| 1 | INFO | Unknown DNN gives 403 DNN_NOT_SUPPORTED. Unsubscribed DNN gives 403 DNN_DENIED. Both carry the 5-octet PDU SESSION ESTABLISHMENT REJECT `2E PSI PTI C3 1B` (#27) with the PTI echoed. The checks run before IP, PCF, PFCP or secondary authentication; the tests assert that no resources are left. | TS 29.502 Table 6.1.7.3-1; TS 24.501 §6.4.1.4.1, §9.11.4.2 | none |
| 2 | INFO | The Wildcard DNN `"*"` accepts only a DNN that is configured on this SMF, and an exact entry takes priority over the wildcard. The Operator Identifier is stripped and matching ignores case. | TS 29.503 §6.1.6.2.8; TS 23.003 §9.1 | none |
| 3 | INFO | If the UDM fails (transport error, 5xx, other 4xx or a body that cannot be decoded), the SMF fails open (WARN + metric). This is documented as D6 and is allowed by local policy. | TS 23.502 §4.3.2.2.1 step 4 (local configuration) | Keep it documented |
| 4 | MINOR | Accepted sessions change on the wire: the sm-data GET now carries X-Correlation-Id, and a second slice-only GET is sent after a 404. N1/N2 and rel17 golden bytes are unchanged (tests pass). | TS 29.503 §5.2.2.2 | none |
| 5 | MINOR | SMF NF notes said unknown DNNs fall back to the internet pool. The release-path WARN uses the base logger without correlation_id. | — | Resolved: NF notes updated |
