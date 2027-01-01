<!-- tier: public -->
# Procedure: PDU Session Release — Nsmf_PDUSession_ReleaseSMContext (AMF → SMF)

**Spec:** TS 29.502 §5.2.2.4 (service operation), §6.1.3.3.4.3 (custom operation `release`), §6.1.6.2.6 (`SmContextReleaseData`), §6.1.6.3.8 (`Cause`), §6.1.7.3 (application errors) · TS 23.502 §4.3.4.2 steps 1c, 2, 3c; §4.2.2.3.2 steps 2–5a; §4.2.2.3.3 step 4 · TS 29.500 §5.2.7.2 (generic errors)
**Status:** Implemented. Checked by unit and functional tests and on a live UERANSIM stack.
**Primary NF:** SMF (producer). **Others:** AMF (consumer), PCF, UPF, H-SMF (home-routed only).

## 1. Overview

| Item | Value |
|---|---|
| 3GPP name | UE or network requested PDU Session Release (TS 23.502 §4.3.4.2), SM context release leg |
| Release | Rel-19 (TS 29.502 V19.8.0). The custom operation `POST .../release` is the only release operation TS 29.502 defines for an SM context |
| Trigger | The AMF decides that an SM context must go: UE or network deregistration, PDU session status mismatch, duplicate PDU session ID, end of a network-requested release, loss of the RAN or of the UE |
| Outcome | UE IP address/prefix freed, SM policy association terminated, N4 session deleted, SM context removed. The SMF sends **no signalling towards the 5G-AN and the UE** (TS 29.502 §5.2.2.4.1) |

The opposite direction, where the SMF releases the SM context on its own and tells the AMF, is the SM context status notification (Notify SM Context Status, TS 29.502 §5.2.2.5). No notification follows a ReleaseSMContext request.

**What changes.** Before this change the AMF used a non-standard `DELETE /sm-contexts/{ref}`. Now:

1. The SMF serves `POST /nsmf-pdusession/v1/sm-contexts/{smContextRef}/release`, whatever its release profile.
2. The AMF under the `rel19` profile uses it, with `cause` set per caller (§6).
3. The SMF keeps `DELETE` for one release as a deprecated alias with unchanged behaviour.

**What does not change.** The N4 code path (`sendPFCPSessionDeletion`) and its messages; the `rel17` AMF bytes; the N1/N2 legs of the release; the AMF's internal management route for releasing a PDU session, which is not an Nsmf operation.

## 2. Sequence diagram

M = mandatory, C = conditional.

```mermaid
sequenceDiagram
  participant AMF
  participant SMF as SMF (or V-SMF)
  participant PCF
  participant UPF as UPF (or V-UPF)
  participant HSMF as H-SMF

  Note over AMF: Release decided (see cause table)
  AMF->>SMF: [1, M] (Nsmf) POST /nsmf-pdusession/v1/sm-contexts/{ref}/release<br/>SmContextReleaseData {cause (C)}
  alt malformed body or unsupported media type
    SMF-->>AMF: [2b, C] 400 INVALID_MSG_FORMAT or 415 (nothing released)
  else unknown smContextRef
    SMF-->>AMF: [2b, C] 404 ProblemDetails CONTEXT_NOT_FOUND
    Note over AMF: Context already gone, no retry
  else known, non-roaming or local breakout
    Note over SMF: Free UE IP/prefix, remove SM context
    SMF->>PCF: [3, C] (Npcf) POST /npcf-smpolicycontrol/v1/sm-policies/{id}/delete
    PCF-->>SMF: 204
    SMF-->>AMF: [2a, M] 204 No Content
    SMF->>UPF: [4, C] (N4) PFCP Session Deletion Request (SEID), asynchronous
    UPF-->>SMF: PFCP Session Deletion Response (Cause)
  else known, home-routed (V-SMF)
    SMF->>UPF: [5, C] (N4) UL FAR DROP
    opt vsmfReleaseOnly absent or false
      SMF->>HSMF: [6, C] (N16) POST /nsmf-pdusession/v1/pdu-sessions/{ref}/release
      HSMF-->>SMF: 204
    end
    SMF->>UPF: [7, C] (N4) PFCP Session Deletion Request (V-UPF)
    UPF-->>SMF: PFCP Session Deletion Response (Cause)
    SMF-->>AMF: [2a, M] 204 No Content
  end
```

Fallback when a `rel19` AMF meets an older SMF of this project that has no `release` route:

```mermaid
sequenceDiagram
  participant AMF as AMF (rel19)
  participant SMF as Older SMF
  AMF->>SMF: POST .../sm-contexts/{ref}/release
  SMF-->>AMF: 404 text/plain (no such route) or 405
  Note over AMF: Not problem+json, so the route is missing
  AMF->>SMF: DELETE .../sm-contexts/{ref} (once)
  SMF-->>AMF: 204
```

## 3. Spec reference table

| Step | TS Reference | Message / Operation | Direction | Mandatory? |
|---|---|---|---|---|
| 1 | TS 29.502 §5.2.2.4.1 step 1; TS 23.502 §4.3.4.2 step 1c, §4.2.2.3.2 step 2 | Nsmf_PDUSession_ReleaseSMContext Request | AMF→SMF | Yes |
| 2a | TS 29.502 §5.2.2.4.1 step 2a; TS 23.502 §4.3.4.2 step 3c | 204, or 200 with `SmContextReleasedData` | SMF→AMF | Yes (204 here) |
| 2b | TS 29.502 §5.2.2.4.1 step 2b | 4xx/5xx with `ProblemDetails`, or 307/308 | SMF→AMF | On failure |
| 3 | TS 23.502 §4.2.2.3.2 step 5a; TS 29.512 §4.2.5.2 | Npcf_SMPolicyControl_Delete | SMF→PCF | If an association exists |
| 4 | TS 23.502 §4.3.4.2 steps 2a–2b; TS 29.244 §7.5.6 | PFCP Session Deletion Request/Response | SMF↔UPF | Unless the UPF no longer holds the session |
| 5 | TS 23.502 §4.3.4.3; TS 29.244 §7.5.4.3 | PFCP Session Modification (UL FAR DROP) | V-SMF→V-UPF | Home-routed only |
| 6 | TS 23.502 §4.2.2.3.2 step 2; TS 29.502 §5.2.2.9 | Nsmf_PDUSession_Release | V-SMF→H-SMF | Home-routed, and not `vsmfReleaseOnly` |
| 7 | TS 23.502 §4.2.2.3.2 step 4 | PFCP Session Deletion | V-SMF→V-UPF | Home-routed only |

Step 3c in the TS follows the N4 release. Here the non-roaming N4 deletion is asynchronous, so the 204 does not wait for the UPF. This is existing behaviour and stays as it is.

## 4. Request IEs — `SmContextReleaseData` (TS 29.502 §6.1.6.2.6)

The body as a whole is conditional, cardinality 0..1. Every attribute is 0..1.

| IE | Type | P | Meaning | AMF sends | SMF does |
|---|---|---|---|---|---|
| `cause` | `Cause` | C | Consumer's cause; present "if the information is available" | Yes, per §6 | Logs it |
| `ngApCause` | `NgApCause` | C | NGAP cause, if available | No (gap) | Accepts, ignores |
| `5gMmCauseValue` | `5GMmCause` | C | Release due to a 5GMM failure; value received from the UE | No (gap) | Accepts, ignores |
| `ueLocation` | `UserLocation` | C | UE location, if available | No (gap) | Accepts, ignores |
| `ueTimeZone` | `TimeZone` | C | UE time zone, if available | No (gap) | Accepts, ignores |
| `addUeLocation` | `UserLocation` | O | Last known 3GPP location for non-3GPP access | No | Accepts, ignores |
| `vsmfReleaseOnly` | boolean | C | Release in the V-SMF only (default false) | No | Home-routed V-SMF: no N16 signalling. Otherwise ignored |
| `ismfReleaseOnly` | boolean | C | Release in the I-SMF only (default false; feature DTSSA) | No | Ignored, there is no I-SMF role |
| `n2SmInfo` | `RefToBinaryData` | C | N2 SM information from the AN (secondary RAT usage) | No | Logged, not processed |
| `n2SmInfoType` | `N2SmInfoType` | C | Present with `n2SmInfo` | No | Logged, not processed |

Encoding rules:

- **Media types:** `application/json`, or `multipart/related` with a `jsonData` part (`application/json`) and `binaryDataN2SmInformation` (`application/vnd.3gpp.ngap`).
- **Empty body:** valid, equal to an object with no attributes. No `Content-Type` is needed.
- **Unknown attributes** are discarded (TS 29.500 §5.2.7.2). A known attribute with the wrong JSON type is a malformed body.
- **Unknown `cause` string:** accepted and logged. `Cause` is an extensible enumeration in the OpenAPI.
- **AMF without a cause:** sends `{}` as `application/json`. It never sends an empty or invented `cause`.

## 5. Responses and errors

### 5.1 SMF, `POST .../release`

| Trigger | Status | `cause` | SM context |
|---|---|---|---|
| Known ref | 204 No Content | — | Released |
| Known ref, removed by a concurrent local release | 204 | — | Already released |
| Unknown ref | 404 `application/problem+json` | `CONTEXT_NOT_FOUND` | — |
| Malformed JSON or multipart, no JSON part, wrong attribute type | 400 `ProblemDetails` | `INVALID_MSG_FORMAT` | **Kept** |
| Body with another or no media type | 415 `ProblemDetails` | None (TS 29.500 names no cause for 415) | **Kept** |
| Body over the size limit | 413 `ProblemDetails` | `MAX_JSON_SIZE_EXCEEDED` for `application/json` only, otherwise none | **Kept** |
| PCF, H-SMF or UPF leg fails | 204 | — | Released locally, failure logged |

- The body is checked before the lookup, so a rejected request never releases anything.
- 200 with `SmContextReleasedData` (`smallDataRateStatus`, `apnRateStatus`) depends on features this SMF does not support (Table 6.1.3.3.4.3.2-2 NOTE 2). It is never sent.
- `CONTEXT_NOT_FOUND` comes from Table 6.1.7.3-1. The response table of the operation itself lists no application error.

### 5.2 SMF, deprecated `DELETE /sm-contexts/{ref}`

Unchanged: 204 for a known **and** for an unknown ref, body ignored. Each use logs a deprecation warning.

### 5.3 AMF, answer to the POST

| Answer | AMF result | DELETE retry |
|---|---|---|
| 204 or 200 | Success; a 200 body is ignored | No |
| 307/308 | Followed by the shared redirect policy, method and body kept | No |
| 404 `application/problem+json` | "SM context not found": already gone, callers treat it as released | No |
| 404 `application/problem+json`, `cause` = `RESOURCE_URI_STRUCTURE_NOT_FOUND` | Error: the peer has no such route, the context may still exist | No |
| 404 with any other or no media type | Route missing on an older SMF | **Once** |
| 405 | Route missing on an older SMF | **Once** |
| Other 4xx/5xx, transport error, timeout | Error returned to the caller | No |

- `RESOURCE_URI_STRUCTURE_NOT_FOUND` (TS 29.500 Table 5.2.7.2-1) must not count as "already gone", or the SM context would be orphaned silently. `DELETE` is not tried because an SMF that answers this way is not an older SMF of this project.
- The retry shares the caller's context and deadline. Nothing is remembered between calls, so an upgraded SMF is used at once.
- The DELETE answer is handled as today: 200/204 success, 404 "SM context not found", anything else an error.

## 6. `cause` per AMF caller

Rule: send a value only if its description in TS 29.502 Table 6.1.6.3.8-1 truly fits the case. Otherwise omit the IE.

| # | Caller (`nf/amf/...`) | Trigger | `cause` | Reason |
|---|---|---|---|---|
| a1 | `internal/nas/nas.go: releaseInactivePDUSessions` (Service Request and registration) | UE reports the PSI inactive, the AMF holds it active | `PDU_SESSION_STATUS_MISMATCH` | "mismatch of PDU Session status between UE and AMF" |
| a2 | `nas.go: completeNetworkPDUSessionRelease`, reason `UE_PDU_SESSION_STATUS_INACTIVE` | Same, while a network release was in flight | `PDU_SESSION_STATUS_MISMATCH` | Same. Takes precedence over c1 |
| b | `nas.go`, establishment request for an active PSI | UE requests a session with a PSI already in use | `REL_DUE_TO_DUPLICATE_SESSION_ID` | "UE request to establish a new PDU session with an identical PDU session Id" |
| c1 | `nas.go: completeNetworkPDUSessionRelease`, 5GSM cause 39 | Release with "reactivation requested", also when it ends by guard timer or locally | `REL_DUE_TO_REACTIVATION` | "Release due to PDU session reactivation" |
| c2 | Same, any other 5GSM cause (36) | Operator release | omitted | No value for an operator decision |
| d1 | `internal/nas/udm_dereg.go: releaseSMContexts`, `SUBSCRIPTION_WITHDRAWN` | UDM withdraws the subscription | `REL_DUE_TO_SUBSCRIPTION_CHANGE` | "UE subscription changes, triggered ... by the AMF" |
| d2 | Same, any other deregistration reason | For example `REREGISTRATION_REQUIRED` | omitted | Does not state a subscription change |
| d3 | `nas.go: completeNWDeregistration` | Network deregistration accepted or timed out | omitted | Reason not known at this point (see below) |
| e1 | `nas.go`, UE-initiated deregistration | UE deregisters | omitted | No value for deregistration |
| e2 | `nas.go`, UE-initiated PDU session release | UE releases the session | omitted | No value for a UE request |
| e3 | `nas.go: releaseDisplacedContext` | New registration replaces a stale UE context | omitted | No new PDU session was requested, so "duplicate session" is wrong |
| e4 | `cmd/amf/main.go`, startup purge | AMF restarted, stored contexts purged | omitted | `REL_DUE_TO_NETWORK_FAILURE` describes a rejected request |
| e5 | `cmd/amf/main.go`, setup-failure handler | gNB reports the session in its failed-to-setup list | omitted | The right IE is `ngApCause`. `INSUFFICIENT_UP_RESOURCES` would be a guess |
| e6 | `cmd/amf/main.go`, gNB disconnect handler | SCTP association lost | omitted | `5G_AN_NOT_RESPONDING` needs an unanswered network request |
| e7 | `cmd/amf/main.go: removeUEContext` | Implicit detach timer expired | omitted | No value for an unreachable UE |

`REL_DUE_TO_UNSPECIFIED_REASON` is not used as a filler: omitting a conditional IE says the same.

**d3, possible refinement.** When the deregistration follows a failed or revoked slice authentication (5GMM cause 62), `REL_DUE_TO_SLICE_NOT_AUTHORIZED` would fit. The teardown function does not receive the reason today, so the IE is omitted and this is listed as a gap.

## 7. Mixed releases

"New" means a build with this change. The SMF profile has no influence.

| AMF | SMF | Wire behaviour |
|---|---|---|
| New, `rel19` | New | `POST .../release`; an unknown ref gives a visible 404 |
| New, `rel19` | Older | `POST`, then 404 text/plain or 405, then one `DELETE` |
| New, `rel17` or no profile | New | `DELETE` alias, byte-identical to today |
| New, `rel17` or no profile | Older | `DELETE`, byte-identical to today |
| Older, any profile | New | `DELETE` alias |
| Older, any profile | Older | `DELETE` (today) |

A `rel17` AMF keeps the non-standard `DELETE`, so it cannot release an SM context at a third-party SMF, even a Rel-17 one: `POST .../release` is the 3GPP operation there too. Use the `rel19` profile for that case.

## 8. NF interaction map

- `AMF → SMF: Nsmf_PDUSession_ReleaseSMContext (POST /nsmf-pdusession/v1/sm-contexts/{smContextRef}/release)`
- `SMF → PCF: Npcf_SMPolicyControl_Delete (POST /npcf-smpolicycontrol/v1/sm-policies/{smPolicyId}/delete)`
- `V-SMF → H-SMF: Nsmf_PDUSession_Release (POST /nsmf-pdusession/v1/pdu-sessions/{pduSessionRef}/release)`
- `SMF → UPF: PFCP Session Deletion (N4)`

## 9. Implementation notes

**SMF (`nf/smf/internal/server/`)**
- Register the route next to the existing `modify` route. Both release handlers call `releaseSessionLocal(ctx, ref, sess, true)`, which already frees addresses, deletes the SM policy and drives N4. `sendPFCPSessionDeletion` is not edited.
- `vsmfReleaseOnly`: `sendN4=false` is **not** the right switch, because it also skips the V-UPF deletion. Only the N16 leg of `vsmfReleaseHome` must be skipped; UL DROP and V-UPF deletion still run. The skip must also hold when a UE-initiated release is in progress and the cleanup is deferred.
- No profile gating on the receiving side. No Redis key or DB column changes.
- The `problem` helper always writes a `cause` member. For the 415, leave the member out instead of sending an empty string.

**AMF (`nf/amf/cmd/amf/`, `nf/amf/internal/nas/`)**
- `HTTPSMFClient` chooses POST or DELETE with `features.SpecLiteral(profile)`; a nil profile counts as `rel17`.
- Pitfall: callers reach the client through **anonymous interface type assertions** (`h.sender.(interface{ DeleteSMContext(...) })`). If the method signature changes, a missed assertion still compiles and silently stops releasing SM contexts. Change every assertion, `NGAPSenderWithSMF` and the test fakes together, preferably through one named interface.
- `pendingReleaseState` holds no 5GSM cause today. Case c1 needs it on every path that creates an entry: `armReleaseGuard`, and `releaseLocally` when paging expires or the command cannot be sent. The pending entry of the UE context is cleared before `releaseLocally` runs, so pass the cause explicitly.
- `releaseSMContexts` is shared by d1, d2 and d3; the caller passes the cause.
- Log lines of these paths that cite TS 29.502 §5.2.2.3.3 should cite §5.2.2.4.

**Encoding:** SBI is JSON over HTTP/2 with mTLS. PFCP uses `go-pfcp`, unchanged. No NGAP or NAS message changes.

### Log fields

| Field | SMF | AMF |
|---|---|---|
| `procedure` | `PduSessionRelease` | `PduSessionRelease` in the SMF client; callers keep their own |
| `interface` / `direction` | `Nsmf` / `IN` | `Nsmf` / `OUT` |
| `spec_ref` | `TS 29.502 §5.2.2.4` | `TS 29.502 §5.2.2.4` |
| `cause` | Received value, unknown ones included; absent if not sent | Sent value; absent if omitted |
| `http_route` | `POST release` or `DELETE (deprecated)` | `POST release`, `DELETE`, or `DELETE (fallback)` |
| `result` | `OK` / `REJECT` | `OK` / `FAILURE` |
| Others | `correlation_id`, `supi`, `pdu_session_id`, `seid`, `vsmf_release_only` | `correlation_id`, `smContextRef`, `http_status` |

The deprecated alias and the AMF fallback log at WARN.

### Metrics

`fivegc_procedure_total{procedure="PduSessionRelease"}`:

| `nf` | `result` | Counted when |
|---|---|---|
| `SMF` | `OK` | A release is answered 204 (POST or deprecated `DELETE`) |
| `SMF` | `REJECT` | The POST is answered 400, 404, 413 or 415 |
| `AMF` | `OK` | The SMF released the context or reports it unknown |
| `AMF` | `FAILURE` | Any other answer, or no answer |

## 10. Test plan

| Level | Cases |
|---|---|
| SMF unit | 204 with JSON, `{}`, no body and multipart; N2 part logged only; unknown `cause` accepted; 404 `CONTEXT_NOT_FOUND` as problem+json; 400 and 415 leave the session in place; exactly one PFCP deletion and one PCF delete; `DELETE` alias still gives 204 for an unknown ref |
| SMF unit, home-routed | `vsmfReleaseOnly=true`: no N16 request, V-UPF deletion sent; false or absent: N16 sent; `ismfReleaseOnly` ignored; `vsmfReleaseOnly` on a non-roaming session ignored |
| AMF unit | Every row of §5.3, checking the number and method of requests; no caching between two calls; body kept across 307/308 |
| AMF unit, callers | Every row of §6, checking `cause` or its absence; a2 wins over c1; c1 by Release Complete, guard timer and paging expiry |
| Golden (AMF) | `rel17` and nil profile: `DELETE` request bytes frozen; `rel19`: POST with and without `cause` |
| BDD | Deregistration releases each session with POST; status mismatch carries its cause; unknown ref is tolerated; older SMF fallback; older AMF against new SMF |
| Integration | UERANSIM: deregister and release; the capture shows `POST .../release`, 204, and one PFCP Session Deletion per session |

## 11. Known gaps

- The AMF does not send `ueLocation`, `ueTimeZone`, `ngApCause` or `5gMmCauseValue`. They are conditional: TS 29.502 §6.1.6.2.6 expects them when available. The NGAP cause is available in the gNB failure transfer (e5), but `handlePDUSessionResourceSetupResponse` in `nf/amf/internal/ngap/ngap.go` passes only the SM context reference to the release.
- The AMF drops the N2 transfers of the PDU Session Resource Release Response (`handlePDUSessionResourceReleaseResponse`, same file) and never sends `n2SmInfo`.
- The duplicate PDU session ID cause (case b) does not look at the NAS Request type, so an "existing PDU session" request for an active PSI is also reported as a duplicate.
- Secondary RAT usage data in `n2SmInfo` is logged, not processed.
- `REL_DUE_TO_PS_TO_CS_HO` is not relayed to the PCF or the H-SMF as TS 29.502 §5.2.2.4.1 requires; 5G-SRVCC is not supported.
- No I-SMF role, and no 200 with rate control status.
- Case d3 does not tell slice authorisation failure apart from other reasons.
- For a non-roaming UE-initiated release (e2), TS 23.502 §4.3.4.2 step 1a uses Nsmf_PDUSession_UpdateSMContext with the N1 SM container. This AMF builds the Release Command itself and releases the SM context directly. This change does not alter that.
- The deprecated `DELETE` alias is to be removed one release after this change, together with the AMF fallback.

## Conformance Notes — 2026-12-26

**Verdict**: INFORMATIONAL (no blocker). Checked against TS 29.502 V19.8.0, TS 29.500 V19.7.1 and the Rel-19 OpenAPI, by code review and unit/functional tests. No live capture was checked.

Conformant: method, URI and media types; 204/400/404/415; every `cause` value in §6 against Table 6.1.6.3.8-1, and the omissions; `vsmfReleaseOnly` (no N16, V-UPF still released); no N1/N2 signalling from the SMF release path; `rel17` DELETE unchanged; `sendPFCPSessionDeletion` unchanged.

Since this review, finding 1 is fixed (413 row in §5.1), finding 5 is resolved (Status line), and findings 2 to 4 are recorded in §11.

### Findings
| # | Severity | Finding | TS Clause | Recommendation |
|---|----------|---------|-----------|----------------|
| 1 | WARN | The SMF answers an oversized body with 413 and no `cause`, on the ground that none is defined. `MAX_JSON_SIZE_EXCEEDED` is defined for 413. §5.1 does not list the 413 | TS 29.500 Table 5.2.7.2-1; TS 29.502 §5.2.2.4.1 step 2b | Send `MAX_JSON_SIZE_EXCEEDED` for a JSON body; correct the code comment; add the row to §5.1 |
| 2 | WARN | §11 understates the conditional IEs: they "shall be present" when available. In e5 the gNB's failure transfer carries the NGAP cause, but the callback passes only the SM context reference | TS 29.502 §6.1.6.2.6 | Pass the NGAP cause to the release and send `ngApCause` |
| 3 | INFO | §11 covers `n2SmInfo` only at the SMF. The AMF also drops the transfers of the PDU Session Resource Release Response and never sends `n2SmInfo` | TS 29.502 §6.1.6.2.6 | List as an AMF gap |
| 4 | INFO | Case b does not look at the Request type, so an "existing PDU session" request for an active PSI would also be released as a duplicate. The release itself predates this change | TS 29.502 Table 6.1.6.3.8-1; TS 24.501 §9.11.3.47 | Limit the cause to an initial request |
| 5 | INFO | The Status line at the top still says "not implemented yet" | — | Update when the change is committed |
