<!-- tier: public -->
# Features

What ClaudIA 5GC does, how to try each feature, and its known limits. Commands assume the
stack is running (`make up-obs`, or `make ueransim` for core + gNB + UE) — see
[`getting-started.md`](getting-started.md). Per-NF completeness is in
[`implementation-status.md`](implementation-status.md); settings are in
[`configuration.md`](configuration.md).

Each feature lists: what it does · the 3GPP reference · how to try it · limits.

## Registration & security

### UE registration and authentication
- **What**: Initial Registration with SUCI→SUPI resolution, 5G-AKA mutual authentication, NAS security mode and a Registration Accept carrying a GUTI and periodic-update timer.
- **Spec**: TS 23.502 §4.2.2.2.2, TS 33.501 §6.1.3.2.
- **Try**: `make ueransim`, then `docker exec ueransim-ue nr-cli imsi-001010000000001 --dump` → `MM-REGISTERED/NORMAL-SERVICE`.
- **Limits**: authentication re-synchronisation edge cases are partial.

### EAP-AKA′ primary authentication
- **What**: EAP-AKA′ as an alternative to 5G-AKA, run between AMF, AUSF and UDM.
- **Spec**: TS 33.501 §6.1.3.1, RFC 5448.

### SUCI concealment (Profile A)
- **What**: SUPI deconcealment with X25519 ECIES; the null scheme is the default.
- **Spec**: TS 33.501 §6.12, Annex C.3.
- **Try**: `make ueransim-profile-a` (clean up with `make ueransim-profile-a-down`).
- **Limits**: development key pair only.

### Slice-specific authentication (NSSAA)
- **What**: EAP-based authentication per network slice, relayed through the AUSF to a simulated AAA server (control plane).
- **Spec**: TS 23.502 §4.2.9.

### Deregistration
- **What**: UE- and network-initiated deregistration, including PDU-session teardown, UDM context cleanup and NGAP release. Network-initiated deregistration asks the UE to re-register automatically ("re-registration required").
- **Spec**: TS 23.502 §4.2.2.3.
- **Try**: `curl -X DELETE http://localhost:9002/amf/v1/ue-contexts/$SUPI`, or Portal → Sessions → force deregister.
- **Limits**: automatic UE re-registration needs the patched UERANSIM image built by this repo.

### Subscription changes applied to registered UEs
- **What**: when the UDM notifies a change of access and mobility data, the AMF re-reads it and applies it: the UE aggregate maximum bit rate is sent to the gNB; a changed slice subscription is sent to the UE with a Configuration Update Command and sessions on removed slices are released; a UE with NR restricted or with no slice left is de-registered. A CM-IDLE UE gets the change at its next contact. `rel19` release profile only.
- **Spec**: TS 23.502 §4.5.1, §4.2.4.2; TS 29.503 §5.2.2.5.2.
- **Limits**: the notification is triggered through the UDM's internal data-change endpoint (the portal does not call it). Live-validated for a bit rate change and the removal of one slice; slice-specific authentication, RAT restriction, CM-IDLE delivery and an empty subscription are covered by automated tests only. Restrictions are not passed on to the gNB.

### AMF overload control
- **What**: when too many initial messages arrive in a time window, the AMF asks the gNBs to restrict signalling (Overload Start / Stop) and answers new registrations with a congestion reject (5GMM cause #22) and a back-off timer (T3346). Emergency, high priority and mobile-terminated access and already connected UEs are not rejected. Off by default.
- **Spec**: TS 38.413 §8.7.7, §8.7.8; TS 23.501 §5.19; TS 24.501 §5.3.9.
- **Try**: set `overload_control.start_threshold` in the AMF config (see [`configuration.md`](configuration.md)) and restart the AMF.
- **Limits**: the load measure is the message count only; no per-slice or per-DNN congestion control. The bundled simulator does not apply the gNB restriction or the back-off value.

### UE context transfer (inter-AMF)
- **What**: the old-AMF side of UE context transfer over `Namf_Communication`.
- **Spec**: TS 29.518 §5.3.2.
- **Limits**: no registration-request integrity replay and no registration-status-update consumer.

## Sessions & QoS

### PDU session establishment and release
- **What**: UE-requested session set-up (IP allocation, N4 session install, N2 resource set-up, N1 Accept) and release, plus network-initiated release.
- **Spec**: TS 23.502 §4.3.2, §4.3.4.
- **Try**:
  ```bash
  docker exec ueransim-ue nr-cli imsi-001010000000001 -e "ps-establish default internet"
  docker exec ueransim-ue nr-cli imsi-001010000000001 -e "ps-release 1"
  ```
  then `ping -I uesimtun0 172.30.3.100` from the UE container.
- **SM context status notification**: when the SMF releases an SM context on its own (for example after a user-plane outage), it notifies the AMF, which drops the PDU session (`rel19` release profile).
- **SM context release**: the AMF releases it at the SMF with `POST /nsmf-pdusession/v1/sm-contexts/{ref}/release` and a release cause; with the `rel17` release profile it keeps the legacy `DELETE`. Details: [PduSessionRelease](procedures/PduSessionRelease.md).

### PDU session modification (QoS)
- **What**: UE-requested and network-initiated 5QI / AMBR changes across SMF, PCF, UPF and AMF.
- **Spec**: TS 23.502 §4.3.3.2, TS 23.501 §5.7, TS 29.512 §5.2.2.3.
- **Try**: `curl -s --http2 --cacert pki/ca.crt --cert pki/amf.crt --key pki/amf.key -X POST https://localhost:8004/nsmf-management/v1/sessions/1/qos -H 'Content-Type: application/json' -d '{"5qi":7,"reason":"upgrade"}'`
- **Note**: 5QI precedence is PCF override > subscription (UDM) > operator default.

### QoS policy enforcement
- **What**: PCF authorises 5QI and Session-AMBR; the SMF installs them in the UPF as QERs.
- **Spec**: TS 23.501 §5.7, TS 29.512, TS 29.244 §7.5.2.5.
- **Try**: `curl -s --http2 --cacert pki/ca.crt --cert pki/amf.crt --key pki/amf.key https://localhost:8004/nsmf-management/v1/sessions | jq`

### Session-AMBR enforcement
- **What**: the UPF polices uplink and downlink to the Session-AMBR (token-bucket, drop-based) using several QERs per session.
- **Spec**: TS 23.501 §5.7.1.8, TS 29.244 §5.4.4.
- **Try**: `iperf3` UDP above the AMBR is delivered at roughly the AMBR; `fivegc_upf_packet_drops_total{reason="qer_mbr_exceeded"}` rises. Tune with `qos.mbr_enforcement` / `qos.burst_ms` in the UPF config.
- **Limits**: drop-based policing (TCP reaches roughly 50–80 % of the AMBR); GBR is not guaranteed.

### Per slice/DNN Session-AMBR
- **What**: the subscribed Session-AMBR is stored per (S-NSSAI, DNN) in the UDR and edited from the portal (Slices → *Session-AMBR* tab, with revert and "apply to active sessions").
- **Spec**: TS 23.501 §5.7.2.6, TS 29.503 §6.1.6.2.9.
- **Limits**: the SMF applies whole Mbps; changes take effect on the next session (or via "apply").

### Network slicing
- **What**: Allowed-NSSAI computation via the NSSF with per-UE subscription checks. Four development slices: internet (1/000001), gold (1/000002), silver (2/000001), bronze (3/000001). A PDU session on an unauthorised slice is rejected (5GMM cause #90), never moved silently.
- **Spec**: TS 23.501 §5.15, TS 29.531.
- **Try**: `make ueransim-slices`, then `make test-slices` (suite T0–T9).
- **Limits**: a new slice also needs adding to the UE's configured NSSAI and to the operator config — see [`configuration.md`](configuration.md).

### DNN subnet isolation and IPv6
- **What**: per-DNN UE IP pools, dedicated N6 networks and one TUN per DNN. IPv6 and IPv4v6 sessions get a delegated `/64`, router advertisements from the UPF and IPv6 egress to N6.
- **Spec**: TS 23.501 §5.6.5, §5.8.2.2.
- **Try**: add a DNN in Portal → Network Slices; IPv6 sessions via `nr-cli … ps-establish IPv6 <dnn>` on the patched UERANSIM image.

### Secondary authentication (DN-AAA)
- **What**: for DNNs flagged `secondary_auth`, the SMF acts as EAP authenticator during establishment against a simulated in-core DN-AAA; failure rejects the session with 5GSM cause #29.
- **Spec**: TS 23.501 §5.6.6, TS 23.502 §4.3.2.3.
- **Limits**: DN-AAA is simulated; stock UERANSIM does not answer the EAP exchange.

## Policy

### URSP policy delivery
- **What**: UE Route Selection Policy delivered through UE policy delivery (DL NAS Transport, MANAGE UE POLICY COMMAND). The PCF sends it through the AMF and supervises the answer of the UE. Push on demand, per subscriber. Off by default.
- **Spec**: TS 23.502 §4.2.4.3, TS 24.526, TS 29.525, TS 29.518, TS 24.501 Annex D.
- **Try**: `make validate-ursp`, or `curl -X POST http://localhost:9002/amf/v1/ue-contexts/$SUPI/push-policies`; or Portal → Policies.
- **Limits**: enable it with `URSP_ENABLED=true` on the AMF; stock UERANSIM has no URSP support, use the patched image (`make ueransim-ursp`). AMF and PCF can be upgraded in any order; a rule that cannot be encoded as configured is left out with a warning.

### Network-triggered additional PDU session
- **What**: the network steers a UE to open an additional session by delivering a URSP rule plus a DNN-scoped QoS override.
- **Spec**: TS 23.503 §6.6.2, TS 23.502 §4.3.2.2.1.
- **Try**: Portal → QoS → *NW-Triggered PDU Session*, or `POST /api/v1/qos/nw-sessions` on the portal.

### UE configuration update
- **What**: UE Configuration Update command and policy delivery, triggered per UE from Portal → Policies.
- **Spec**: TS 24.501 §8.2.19.

### AM policy association and service-area restriction
- **What**: access-and-mobility policy association with the PCF and service-area restrictions applied at registration.
- **Spec**: TS 29.507, TS 23.501 §5.3.4.

## Mobility

### Xn handover
- **What**: gNB-to-gNB handover with Path Switch through the AMF and SMF, including NH/NCC key chaining and the user-plane downlink switch at the UPF.
- **Spec**: TS 23.502 §4.9.1.2, TS 38.413 §8.4, TS 33.501 §6.9.2.
- **Try**: `make handover-test` (PacketRusher) or Portal → PacketRusher; clean up with `make handover-down`.

### N2 handover
- **What**: source/target gNB handover through the AMF (preparation, command, notify) with SMF involvement and user-plane switch.
- **Spec**: TS 23.502 §4.9.1.3.
- **Try**: `make handover-n2-test` or Portal → PacketRusher → N2.
- **Failures**: a rejected or aborted preparation gives one answer to the source gNB and releases the target; the UE and its sessions stay on the source.
- **Limits**: indirect data forwarding, End Marker and HANDOVER CANCEL are not implemented.

### Paging and network-triggered service request
- **What**: a downlink-data trigger makes the AMF page a CM-IDLE UE; the UE answers with a Service Request and the user plane is restored.
- **Spec**: TS 23.502 §4.2.3.3, TS 38.413 §9.2.8.
- **Limits**: the UPF buffers downlink per session in a bounded FIFO (configurable); the Service Accept does not yet carry the re-activation result.

### UE-triggered service request
- **What**: a CM-IDLE UE with pending uplink data re-activates its PDU sessions; Service Accept carries the PDU-session status and re-activation result.
- **Spec**: TS 23.502 §4.2.3.2, TS 24.501 §5.6.1.
- **Limits**: requires the patched UERANSIM gNB.

## Messaging & warnings

### SMS over NAS (SMSF)
- **What**: MO/MT SMS carried in NAS, anchored by the SMSF, with a loopback echo destination.
- **Spec**: TS 23.502 §4.13, TS 29.540.
- **Limits**: UERANSIM has no SMS-over-NAS support, so there is no live UE leg.

### Public Warning System
- **What**: ETWS/CMAS-style broadcast (NGAP Write-Replace Warning, PWS Cancel) to every connected gNB, with the portal acting as the cell-broadcast centre. Alphabet and language selection follow TS 23.038.
- **Spec**: TS 23.041, TS 38.413 §8.9.
- **Try**: Portal → Public Warning, or `curl -X POST http://localhost:9002/amf/v1/pws/broadcast -H 'Content-Type: application/json' -d '{"messageIdentifier":4370,"serialNumber":1,"messageText":"Test alert"}'`.

## Exposure & location

### Binding Support Function (BSF)
- **What**: registry of which PCF serves which PDU session; the PCF registers and deregisters bindings automatically, consumers discover the serving PCF by UE IP.
- **Spec**: TS 29.521 §5. Port 8010.

### Network Exposure Function (NEF)
- **What**: northbound API for an Application Function to request QoS for a UE flow (`AsSessionWithQoS`), OAuth2-protected, mapped onto PCF policy authorization via BSF discovery.
- **Spec**: TS 29.522 §4.4.13, TS 29.514. Port 8011.
- **Limits**: no live AF in the lab; exercised with mocks.

### UE location (LMF)
- **What**: `Nlmf_Location` positioning with automatic method selection and fallback: Cell-ID, E-CID over NRPPa, and A-GNSS over LPP. Supports periodic and area-of-interest event subscriptions and cancel. Under the `rel19` release profile, `DetermineLocation` can also activate periodic or area-triggered deferred location reported to an HTTPS callback. Positions appear on Portal → UE Location.
- **Spec**: TS 29.572, TS 23.273, TS 38.455, TS 37.355. Port 8012.
- **Try**: `make ueransim`, then `curl -sk --cert pki/smf.crt --key pki/smf.key --cacert pki/ca.crt -X POST https://localhost:8012/nlmf-loc/v1/determine-location -H 'Content-Type: application/json' -d '{"supi":"'$SUPI'","req5gsLoc":true,"reqCurrentLoc":true}'`; patched-UERANSIM checks: `bash scripts/validate-ueransim-mod.sh location|gnss`.
- **Limits**: Cell-ID coordinates are synthesised around the configured cell position; GMLC interface not implemented.

## User plane & operations

### Usage reporting (URR)
- **What**: the SMF installs usage reporting rules; the UPF counts per-session volume and duration and sends PFCP Session Report Requests on volume-threshold and periodic triggers — the hook point for charging.
- **Spec**: TS 29.244 §5.2.2.4, §7.5.5.

### PFCP node-level recovery
- **What**: the SMF supervises the UPF with Association Setup and heartbeats. After a UPF restart, or once the UPF is reachable again after an outage, it releases the affected sessions so UEs (idle ones are paged) re-establish them. New sessions are refused while the UPF is not associated.
- **Spec**: TS 29.244 §6.2, TS 23.007 §19A.
- **Try**: `make ueransim UE_COUNT=1`, then `SERVICES=upf make services-restart-check`.
- **Limits**: sessions are released, not restored.

### Downlink checksum repair
- **What**: the UPF fixes wrong TCP/UDP checksums on the downlink path (seen on Docker Desktop for Mac). On by default via `n6.l4_checksum_repair`.
- **Spec**: TS 29.281 §5; RFC 1071.

### Throughput benchmarking
- **What**: bench tooling and a tuned zero-allocation GTP-U datapath. Headline figures are in [`performance/summary.md`](performance/summary.md).
- **Try**: `make perf-up`, then `make perf-dn` / `make perf-multi-ue` / `make perf-bench`.

### Control-plane load and soak testing
- **What**: test tooling that registers many simulated UEs with a PDU session (load) or keeps them cycling for hours (soak), and reports latency, failures, leftover contexts and resource growth. Method and results are in the [members documentation](https://www.claudia5gc.dev/docs/members/).
- **Try**: `make up-obs MCP=on && make ran-up RAN=packetrusher PR_SCENARIO=none`, then `make load-test` or `make soak-test`; `make load-test-cleanup` after a killed run.
- **Limits**: a capacity check on one host with a simulator, not a conformance check.

### SBI feature negotiation
- **What**: AMF, SMF, AUSF, UDM, NEF, BSF, SMSF, LMF, NSSF, PCF, NRF and UDR negotiate the SBI `supportedFeatures` bitmask per API (intersection of both sides). On by default (`rel19` is the default release profile); `release.profile: rel17` (or `NF_RELEASE_PROFILE=rel17`) restores the frozen legacy behaviour, which keeps the previous messages byte for byte. The BSF, SMSF, LMF, NSSF and PCF producers answer the intersection too (the PCF on SM policy, AM policy, UE policy and application-session creation); none of them implements an optional feature yet, so under `rel19` they offer `"0"`. The NRF implements the Service-Map feature and reports its own feature set (`"1"` for NF management, `"20"` for discovery) in `nrfSupportedFeatures`; the UDR offers `"0"`.
- **Spec**: TS 29.500 §6.6.2, TS 29.571 §5.2.2, TS 29.502 / TS 29.518 §6.1.8.
- **Try**: set `NF_RELEASE_PROFILE=rel19` on `amf`, `smf`, `ausf`, `udm` (and `nef`), or set `release: {profile: rel19}` in the `bsf`/`smsf`/`lmf`/`nssf`/`pcf`/`nrf`/`udr` YAML, restart, register a UE and open a PDU session, then `docker logs ausf | grep FeatureNegotiation`.
- **HTTP redirection**: the AMF and SMF SBI clients follow HTTP 307/308 redirects (same method, body and headers, at most 5, never from https to http) and advertise the ES3XX feature bit under `rel19`; 301/302/303 are not followed.
- **Limits**: only the ES3XX bit is implemented, so the negotiated AMF-SMF set is empty (`0`); AMF, SMF, AUSF, UDM and NEF take part so far; the AUSF, UDM and NEF implement no optional feature (they answer `0`). The NEF also takes part as a client of the PCF (application sessions) and the BSF (discovery), offering the ES3XX bit under `rel19`; its outbound SBI client follows HTTP 307/308 redirects.

### Mixed-release deployments
- **What**: Rel-19 and Rel-17 NFs run in the same core. Each NF takes its release profile from `release.profile` or `NF_RELEASE_PROFILE`; the AMF also infers each gNB's release at NG Setup (default Rel-17) and can cap it per gNB with `ngap.ran_profiles`. Legacy peers receive byte-identical messages.
- **Spec**: TS 29.500 §6.6.2, TS 38.413.
- **Try**: `make ueransim UE_COUNT=1 && make mixed-release-e2e` (Rel-19 AMF against Rel-17 SMF/PCF and the reverse, ~150 s).
- **Limits**: only the profiles `rel17` and `rel19` exist; Rel-18/19 features stay opt-in.

### NGAP error handling
- **What**: the AMF handles transfer-syntax and abstract-syntax errors and unknown IEs per their criticality (reject / ignore / notify), answering with NGAP Error Indication where the spec requires it.
- **Spec**: TS 38.413 §8.7.5, §10.
- **Try**: send a malformed or unknown-IE NGAP message from a test gNB, then `docker logs amf | grep ErrorIndication`.
- **Limits**: AMF side only.

### Roaming (SEPP)
- **What**: a SEPP and hSEPP pair with N32-c capability handshake and N32-f forwarding between two PLMNs, registered in each PLMN's NRF.
- **Spec**: TS 29.573, TS 23.501 §4.2.4.
- **Try**: `docker compose --profile core --profile roaming up -d sepp hsepp hnrf` (test peer), then `make sepp-e2e` (`PROFILE=rel17|rel19`).
- **Limits**: N32-f runs in TLS protection mode and carries NF discovery in the E2E; see [`implementation-status.md`](implementation-status.md).
- **Roaming partners**: the default core ships with no partner; add one through the roaming partners file (`ROAMING_PARTNERS_FILE`) or the portal Roaming page, with per-PLMN N32 trust anchors separate from the SBI CA. Checklist: [`n32-interop-profile.md`](n32-interop-profile.md). PRINS-only partners cannot interwork.
- **Roaming registration**: a UE of a foreign home PLMN (AMF `roaming:` block) is authenticated by the home AUSF/UDM through the SEPP; `make roaming-e2e` (live-validated against the test home PLMN 001/02). Home-routed PDU sessions (V-SMF/H-SMF over N16, V-UPF/H-UPF over N9) are live-validated against the same test home network. Guide: [`roaming.md`](roaming.md); config keys: [`configuration.md`](configuration.md).

### UERANSIM recovery after an AMF restart
- **What**: the patched simulator survives an AMF restart without a container restart: the gNB redoes NG Setup, the UE registers again and re-establishes its configured PDU sessions (about 10 s).
- **Try**: `make ueransim UE_COUNT=1`, then `SERVICES=amf make services-restart-check`.

## Tooling

### Management portal
- **What**: operator UI at `http://localhost:8080` (`make 5gcsa`) — see the page list in [`implementation-status.md`](implementation-status.md).

### MCP server
- **What**: AI-tooling server (stdio and SSE on port 9300) exposing NAS codec, discovery, UE inspection, QoS, crypto, metrics and UERANSIM control tools — see [`mcp-tools.md`](mcp-tools.md).

### Observability
- **What**: Prometheus metrics (`fivegc_*`), Jaeger traces per procedure, Grafana dashboards and Loki logs, plus per-NF packet capture — see [`observability.md`](observability.md).

## More detail

Sequence diagrams, information elements, error cases, clause-level conformance and validation
recipes for each procedure are part of the **members documentation**
(<https://www.claudia5gc.dev/docs/members/>).

## v3.2.0 release notes

Changes since v3.1.1. Rel-19 stays the default release profile. Some defaults are stricter than
before: read the upgrade notes first.

### New features

- **UE policy delivery over N1N2MessageTransfer**: the PCF pushes the UE policy (URSP) through
  the AMF's standard communication service, and the UE's answer returns to the PCF. Older AMFs
  and PCFs keep the previous path [TS 23.502 §4.2.4.3; TS 29.525 §4.2.2; TS 24.501 Annex D].
- **Subscription changes applied to registered UEs** (`rel19`): on a UDM notification the AMF
  updates the UE-AMBR at the gNB, sends the new slices to the UE and releases sessions on
  removed slices [TS 23.502 §4.5.1, §4.2.4.2].
- **AMF overload control**, off by default: Overload Start / Stop towards the gNBs, and new
  registrations rejected with cause #22 and a back-off timer while overloaded
  [TS 38.413 §8.7.7, §8.7.8; TS 24.501 §5.3.9].
- **N2 handover failure and cancellation**: a failed or aborted handover is answered to the
  source gNB, and the resources prepared at the target and in the SMF are released
  [TS 38.413 §8.4.1.3, §8.4.2.3].
- **UPF outage handling**: after an outage, sessions are released once the UPF is associated
  again, idle UEs are paged, and the UEs re-establish them. New sessions are refused while the
  UPF is not associated [TS 23.527 §4.3.3].
- **SM context release and status notification** (`rel19`): the AMF releases with the standard
  `release` operation and a cause, and the SMF tells the AMF when it releases a session on its
  own [TS 29.502 §5.2.2.4, §5.2.2.5].
- **DNN checks**: an unknown or unsubscribed DNN is rejected with 5GSM cause #27
  [TS 24.501 §6.4.1.4.1].
- **Served tracking areas**: NG Setup is rejected when the AMF serves none of the gNB's tracking
  areas, and registration from an unserved area is rejected with cause #15
  [TS 38.413 §8.7.1.3; TS 24.501 §5.5.1.2.5].
- **Load and soak tests**: `make load-test` and `make soak-test` report latency, failures,
  leftover contexts and resource growth.

The roaming registration and home-routed PDU session support described under
"Roaming (SEPP)" was already in the v3.1.1 code, but its notes did not mention it.

### Security

- **Client certificates on every SBI server**: UDR, UDM, AUSF and SMF now require one, like the
  other NFs. An incomplete TLS configuration stops with an error instead of falling back to
  cleartext [TS 33.501 §13.1].
- **Subscriber keys are never returned**: the portal and the MCP server only say whether K and
  OPc are set [TS 33.501 §5.8.1].
- **NAS key export is off by default**, and the AMF no longer logs NAS keys
  [TS 33.501 §6.2].
- **Operator and database ports are published on `127.0.0.1` only** by docker-compose.

### Improvements and fixes

- **Lower registration latency**: small N2 messages no longer wait for the gNB's delayed
  acknowledgement. With 200 cycling UEs, the core's share of the registration time went from
  235 to 30 ms (p95) [TS 38.412 §7].
- **URSP**: DNN traffic descriptors are encoded; before, such a rule matched all traffic
  [TS 24.526 §5.2].
- **AF QoS sessions**: creating one through the NEF no longer fails with error 500, and a PCF
  restart no longer leaves a stale binding in the BSF [TS 29.521 §4.2.2.2].
- **Subscription change notifications** from the UDM now reach the AMF; before, they failed TLS
  verification.
- **Policy data paths** follow the specification; the previous paths still work but are
  deprecated [TS 29.519 §5.2.4, §5.2.5].
- **Service Accept error causes**: more SMF causes are mapped to their own 5GMM cause
  [TS 24.501 §5.6.1.4.1].
- **UERANSIM**: after an AMF restart the UE registers again and re-establishes its PDU sessions
  without a container restart. This removes a known limit of v3.1.0.

### Validation

A 12-hour run with 200 cycling UEs completed 133,000 registrations, PDU sessions, service
requests, Xn handovers and N2 handovers each, with no failure, no context left over and no
memory growth. It used a simulator on one host and is not a conformance test.

### Upgrade notes

- **Tracking areas**: list every TAC your gNBs broadcast in `served_tacs` in the AMF
  configuration. Only TAC 1 is served by default, and other gNBs fail NG Setup.
- **SBI clients**: external tools that call the UDR, UDM, AUSF or SMF need a client certificate
  signed by the configured CA.
- **Remote access**: the portal, MCP server, Grafana, Prometheus, metrics, PostgreSQL and Redis
  ports are no longer reachable from other machines. Use an SSH tunnel to the Docker host.
- **Subscriber API**: `k` and `opc` are replaced by `k_set` and `opc_set` in the answers. An
  empty key in an update keeps the stored one.
- **NAS keys for Wireshark**: set `AMF_EXPOSE_NAS_KEYS=true`, on a test system only.

### Known limits

- The AMF management API on port 9002 and the portal have no authentication. Keep them on the
  host or on a trusted network.
- Subscription changes: slice-specific authentication, RAT restriction and delivery to idle UEs
  are covered by automated tests only.
- The bundled simulator does not apply the overload restriction or the back-off timer.

## v3.1.1 release notes

Documentation patch release; no behaviour change. Public documentation no longer carries
internal task identifiers, and the public documentation checks now reject them.

## v3.1.0 release notes

Changes since v3.0.0. Rel-19 stays the default release profile; Rel-15/16/17 peers keep
getting byte-identical messages under the `rel17` profile.

### New features

- **NAS security algorithms**: 128-NEA1 (SNOW 3G) and 128-NEA3 (ZUC) ciphering, and 128-NIA1
  and 128-NIA3 integrity, verified against the TS 35.217 / 35.223 test vectors. The AMF picks
  algorithms from an operator-ordered list and never falls back silently to a null algorithm;
  `null_ciphering` now selects NEA0 only when the UE advertises EA0 [TS 33.501 §6.7.1.1, §6.7.2,
  Annex D].
- **Downlink data buffering for idle UEs**: the UPF buffers downlink packets (bounded queue),
  reports them to the SMF with a PFCP Downlink Data Report, the AMF pages the UE, and the first
  buffered packet is delivered after the Service Request [TS 23.502 §4.2.3.3; TS 29.244
  §5.2.3.1].
- **SMF restart recovery**: after an SMF restart, PDU sessions it lost are released towards
  the UE with 5GSM cause #39, so the UE re-establishes them without a manual step; idle UEs are
  paged first [TS 23.527 §4.4.2].
- **NG Reset**: a gNB-initiated NG RESET (whole interface or a UE list) is answered with
  NG RESET ACKNOWLEDGE and the affected UE contexts are released [TS 38.413 §8.7.4].
- **UDM-triggered network deregistration**: deregistration notifications from the UDM are
  acted on per reason (Deregistration Request + N2 release for connected UEs, implicit
  deregistration for idle UEs) [TS 23.502 §4.2.2.3].
- **Registration NSSAI handling**: default S-NSSAI fallback, `singleNssais` from the
  subscription, NSSAA-capability gating and mapped S-NSSAIs in the Extended rejected NSSAI
  [TS 23.501 §5.15.5.2.1; TS 24.501 §5.5.1.2.4].
- **Service Accept error causes**: when some PDU sessions cannot be re-activated, Service
  Accept carries the PDU session reactivation result error cause IE with one 5GMM cause per
  failed session [TS 24.501 §8.2.17.1.1, §9.11.3.43].
- **Per-slice DNNs**: each slice in `config/operator.yaml` can name its DNN; the seeded
  subscriber data follows it, so slice sessions get their subscribed 5QI and Session-AMBR
  instead of the operator default.
- **Subscribed UE-AMBR**: the UDM serves the UE-AMBR provisioned in the UDR instead of a fixed
  100 Mbps [TS 29.503 §5.2.2.2.3].
- **NRF feature negotiation (Rel-19 profile)**: discovery, profile retrieval and status
  notifications return `nfServices` or `nfServiceList` according to the negotiated
  Service-Map feature; Inter-Plmn-Fqdn is supported; subscribe returns SubscriptionData;
  400 errors use `application/problem+json` [TS 29.510 §6.1.6.2.2].
- **UERANSIM gNB reconnects to the AMF**: after the AMF link drops, the gNB bars the cell,
  reconnects with backoff, redoes NG Setup and unbars the cell, without restarting the
  container; a connected UE then performs a mobility registration update [TS 38.413 §8.7.1].
- **UERANSIM UE-AMBR enforcement**: the gNB enforces the subscribed UE-AMBR and Session-AMBR
  changes from PDU Session Resource Setup / Modify [TS 38.413 §8.2.1.2, §9.3.4.3].

### Improvements and fixes

- **SM policy decisions follow TS 29.512**: `qosId`, full ARP enums, `sessRuleId`,
  `authSessAmbr`, `refQosData` and `flowDescription`; invalid ARP settings stop the PCF at
  startup.
- **QoS modification**: the network-requested PDU Session Resource Modify now carries the
  Session-AMBR and the QoS flow list [TS 38.413 §8.2.3].
- **AN release** keeps downlink data buffered (BUFF+NOCP) instead of dropping it [TS 23.502
  §4.2.6].
- **Empty Allowed NSSAI**: the AMF never sends Initial Context Setup with an empty Allowed
  NSSAI and does not activate user plane in that case [TS 24.501 §5.6.1.4.1].
- **Registration**: 5G-S-TMSI resolution by AMF Set ID and Pointer, stored radio capability
  cleared on request, stricter Service Accept decoding.
- **Rolling upgrade**: AUSF and UDM also accept the legacy v2.6 SUCI string on input, so a
  Rel-17 AMF can stay in service during an upgrade.
- **Startup robustness**: AMF, SMF, AUSF and NRF wait (with backoff) for PostgreSQL and Redis
  and exit if they never come up, instead of silently running in memory; PostgreSQL and Redis
  restart with the Docker daemon like the NFs.
- **NEF accepts NRF-issued OAuth2 tokens**: one signing-secret source (`OAUTH2_SECRET` env,
  then YAML) for both NFs.
- **AMF defaults**: the AMF configuration decides whether URSP is delivered (off by default)
  and the operator network name defaults to `ClaudIA`.
- **Codec robustness**: round-trip fuzzing of the NAS, NRPPa, LPP and PFCP codecs
  (`make fuzz-smoke`); truncated mandatory IEs are now rejected.
- **Security hardening**: constant-time NIA1 multiply.

### Upgrade notes

- **Breaking (Npcf_SMPolicyControl)**: the PCF now sends the session AMBR as `authSessAmbr`,
  as in the TS 29.512 schema, instead of `sessAmbr`. The bundled SMF reads both; an external
  SMF reading `sessAmbr` must be updated.
- `URSP_ENABLED` is no longer forced on by docker-compose; set it (or the AMF config) if you
  rely on URSP delivery.

### Known limits

- After an AMF restart, the UERANSIM UE registers again but does not re-establish its PDU
  session; restart the UE container to restore the data plane.
- After a long UPF outage while UEs are idle, sessions can stay stale until the UE
  re-establishes them.
- The Service Accept error-cause IE is covered by functional tests; it has not yet been
  observed in a live capture.
