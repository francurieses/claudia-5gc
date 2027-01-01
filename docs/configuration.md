<!-- tier: public -->
# Configuration

Where to change what. Ports, networks and the NF list are in [`architecture.md`](architecture.md);
first-run steps are in [`getting-started.md`](getting-started.md).

## Operator config — slices, DNNs, PLMN

`config/operator.yaml` is the **single source of truth** for the PLMN, network slices, DNNs and
the optional per-slice/DNN Session-AMBR seed (`slice_dnn_qos`). Per-NF files
(`nf/<nf>/config/dev.yaml`) refine it (SMF address pools, UPF TUN devices).

Add a DNN or slice:
1. Edit `config/operator.yaml` (or use Portal → Network Slices, which writes the operator file plus SMF and UPF config).
2. Check the SMF pool and UPF TUN entries in the per-NF `dev.yaml`.
3. For a new DNN, add its N6 network in `docker-compose.yml`.
4. Restart SMF and UPF (they read config at start-up); `make down && make up` reseeds the subscriber database.

A slice is only usable when the UE also lists it in its `configured-nssai` and the AMF, NSSF and gNB
configs carry it. The slice's DNN must equal the `apn` the UE requests, otherwise the SMF falls
back to the operator-default QoS. Details on slices: [`getting-started.md`](getting-started.md) → *Network slicing*.

## Environment variables

| Variable | Type | Used by | Description |
|---|---|---|---|
| `LISTEN_ADDR` | host:port | all NFs | SBI listen address |
| `METRICS_ADDRESS` | host:port | all NFs | Prometheus `/metrics` listen address |
| `LOG_LEVEL` | enum (debug/info/warn/error) | all NFs | slog level |
| `NRF_ADDR` / `NRF_URL` | host:port / URL | all NFs | NRF endpoint for register/discover |
| `AMF_ADDR` / `AMF_URL` | host:port / URL | SMF, portal, MCP | AMF endpoint |
| `SMF_ADDR` / `SMF_URL` | host:port / URL | AMF, portal, MCP | SMF endpoint |
| `UDM_ADDR` / `UDM_URL` | host:port / URL | AUSF, portal | UDM endpoint |
| `PCF_URL` | URL | SMF, AMF | PCF endpoint |
| `PCF_ADDR` | URL | MCP | PCF internal-API endpoint (QoS override tools) |
| `PORTAL_ADDR` | URL | MCP | Management-portal endpoint (status, control, runtime-config and PCAP tools) |
| `CONFIG_PATH` | path | NRF, AUSF | Explicit YAML config file (default: image `config/`) |
| `HEALTHCHECK_ADDR` | host:port | NRF, MCP | Container health-probe listen address |
| `MCP_SSE_LISTEN_ADDR` | host:port | MCP | SSE transport listen address (default `:9300`) |
| `MCP_BEARER_TOKEN` | string | MCP | Bearer token required on the SSE transport (unset = no auth, lab only) |
| `MCP_TOKEN_VIEWER` / `MCP_TOKEN_OPERATOR` / `MCP_TOKEN_ADMIN` | string | MCP | Bearer token per role (viewer, operator, admin). Each adds an entry to `auth.tokens`. |
| `MCP_METRICS_HOST_OVERRIDE` | bare host | MCP | Replaces the host of Prometheus scrape targets (default empty). Use `localhost` for host-mode stdio: `smf:9105` becomes `localhost:9105`. |
| `MCP_ACCESS_MODE` | `read-only`\|`operator`\|`lab` | MCP | Highest risk the server exposes (default `read-only`; dev config `operator`). |
| `LOKI_ADDR` | URL | MCP | Loki query API for `log_query` and `procedure_timeline` (default `http://loki:3100`). |
| `BSF_ADDR` | URL | MCP | BSF Nbsf_Management endpoint for `pcf_binding_list` and `core_consistency_check`, over mTLS (default `https://bsf:8010`; `https://localhost:8010` in host mode). Config key `bsf_addr`. |
| `NEF_ADDR` | URL | MCP | NEF endpoint for `af_qos_session_*`, over mTLS (default `https://nef:8011`; `https://localhost:8011` in host mode). Config key `nef_addr`. |
| `SEPP_ADDR` | URL | MCP | SEPP SBI listed by `mcp_info`/`core_health` upstreams, over mTLS (default `https://sepp:8014`; `https://localhost:8014` in host mode). Config key `sepp_addr`. |
| `COMPOSE_PROJECT_NAME` | string (compose sets `claudia-5gc`) | mgmt-portal | Compose project label the portal filters containers on; must equal the project the stack runs under. |
| `SMSF_ADDR` | URL | MCP | SMSF endpoint for `sms_send_mt`, over mTLS (default `https://smsf:8009`; `https://localhost:8009` in host mode). Config key `smsf_addr`. |
| `LMF_URL` | URL | portal | LMF endpoint for the UE Location page (Nlmf_Location; default `https://lmf:8012`) |
| `DATABASE_URL` | DSN | AMF, SMF, UDR | PostgreSQL connection |
| `REDIS_URL` | URL | NRF, AMF, AUSF | Redis connection |
| `OPERATOR_CONFIG_PATH` / `NF_CONFIGS_PATH` | path | NFs, portal | Path to `config/operator.yaml` / per-NF configs |
| `OAUTH2_SECRET` | string (default lab secret) | NRF, NEF | HS256 secret for NRF-issued OAuth2 access tokens; overrides the NRF YAML `oauth2_secret` and NEF YAML `oauth2.secret`. Must match on both NFs; override outside development. docker-compose does not forward it. |
| `NF_RELEASE_PROFILE` | enum `rel17`\|`rel19` (default `rel19`) | AMF, SMF, AUSF, UDM, NEF, BSF, SMSF, LMF, NSSF, PCF, NRF, UDR | Release profile; overrides the YAML `release.profile`. docker-compose forwards it to every core NF (`NF_RELEASE_PROFILE=rel17 make up` switches the stack; empty = YAML/`rel19`). `rel19` enables spec-literal SBI `supportedFeatures` negotiation (TS 29.500 §6.6.2); `rel17` keeps the frozen wire baseline. Unknown value = startup error. Also read by BSF, SMSF, LMF, NSSF, PCF, NRF and UDR. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` / `JAEGER_ADDR` | URL | all NFs | OTLP→Jaeger exporter |
| `PROMETHEUS_ADDR` / `PROMETHEUS_URL` | URL | MCP, portal | Prometheus query endpoint |
| `STORE_CONNECT_TIMEOUT` | Go duration (empty = `60s`; `0` = one attempt) | AMF, SMF, AUSF, NRF | How long the NF retries its Postgres/Redis at startup (backoff 1 s → 5 s, each attempt bounded to 10 s, SIGTERM stops the wait cleanly). A reachable store adds no delay. Invalid value = startup error. `shared/storewait` |
| `STORE_REQUIRED` | bool (empty = `true`) | AMF, SMF, AUSF, NRF | When the store stays unreachable for the whole timeout: `true` = log ERROR `<store> unavailable after …, exiting so the container restart policy retries` and exit 1 (compose restarts the NF); `false` = keep the old in-memory fallback (same WARN text as before). Unset `DATABASE_URL` / `REDIS_URL` = in-memory dev mode as before, no wait. A migration error is never retried and also exits when required |
| `URSP_ENABLED` | bool (empty = AMF config) | AMF | Toggle URSP delivery. Empty (default) = `features.ursp_enabled` in `nf/amf/config/dev.yaml` (shipped `false`); `true`/`false` overrides it for the run |
| `AMF_EXPOSE_NAS_KEYS` | bool `true`/`false`/`1`/`0` (empty = AMF config, default off) | AMF | Dev only: serve a UE's NAS keys on `GET :9002/amf/v1/ue-contexts/{supi}/nas-keys`, without authentication. Overrides `security.expose_nas_keys` in both directions, in both release profiles; any other value is a start-up error. Not passed by `docker-compose.yml`: on a compose stack use the config file |
| `NETWORK_NAME` / `NETWORK_SHORT_NAME` | string (empty = AMF config) | AMF | Operator name pushed to every UE in a Configuration Update Command after Registration Complete (TS 24.501 §8.2.19). Empty (default) = `operator.network_full_name` / `network_short_name` in `nf/amf/config/dev.yaml` (shipped `ClaudIA`); short name falls back to the full name |
| `UE_COUNT` | int (default 1) | UERANSIM / UDR seeding | Number of UEs to simulate/seed |
| `RAN` | enum `none`\|`ueransim`\|`packetrusher`\|`both` (default `none`) | root Makefile | Which RAN simulators start next to the core |
| `PR_SCENARIO` | enum `xn`\|`n2`\|`none` (default `xn`) | root Makefile | PacketRusher scenario started by `RAN=packetrusher\|both` (`none` = create only) |
| `MCP` | `on`\|`off` (default `off`) | root Makefile | Deploy the MCP server container (profile `tools`, SSE `:9300`) with `make up\|up-obs\|5gcsa` |
| `SEED_EXTRA_SUPIS` | comma list of `imsi-<15 digits>` (default `imsi-001010000000101,imsi-001010000000201,…202,…203,…204,imsi-001010000000301,imsi-001010000000401`) | UDR | Extra dev subscribers seeded outside the `UE_COUNT` range: 101 PacketRusher, 201–204 multi-slice UEs, 301 SUCI Profile A UE, 401 `ue-unauth` (test-slices T8). Each gets the cyclic multi-slice profile by MSIN (`(msin-1) % number_of_profiles`); invalid entries are skipped with a warning. UDR skips SUPIs already provisioned in Postgres |
| `SEED_GPSI_PREFIX` | digits (default `490`; `off` disables) | UDR, mgmt-portal | GPSI given to every seeded subscriber: `msisdn-<prefix><last 10 IMSI digits>`; backfilled at UDR start; the portal uses it as the default `gpsis` on create. am-data carries it only under `release.profile: rel19`. Not passed by compose |
| `PORTAL_RAN_TOOLS` | enum `auto`\|`none`\|`ueransim`\|`packetrusher`\|`both` (default `auto`) | mgmt-portal | Force the detected RAN-tool deployment mode; `auto` probes Docker |
| `AMF_MGMT_URLS` | comma list of URLs (default = `AMF_URL`) | mgmt-portal | AMF management endpoints aggregated by the gNBs page (`GET /api/v1/ran/gnbs`) |
| `ROAMING_PARTNERS_FILE` | path (default `/etc/5gc/roaming/partners.yaml`; host dir `config/roaming/`) | SEPP, AMF, mgmt-portal | Roaming partners file: per partner `plmn`, `n32{ca_file,sepp_fqdn,address}` (SEPP) and `home_nfs{ausf_api_root,udm_api_root,smf_api_root}` (AMF; `smf_api_root` optional, enables home-routed PDU sessions). Overrides `n32.partners_file` / `roaming.partners_file`. Missing file = no partners (the default core ships with none; template `config/roaming/partners.example.yaml`); invalid file = startup error. Read at startup, so restart `sepp` and `amf` after a change. See [`n32-interop-profile.md`](n32-interop-profile.md). |
| `HOME_NRF_URL` | URL (default `https://hnrf:8000`) | mgmt-portal | Home-PLMN NRF (compose profile `roaming`) listed by the Roaming page and used for hsepp/hnrf `registered` in NF status |
| `HN_PRIVATE_KEY_X25519` | hex | UDM | Home network private key for SUCI Profile A |
| `HN_PRIVATE_KEY_P256` | hex | UDM | Home network secp256r1 private scalar for SUCI Profile B (dev.yaml ships the TS 33.501 Annex C.4.4.1 vector, key id 2) |
| `HN_PRIVATE_KEY_X25519_FILE` / `HN_PRIVATE_KEY_P256_FILE` | file path | UDM | Hex key read from a file (secret mount, mode 0400, <=4 KiB). Precedence: env `*_FILE` > yaml `hn_private_key_*_file` > env `HN_PRIVATE_KEY_*` > yaml value. Invalid or missing key: UDM exits 1 |
| `MCP_TRANSPORT` | enum (stdio/sse/both) | MCP | Transport selection |
| `PORTAL_CERT_FILE` / `PORTAL_KEY_FILE` | path | mgmt-portal | TLS cert/key |
| `POSTGRES_USER/PASSWORD/DB` | string | postgres | DB bootstrap |
| `GF_SECURITY_ADMIN_USER/PASSWORD`, `GF_USERS_ALLOW_SIGN_UP` | string/bool | grafana | Grafana admin |
| `COLLECTOR_OTLP_ENABLED` | bool | jaeger | Enable OTLP collector |

Per-NF YAML config lives in `nf/<nf>/config/dev.yaml`.

## Notable YAML keys

| Key | File | Description |
|---|---|---|
| `served_tacs` (list of ints, default `[1]`) | `nf/amf/config/dev.yaml` | Registration area advertised as the TAI list (IEI 0x54) in every Registration Accept. Must cover every TAC the connected gNBs broadcast; the UE's current TAC is always appended if missing. Ref: TS 24.501 §9.11.3.9 |
| `overload_control.start_threshold` (default `0` = off), `stop_threshold` (`0`, below start), `window_secs` (`10`), `stop_hold_secs` (`10`), `overload_action` (`reject-rrc-cr-signalling` \| `reject-non-emergency-mo-dt` \| `permit-emergency-and-mt-only` \| `permit-high-priority-and-mt-only`), `traffic_load_reduction_percent` (`0`), `t3346_min_secs` (`900`), `t3346_max_secs` (`1800`) | `nf/amf/config/dev.yaml` | AMF overload control: thresholds are initial messages per window; T3346 is the back-off sent with a congestion reject. An invalid value or unknown key stops the AMF at start-up. Ref: TS 23.501 §5.19 |
| `sbi.api_root` (https URL) | `nf/amf/config/dev.yaml` | Base of the AMF callback URIs (SM context status, UDM notifications). The AMF also registers this host and port in the NRF, where the PCF finds it to push UE policies. Its host must be a name in the AMF certificate; the fallback built from the container host name (`amf.local`) is not, and callbacks then fail TLS. A deployment with another host name must set it |
| `ue_policy_delivery.t3501` (default `35s`), `retry_limit` (`3`), `retry_backoff` (`2s`), `busy_retry_budget` (`60s`), `max_policy_size` (`8188`) | `nf/pcf/config/dev.yaml` | UE policy push: T3501 (keep above the AMF paging guard, 30 s), bounded retry of a failed Namf request, time budget while the AMF answers 409 busy, largest container in octets (a larger one is not sent). TS 24.501 §D.2.1, TS 29.525 §4.2.2.2.1.0 |
| `roaming.enabled`, `roaming.sepp_address` (host:port of the SEPP SBI), `roaming.home_plmns[]` (`plmn{mcc,mnc}`, `ausf_api_root`, `udm_api_root`) | `nf/amf/config/dev.yaml` | Roaming registration over N32: UEs whose home PLMN is listed are authenticated/registered at the home AUSF/UDM via the SEPP (`3gpp-Sbi-Target-apiRoot` + `3gpp-Sbi-Originating-Network-Id`); an unlisted foreign PLMN is rejected with 5GMM #11. `enabled: false` or no block = off |
| `n32.partners[]`, `n32.partners_file`, `n32.tls.cert_file`/`key_file` (default `/etc/5gc/pki/n32/local/sepp.crt\|key`) | `nf/sepp/config/dev.yaml` | SEPP roaming partners (same schema as the partners file; file entries win per PLMN) and own N32 certificate, required once a partner exists (no fallback to the SBI certificate). **Removed:** `n32.roaming_partners`, `n32.peers`, `n32.tls.ca_file` (rejected at load; each partner now carries its own `n32.ca_file` trust anchor). |
| `roaming.home_plmns[].smf_api_root` / partners `home_nfs.smf_api_root` (https URL, no path, host in the home PLMN domain) | `nf/amf/config/dev.yaml` | Home SMF API root. When set, the AMF sends a roamer's PDU session to the V-SMF with the home SMF URI, home S-NSSAI and full DNN. Optional in the partners file, but a roaming partner **without** it makes the AMF reject the roamer's PDU session (fail closed: DL NAS TRANSPORT 5GMM #90; the SMF is never contacted). The user plane runs V-UPF -> N9 -> H-UPF to the home data network. |
| `peers.sepp`, `upf_n9_addr`, `vupf_n9_allowed_cidrs`, `sbi.fqdn` | `nf/smf/config/dev.yaml` | Home-routed PDU session support in the SMF: `peers.sepp` = local SEPP (host:port, mTLS) used for N16 towards the home SMF (empty = home routing rejected with 5GSM #38); `upf_n9_addr` = V-UPF N9 address (empty = falls back to `upf_n3_addr`, WARN at startup); `vupf_n9_allowed_cidrs` = optional list of CIDRs the H-SMF accepts for the V-UPF N9 address in `vcnTunnelInfo` (empty = any routable address, WARN at startup; an invalid CIDR stops the SMF at startup); `sbi.fqdn` = FQDN advertised in the NF profile to the NRF and used in the V-SMF PDU session URI (default: the TS 23.003 FQDN). |
| `roaming.partners_file` | `nf/amf/config/dev.yaml` | AMF partners file (env `ROAMING_PARTNERS_FILE` wins); `partners[].home_nfs` become home PLMNs next to `roaming.home_plmns[]` |
| `roaming.authorized_serving_networks` (list of serving network names, e.g. `5G:mnc001.mcc001.3gppnetwork.org`) | `nf/ausf/config/hausf.yaml` (any AUSF config) | Serving networks besides the AUSF's own allowed to authenticate UEs (TS 33.501 §6.1.2); others get 403 `SERVING_NETWORK_NOT_AUTHORIZED` (AMF: #73) |
| `sbi.fqdn` (optional) | `nf/ausf\|udm\|udr/config/*.yaml` | FQDN advertised in the NF profile (with plmnList + ipEndPoints) so the hSEPP can reach the NF (TS 23.003 §28.5.1); unset = unchanged profile |
| `plmn.mcc` / `plmn.mnc` (optional) | `nf/udr/config/hudr.yaml` | Overrides the operator PLMN for a home-PLMN UDR instance (advertised as plmnList only together with `sbi.fqdn`) |
| `release.profile` (`rel17`\|`rel19`, default `rel19`), `release.features` (optional per-feature enable map) | `nf/amf/config/dev.yaml`, `nf/smf/config/dev.yaml`, `nf/ausf/config/dev.yaml`, `nf/udm/config/dev.yaml`, `nf/nef/config/dev.yaml`, `nf/bsf/config/dev.yaml`, `nf/smsf/config/dev.yaml`, `nf/lmf/config/dev.yaml`, `nf/nssf/config/dev.yaml`, `nf/pcf/config/dev.yaml`, `nf/nrf/config/dev.yaml`, `nf/udr/config/dev.yaml` | Release profile of the NF; `NF_RELEASE_PROFILE` overrides it. `rel19` turns on SBI `supportedFeatures` negotiation on the wire; the SMF, AUSF, UDM, NEF, BSF, SMSF, LMF, NSSF, PCF, NRF and UDR dev configs carry a commented example. No Rel-19 feature is implemented yet, so a rel19 NF offers `"0"` |
| `sbi.authority` (host[:port], optional, AUSF) | `nf/ausf/config/dev.yaml` | Authority peers use to reach the AUSF; builds the absolute `Location` header of `POST /nnssaaf-nssaa/v1/slice-authentications` (201). When unset the AUSF uses a routable `sbi.address`, else the request `Host` if it is a valid authority. Not set in the dev config. |
| `n4.report_listen` (default `0.0.0.0:8805`) | `nf/smf/config/dev.yaml` | Bind address of the SMF persistent PFCP receiver that consumes UPF Session Report Requests (URR usage reports). Intra-Docker-network UDP — no published port needed. Ref: TS 29.244 §6.2.1 |
| `n4.volume_threshold_bytes` (default `1000000`) | `nf/smf/config/dev.yaml` | Volume Threshold installed in the URR — UPF emits a VOLTH Usage Report once cumulative session volume crosses this many bytes (re-arms after each report). Ref: TS 29.244 §8.2.13 |
| `n4.heartbeat_interval_seconds` (default `2`) | `nf/smf/config/dev.yaml` | PFCP Heartbeat period towards the UPF. Zero = default |
| `n4.t1_seconds` (default `3`), `n4.n1_retransmissions` (default `3`) | `nf/smf/config/dev.yaml` | PFCP T1 response timeout and N1 retransmission count for Association Setup / Heartbeat (TS 29.244 §6.4); N1 loss = peer failure |
| `n4.association_retry_initial_seconds` (default `1`), `n4.association_retry_max_seconds` (default `5`) | `nf/smf/config/dev.yaml` | Association Setup retry back-off bounds. The 30 s release guard is a constant, not configurable |
| `PFCP_TIMEOUT` (default `20`), `PFCP_SETTLE` (default `3`) | env of `scripts/services-restart-check.sh` | After an smf/upf restart: max wait for the UPF log `PFCP AssociationSetup accepted`, then settle time before the E2E check |
| `PREV` (default: latest git tag), `BUILD_CURRENT` (default `0`), `UE_TIMEOUT` (default `90`, registration only), `SESSION_TIMEOUT` (default `90`), `SWAP_TIMEOUT` (default `60`), `GNB_GRACE` (default `10`) | env of `scripts/rolling-upgrade-check.sh` (`make rolling-upgrade-check`) | Release tag whose AMF/SMF are swapped in and out; `1` rebuilds the current amf/smf images first; max seconds for the UE to register, for a PDU session that pings (own deadline), for the post-swap state gate and a gNB restart; seconds the UERANSIM gNB gets to reach `NG_READY` by itself before it is restarted once. Needs `make ueransim UE_COUNT=1` |
| `n4.measurement_period_seconds` (default `60`) | `nf/smf/config/dev.yaml` | Measurement Period installed in the URR — UPF emits a PERIO Usage Report every N seconds. Ref: TS 29.244 §8.2.42 |
| `UPF_PPROF_ADDR` (default empty = off, e.g. `0.0.0.0:6060`) | env of `upf` | Optional pprof HTTP listener (`/debug/pprof/`), not published to the host: fetch from inside the UPF netns. `LOG_LEVEL` is also honoured by the UPF. |
| `GOGC` (optional, read by the Go runtime) | env of `upf` | Go GC target; only reported in the `UPF runtime` startup log |
| `n4.dl_buffer.default_max_packets` (default `64`), `n4.dl_buffer.max_packets_cap` (default `256`) | `nf/upf/config/dev.yaml` | UPF per-session downlink FIFO while the FAR is BUFF (idle UE): default size and hard cap. Ref: TS 29.244 §5.2.3.1 |
| `n3.socket_buffer_bytes` (code default `0` = kernel default; `dev.yaml` `8388608`) | `nf/upf/config/dev.yaml` | SO_RCVBUF/SO_SNDBUF of the GTP-U UDP socket; absorbs bursts (drops show as Udp RcvbufErrors). |
| `n6.tun_mtu` (code default `0` = kernel default 1500; `dev.yaml` `1456`), `n6.tun_txqueuelen` (`0` = kernel default; `dev.yaml` `1000`), `n6.tcp_mss_clamp` (code default `false`; `dev.yaml` `true`) | `nf/upf/config/dev.yaml` | N6 TUN MTU (1500 - 44 B N3 overhead so DL never fragments), TUN tx queue length, TCP MSS clamp on the TUN. |
| `slice_dnn_qos` (list of `{sst, sd, dnn, session_ambr{uplink,downlink}}`, optional, top-level) | `config/operator.yaml` | Seed of the UDR table `slice_dnn_qos` (per-slice/DNN subscribed Session-AMBR, BitRate strings e.g. `100 Mbps`); absent entries fall back to `DefaultAMBRForSlice`; never overwrites portal-edited rows |
| `n6.l4_checksum_repair` (default `true`, also when absent) | `nf/upf/config/dev.yaml` | Verify/repair TCP/UDP checksums of N6 downlink packets before GTP-U encapsulation; `false` forwards unmodified. Needed on Docker Desktop for Mac; may be disabled on native Linux. Ref: RFC 1071, TS 29.281 §5 |
| `qos.mbr_enforcement` (default `true`), `qos.burst_ms` (default `100`, clamped 1..1000, floor 4500 bytes) | `nf/upf/config/dev.yaml` | Police traffic above the QER MBR / Session-AMBR; `false` = line-rate forwarding (Gate CLOSED still enforced). `burst_ms` = token-bucket depth in ms of traffic at the MBR. Both are logged in the `UPF runtime` startup log. Ref: TS 23.501 §5.7.1.8, TS 29.244 §5.4.4 |
| `dnns[].ue_ipv6_prefix` (e.g. `2001:db8:61::/56`) | `nf/upf/config/dev.yaml` | Per-DNN IPv6 base prefix anchor, mirroring the SMF's pool of the same key — used as a config-drift guard/log for the Router Advertisement advertiser; the `/64` actually advertised always comes from the PFCP UE IP Address IE. Ref: TS 23.501 §5.8.2.2 |
| `dnns[].secondary_auth` (bool, default `false`) | `nf/smf/config/dev.yaml` | When true, the SMF triggers DN-AAA secondary authentication (EAP round-trip) during PDU Session Establishment for that DNN; false (all shipped DNNs) = normal establishment, no EAP. Ref: TS 23.501 §5.6.6, TS 23.502 §4.3.2.3 |
| `dnns[].dn_aaa_unreachable` (bool, default `false`) | `nf/smf/config/dev.yaml` | Dev/test knob: simulates the DN-AAA being unreachable so establishment is rejected with 5GSM cause #29. For local testing of the failure path only. Ref: TS 24.501 §9.11.4.2 |
| `dnns[].ue_ipv6_prefix` (e.g. `2001:db8:60::/56`) | `nf/smf/config/dev.yaml`, `config/operator.yaml` | Base IPv6 prefix (CIDR, length `/8`-`/64`, multiple of 8) the SMF's `IPv6Pool` delegates per-session `/64`s from for IPv6/IPv4v6 PDU sessions. Empty/absent = the DNN is IPv4-only and v6 requests are downgraded. All four seeded DNNs (`internet`=`2001:db8:60::/56`, `ims`=`2001:db8:61::/56`, `gaming`=`2001:db8:62::/56`, `gold`=`2001:db8:63::/56`) now have one configured. Manageable from the portal `/slices` DNN edit form (`PUT /api/v1/dnns/{name}`) — writes `operator.yaml`+SMF+UPF in one call; SMF/UPF only read config at startup, so check "Restart SMF and UPF" to apply. Ref: TS 23.501 §5.8.2.2 |
| `ngap.ran_profiles` (list; each entry has `global_ran_node_id` or a `gnb_name` glob, plus `max_release`: `Rel-17` or `Rel-18`) |Rel-18}`) | `nf/amf/config/dev.yaml` | Optional per-gNB release cap. The gNB release is inferred from the NG Setup Request (default Rel-17); `max_release` only lowers it. A `global_ran_node_id` match beats a `gnb_name` match. |

## Build and security switches

- **URSP delivery** is a build-time switch — see [`getting-started.md`](getting-started.md) → *Compile with / without URSP policy delivery*.
- **AMF `null_ciphering`** (NEA0) is a development switch for simulators that require it — see
  [`getting-started.md`](getting-started.md) → *Security debug flags (AMF)*. Never enable it outside a lab.
- **AMF `expose_nas_keys`** (`security.expose_nas_keys` in `nf/amf/config/dev.yaml`, default `false`; env `AMF_EXPOSE_NAS_KEYS`) is a development switch
  that serves NAS keys for Wireshark decryption — see [`getting-started.md`](getting-started.md) → *Security debug flags (AMF)*. Never enable it outside a lab.
  Switching it off protects only this export: the rest of the AMF management port 9002 is plain HTTP without authentication.
- **AMF NAS ciphering order**: `nas_security.ciphering_order` in `nf/amf/config/dev.yaml` (default `NEA2, NEA1, NEA3, NEA0`), overridden by env `AMF_NAS_CIPHERING_ORDER`. The first algorithm the UE supports is selected; NEA0..NEA3, no duplicates; an invalid value stops the AMF at start; NEA0 first logs a Warn. A UE with no common algorithm is rejected (#23).
- **AMF NAS integrity order**: `nas_security.integrity_order` in `nf/amf/config/dev.yaml` (default `NIA2, NIA1, NIA3`), overridden by env `AMF_NAS_INTEGRITY_ORDER`. The first algorithm the UE supports is selected; NIA1..NIA3 only (NIA0, NIA4-7, duplicates, empty stop the AMF at start). A UE with no common algorithm is rejected (#23).
- **AMF uplink NAS integrity enforcement**: `nas_security.integrity_enforcement: strict|relaxed` in `nf/amf/config/dev.yaml` (default `strict`), overridden by env `AMF_NAS_INTEGRITY_ENFORCEMENT`. `strict` discards unprotected or integrity-failing uplink NAS after the first verified message (TS 24.501 §4.4.4.3); `relaxed` only logs and processes them (debug only, startup Warn). Any other value stops the AMF at start-up.

## TLS / PKI

All SBI traffic uses mutual TLS over HTTP/2. Certificates are in `pki/`, mounted into each
container as `/etc/5gc/pki/<nf>.crt|.key`; the CA is `pki/ca.crt`. `make pki` regenerates the
development PKI.

Each SBI NF reads `sbi.tls.cert_file`, `sbi.tls.key_file` and `sbi.tls.ca_file`. The SBI listener
requires a client certificate signed by `ca_file`, so any tool that calls an SBI port must present
one. When TLS is set, only one of `cert_file`/`key_file`, or an empty, missing or invalid `ca_file`,
is an error: NRF, AMF, UDR, UDM, AUSF, SMF and PCF exit at start-up; NSSF, SMSF, BSF, NEF, LMF and
SEPP log an error and do not open the SBI listener, while the process stays up. With neither
`cert_file` nor `key_file` set, the servers use cleartext HTTP/2 (h2c), for development and tests only.

N32 (roaming) uses a separate PKI under `pki/n32/` (`local/` own CA and SEPP certificate, `peers/<mcc>-<mnc>/ca.crt` partner trust anchors, `testpeer/` for the opt-in test peer); the SBI CA is never trusted on N32. See [`n32-interop-profile.md`](n32-interop-profile.md). OAuth2 access tokens are issued by the NRF.

## Compose profiles

`core`, `obs`, `tools`, `multi-slice`, `suci-profile-a`, `integration-ueransim`, `handover`,
`perf` (opt-in benchmarking; always combine with `core`). Most users just run the `make` targets
listed in [`getting-started.md`](getting-started.md).

**Restart behaviour.** Every core NF, the portal, `postgres` and `redis` use `restart: unless-stopped`, so after a
Docker daemon restart (Docker Desktop update, sleep/wake, host reboot) or a crash the whole core including its data
tier comes back by itself. `depends_on` ordering is **not** applied on a daemon restart, so AMF, SMF, AUSF and NRF
wait for their store at startup (`STORE_CONNECT_TIMEOUT`, default 60 s) and exit if it stays down, letting the restart
policy try again (`STORE_REQUIRED`); they no longer fall back to in-memory stores silently. A container you stop yourself
(`docker stop`, `docker kill`, `make down`) stays stopped: Docker ignores the restart policy for manual stops.
