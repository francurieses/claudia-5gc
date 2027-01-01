#!/usr/bin/env bash
# scripts/roaming-e2e.sh - roaming registration over N32 end-to-end (ROAM-001).
#
#   make roaming-e2e
#
# Assumes the core (make up RAN=ueransim, so ueransim-gnb + ueransim-ue run) and the compose
# `roaming` profile are already up, including hausf/hudm/hudr (home PLMN 001/02) next to
# hnrf/hsepp/sepp. Checks:
#   1. hNRF holds AUSF/UDM/UDR profiles carrying the home FQDNs (TS 23.003 §28.5.1)
#   2. a roaming UE (HPLMN 001/02, config/ueransim/ue-roaming.yaml) registers on the 001/01 core
#      (second nr-ue inside the running UE container)
#   3. fivegc_sepp_n32f_messages_total on local SEPP (:9115) increased (AUSF/UDM traffic crossed N32-f)
#   4. home-routed PDU session (ROAM-002): hNRF has the H-SMF (fqdn), PSI 1 is established with a UE IP from the
#      H-SMF pool (HR_UE_POOL), and a ping from that address reaches the home N6 gateway (HR_N6_TARGET), which only
#      the H-UPF can route to (user plane exits at the H-UPF N6, TS 23.502 §4.3.2.2.2).
#   5. UE switch-off deregistration: V-UPF UL FAR DROP + N16 ReleasePduSession, every roaming session gone
#      (serving-network release, TS 23.502 §4.3.4.3 step 1b).
#   6. UE-initiated release (session-less UE, ps-establish then ps-release): AMF -> V-SMF UpdateSMContext,
#      V-SMF -> H-SMF Nsmf_PDUSession_Update UE_REQ_PDU_SES_REL via SEPP (TS 23.502 §4.3.4.3 step 1a;
#      TS 29.502 §5.2.2.8.2.3); H-SMF/H-UPF end at 0 and V-SMF/V-UPF at baseline (stable 5 s), no N16 Release.
#   7. the home-routed session is re-established and pings the home N6 again.
#
# Usage: scripts/roaming-e2e.sh
#   RECREATE=0      do not recreate sepp/smf/amf (they already run with the test-peer partners)
#   WAIT=60         seconds allowed for health, registration and session waits
#   SETTLE_WAIT=120 seconds allowed, before step 1, for the default UEs (every imsi- node in every running
#                   container with the image of UE_CONTAINER) to be registered with only PS-ACTIVE sessions,
#                   their session count equal to the V-SMF and V-UPF gauges, H-SMF/H-UPF at 0, and all of it
#                   unchanged for 5 one-second polls. That count is the baseline of steps 5 and 6.
#
# Process ownership and cleanup: each roaming nr-ue records its PID in a pidfile inside UE_CONTAINER; only
# a PID from those pidfiles that still runs our config is ever signalled. At start, any other nr-ue serving the
# roaming SUPI is looked for first: if there is one it is reported and the script exits without touching any
# process; only otherwise is a UE left by a killed run stopped. On the normal path, on error and on INT/TERM
# our UEs are deregistered (switch-off), then stopped, and the config copies and pidfiles are removed (UE logs
# are kept). A failed cleanup is reported. On the normal path the gauges must then return to the baseline (20 s).
#
# Exit codes: 0 all checks passed; 1 a check failed (or settle timed out, or cleanup failed); 2 missing
# prerequisite, foreign roaming UE or unstoppable leftover UE; 130 INT; 143 TERM. Procedure: docs/procedures/RoamingRegistration.md.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2

UE_CONTAINER="${UE_CONTAINER:-ueransim-ue}"
HNRF_PORT="${HNRF_PORT:-8100}"
SEPP_METRICS="${SEPP_METRICS:-http://localhost:9115/metrics}"
WAIT="${WAIT:-60}"
SETTLE_WAIT="${SETTLE_WAIT:-120}"
UE_CFG_HOST="config/ueransim/ue-roaming.yaml"
UE_CFG_CTR="/ueransim/config/ue-roaming.yaml"
UE_LOG="/tmp/ue-roaming.log"
UE_PIDFILE="/tmp/roaming-e2e-ue.pid"
UE_NS_CTR="/ueransim/config/ue-roaming-nosessions.yaml"
UE_NS_LOG="/tmp/ue-roaming-nosessions.log"
UE_NS_PIDFILE="/tmp/roaming-e2e-ue-nosessions.pid"
SUPI="imsi-001020000000001"
DOM="5gc.mnc002.mcc001.3gppnetwork.org"
HR_UE_POOL="${HR_UE_POOL:-10.70.0.}"        # H-SMF internet pool prefix (nf/smf/config/hsmf.yaml)
HR_N6_TARGET="${HR_N6_TARGET:-172.30.22.1}"  # hn6-net gateway, reachable only via the H-UPF N6

CURL=(curl -s --max-time 10 --cacert pki/ca.crt --cert pki/amf.crt --key pki/amf.key
  --resolve "hnrf.5gc.local:${HNRF_PORT}:127.0.0.1")

PASS=0; FAIL=0
ok()   { echo "  PASS $1"; PASS=$((PASS + 1)); }
bad()  { echo "  FAIL $1"; FAIL=$((FAIL + 1)); }
step() { echo; echo "== $1"; }

# n32f_total: sum of every fivegc_sepp_n32f_messages_total sample on local SEPP.
n32f_total() {
  curl -s --max-time 10 "$SEPP_METRICS" \
    | awk '/^fivegc_sepp_n32f_messages_total[{ ]/ { s += $NF } END { printf "%d\n", s }'
}

healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = "healthy" ]; }
wait_for() { # secs label cmd...
  local t="$1" label="$2"; shift 2
  local i=0
  while [ "$i" -lt "$t" ]; do "$@" && { ok "$label"; return 0; }; sleep 1; i=$((i + 1)); done
  bad "$label (timeout ${t}s)"; return 1
}

step "pre-flight"
for f in pki/ca.crt pki/amf.crt pki/amf.key "$UE_CFG_HOST" \
  pki/n32/local/sepp.crt pki/n32/local/sepp.key pki/n32/peers/001-02/ca.crt config/roaming/partners-testpeer.yaml; do
  [ -f "$f" ] || { echo "missing $f" >&2; exit 2; }
done
for c in hnrf hsepp sepp hausf hudm hudr hsmf hupf "$UE_CONTAINER"; do
  [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = "true" ] \
    || { echo "container $c not running (make up RAN=ueransim; compose --profile roaming)" >&2; exit 2; }
done
ok "core, roaming profile and UE container are running"

# --- roaming nr-ue process ownership -------------------------------------------------------------------
# our_ue PIDFILE CFG [SIGNAL]: print the PID in PIDFILE if that process is alive and its cmdline still has
# "-c CFG" (also true for the launching shell before exec); with SIGNAL, send it.
our_ue() {
  docker exec "$UE_CONTAINER" sh -c '
    p=$(cat "$0" 2>/dev/null)
    case "$p" in ""|*[!0-9]*) exit 1 ;; esac
    c=$(tr "\0" " " 2>/dev/null < "/proc/$p/cmdline") || exit 1
    case " $c " in *" -c $1 "*) ;; *) exit 1 ;; esac
    if [ -n "$2" ]; then kill -s "$2" "$p" 2>/dev/null || exit 1; fi
    echo "$p"' "$1" "$2" "${3:-}"
}
ue_exited() { # secs pidfile cfg
  local i=0
  while our_ue "$2" "$3" >/dev/null; do
    [ "$i" -lt "$1" ] || return 1
    sleep 1; i=$((i + 1))
  done
}
# start_ue PIDFILE CFG LOG: the old log is removed first, so no wait can read a previous run's output.
start_ue() {
  docker exec "$UE_CONTAINER" rm -f "$1" "$3" >/dev/null 2>&1
  docker exec -d "$UE_CONTAINER" sh -c "echo \$\$ > $1; exec nr-ue -c $2 > $3 2>&1"
}
# stop_ue PIDFILE CFG: switch-off deregistration, then TERM, then KILL. No-op without a live process of ours.
stop_ue() {
  if our_ue "$1" "$2" >/dev/null; then
    docker exec "$UE_CONTAINER" nr-cli "$SUPI" -e "deregister switch-off" >/dev/null 2>&1 || true
    if ! ue_exited 5 "$1" "$2"; then
      our_ue "$1" "$2" TERM >/dev/null
      if ! ue_exited 5 "$1" "$2"; then
        our_ue "$1" "$2" KILL >/dev/null
        ue_exited 5 "$1" "$2" || { echo "  could not stop nr-ue $2 (pidfile $1)" >&2; return 1; }
      fi
    fi
  fi
  docker exec "$UE_CONTAINER" rm -f "$1" >/dev/null 2>&1 || true
}
# cleanup: idempotent. UE_MADE/NS_MADE say what this run created in the container.
UE_MADE=0; NS_MADE=0
cleanup_ue() { # made pidfile cfg
  local i=0
  [ "$1" = 1 ] || return 0
  # A signal right after "docker exec -d" can arrive before the pidfile is written.
  if docker exec "$UE_CONTAINER" test -f "$3" >/dev/null 2>&1; then
    while [ "$i" -lt 3 ] && ! docker exec "$UE_CONTAINER" test -s "$2" >/dev/null 2>&1; do
      sleep 1; i=$((i + 1))
    done
  fi
  stop_ue "$2" "$3" && docker exec "$UE_CONTAINER" rm -f "$3" >/dev/null 2>&1
}
cleanup() {
  cleanup_ue "$UE_MADE" "$UE_PIDFILE" "$UE_CFG_CTR" && UE_MADE=0
  cleanup_ue "$NS_MADE" "$UE_NS_PIDFILE" "$UE_NS_CTR" && NS_MADE=0
}
# ues_left: after cleanup, name the UEs of this run that could not be cleaned up (empty if none).
ues_left() {
  local s=""
  [ "$UE_MADE" = 1 ] && s="nr-ue -c ${UE_CFG_CTR} (pidfile ${UE_PIDFILE})"
  [ "$NS_MADE" = 1 ] && s="${s:+${s}, }nr-ue -c ${UE_NS_CTR} (pidfile ${UE_NS_PIDFILE})"
  echo "$s"
}
on_exit() { # status
  local rc="$1" left
  cleanup
  left="$(ues_left)"
  if [ -n "$left" ]; then
    echo "cleanup failed, may still run in ${UE_CONTAINER}: ${left}" >&2
    [ "$rc" -ne 0 ] || rc=1
  fi
  exit "$rc"
}

# A killed run may have left its UE behind: note which live PIDs are ours, stop them only after the check below.
ours=""
for pair in "${UE_PIDFILE}:${UE_CFG_CTR}" "${UE_NS_PIDFILE}:${UE_NS_CTR}"; do
  if pid="$(our_ue "${pair%%:*}" "${pair##*:}")"; then ours="${ours} ${pid}"; fi
done
# Any other nr-ue serving the roaming SUPI is not ours: report it and exit before any process is touched.
ue_procs="$(docker exec "$UE_CONTAINER" sh -c '
  for d in /proc/[0-9]*; do
    case " $1 " in *" ${d#/proc/} "*) continue ;; esac
    a=$(tr "\0" "\n" 2>/dev/null < "$d/cmdline") || continue
    case "$(printf "%s\n" "$a" | head -n 1)" in nr-ue|*/nr-ue) ;; *) continue ;; esac
    f=$(printf "%s\n" "$a" | sed -n "/^-c$/{n;p;}")
    case "$f" in /*) ;; *) f="$d/cwd/$f" ;; esac
    s=other
    case "$a" in *"$0"*|*ue-roaming*) s=serves ;; esac
    grep -E "^supi:.*$0" "$f" >/dev/null 2>&1 && s=serves
    echo "$s PID ${d#/proc/}: $(printf "%s " $a)"
  done' "$SUPI" "$ours")"
foreign="$(grep '^serves ' <<<"$ue_procs")"
# nr-cli --dump cannot tell our UE from another, so it is consulted only without a live leftover of ours.
if [ -z "$foreign" ] && [ -z "$ours" ] && docker exec "$UE_CONTAINER" nr-cli --dump 2>/dev/null | grep -x "$SUPI" >/dev/null; then
  foreign="nr-cli --dump lists it; nr-ue processes: ${ue_procs:-none found}"
fi
if [ -n "$foreign" ]; then
  echo "another nr-ue in ${UE_CONTAINER} already serves ${SUPI}; stop it and rerun:" >&2
  echo "$foreign" >&2
  exit 2
fi
for pair in "${UE_PIDFILE}:${UE_CFG_CTR}" "${UE_NS_PIDFILE}:${UE_NS_CTR}"; do
  if pid="$(our_ue "${pair%%:*}" "${pair##*:}")"; then
    echo "  stopping roaming nr-ue left by an earlier run (PID ${pid} in ${UE_CONTAINER})"
  fi
  stop_ue "${pair%%:*}" "${pair##*:}" || exit 2
done
trap 'rc=$?; trap "" INT TERM; on_exit "$rc"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The default core is partner-free: load the test-peer partner (PLMN 001/02) into sepp and amf
# for this run (partners are read at startup, so both are recreated). The SMF is recreated too so it
# runs with the current config (peers.sepp, upf_n9_addr) for home-routed sessions.
# RECREATE=0 skips the recreate (containers already run with the test-peer partners file, e.g. so
# that pcap sidecars started beforehand keep capturing); the partners file in use is still checked.
export ROAMING_PARTNERS_FILE=/etc/5gc/roaming/partners-testpeer.yaml
if [ "${RECREATE:-1}" = 1 ]; then
  # amf-pcap/sepp-pcap/smf-pcap share the NF netns: recreate them with the NF or they capture a dead netns.
  if compose_out="$(docker compose --profile core --profile roaming up -d --no-deps --force-recreate \
      sepp sepp-pcap smf smf-pcap amf amf-pcap 2>&1)"; then
    ok "sepp, smf and amf recreated with ROAMING_PARTNERS_FILE=$ROAMING_PARTNERS_FILE"
  else
    bad "compose up sepp smf amf"; echo "$compose_out" | tail -n 20 >&2; exit 1
  fi
else
  for c in sepp amf; do
    docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" 2>/dev/null \
      | grep -x "ROAMING_PARTNERS_FILE=$ROAMING_PARTNERS_FILE" >/dev/null \
      || { bad "RECREATE=0 but $c does not run with ROAMING_PARTNERS_FILE=$ROAMING_PARTNERS_FILE"; exit 1; }
  done
  ok "RECREATE=0: sepp and amf already run with ROAMING_PARTNERS_FILE=$ROAMING_PARTNERS_FILE"
fi
wait_for "$WAIT" "sepp healthy" healthy sepp || exit 1
AMF_LOG_SINCE="--since 90s"; [ "${RECREATE:-1}" = 1 ] || AMF_LOG_SINCE=""  # RECREATE=0: any NG Setup since start
# The AMF image has no healthcheck: ready = running and the gNB has (re)run NG Setup since the recreate.
amf_ready() { [ "$(docker inspect -f '{{.State.Running}}' amf 2>/dev/null)" = "true" ] \
  && docker logs ${AMF_LOG_SINCE} amf 2>&1 | grep '"NGSetupResponse"' >/dev/null; }
# (no grep -q after a pipe: with pipefail an early grep exit SIGPIPEs the writer and fails the test)
wait_for "$WAIT" "amf up and gNB NG-set-up" amf_ready || exit 1

# Session gauges. hsmf/hupf publish no ports: read their metrics from inside hupf (busybox wget; hsmf on hn4-net).
# V-SMF/V-UPF also carry the non-roaming UE's sessions, so they are compared against a baseline.
HSMF_IP="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{if eq $k "5gc-hn4"}}{{$v.IPAddress}}{{end}}{{end}}' hsmf 2>/dev/null)"
# A failed fetch yields -1 (never a false 0); a successful fetch without the series yields 0.
gauge_sum() { awk -v m="$1" '$1 ~ "^"m"([{ ]|$)" { s += $NF } END { printf "%d\n", s }'; }
fetch_gauge() { # metric cmd...
  local m="$1" body; shift
  if body="$("$@" 2>/dev/null)" && [ -n "$body" ]; then gauge_sum "$m" <<<"$body"; else echo -1; fi
}
vsmf_sessions() { fetch_gauge fivegc_pdu_sessions_active curl -sf --max-time 5 http://localhost:9105/metrics; }
vupf_sessions() { fetch_gauge fivegc_upf_pfcp_sessions_active curl -sf --max-time 5 http://localhost:9107/metrics; }
hsmf_sessions() { fetch_gauge fivegc_pdu_sessions_active docker exec hupf wget -T 5 -qO- "http://${HSMF_IP}:9105/metrics"; }
hupf_sessions() { fetch_gauge fivegc_upf_pfcp_sessions_active docker exec hupf wget -T 5 -qO- http://127.0.0.1:9107/metrics; }
counts() { echo "V-SMF $(vsmf_sessions) V-UPF $(vupf_sessions) H-SMF $(hsmf_sessions) H-UPF $(hupf_sessions)"; }
# at_counts VSMF VUPF HSMF HUPF: true when all four gauges have exactly these values.
at_counts() { [ "$(vsmf_sessions)" -eq "$1" ] && [ "$(vupf_sessions)" -eq "$2" ] \
  && [ "$(hsmf_sessions)" -eq "$3" ] && [ "$(hupf_sessions)" -eq "$4" ]; }

# Default UEs: every imsi- node except the roaming SUPI, in every running container with the UE image.
# One line per UE: container supi mm-state active-sessions other-sessions.
UE_IMAGE="$(docker inspect -f '{{.Image}}' "$UE_CONTAINER" 2>/dev/null)"
UE_STATE_SH='d=$(nr-cli --dump) || exit 1
for s in $d; do
  case "$s" in imsi-*) ;; *) continue ;; esac
  [ "$s" = "$0" ] && continue
  st=$(nr-cli "$s" -e status); l=$(nr-cli "$s" -e ps-list)
  mm=$(printf "%s\n" "$st" | sed -n "s/^mm-state: *//p")
  a=$(printf "%s\n" "$l" | grep -c "^ *state: PS-ACTIVE")
  o=$(printf "%s\n" "$l" | grep "^ *state: " | grep -vc "state: PS-ACTIVE")
  echo "$s ${mm:-?} $a $o"
done'
default_ue_state() {
  local c out
  for c in $(docker ps -q | xargs docker inspect -f '{{.Image}} {{.Name}}' | awk -v i="$UE_IMAGE" '$1 == i { sub(/^\//, "", $2); print $2 }' | sort); do
    out="$(docker exec "$c" sh -c "$UE_STATE_SH" "$SUPI" 2>/dev/null)" || out="? nr-cli-failed 0 0"
    [ -n "$out" ] && sed "s/^/$c /" <<<"$out"
  done
}
# settle: sets B (V-SMF) and BU (V-UPF) once the conditions of the header hold for 5 polls in a row.
B=""; BU=""
settle() {
  local end=$((SECONDS + SETTLE_WAIT)) stable=0 prev="" state="" v u hs hu sum
  while :; do
    state="$(default_ue_state)"
    v="$(vsmf_sessions)"; u="$(vupf_sessions)"; hs="$(hsmf_sessions)"; hu="$(hupf_sessions)"
    sum="$(awk '{ s += $4 } END { printf "%d\n", s }' <<<"$state")"
    if [ -n "$state" ] && awk '$3 != "MM-REGISTERED/NORMAL-SERVICE" || $5 != 0 { x = 1 } END { exit x }' <<<"$state" \
      && [ "$v" -eq "$sum" ] && [ "$u" -eq "$sum" ] && [ "$hs" -eq 0 ] && [ "$hu" -eq 0 ]; then
      if [ "$state $v" = "$prev" ]; then stable=$((stable + 1)); else stable=1; prev="$state $v"; fi
    else
      stable=0; prev=""
    fi
    if [ "$stable" -ge 5 ]; then
      B="$v"; BU="$u"
      echo "  settled: $(grep -c . <<<"$state") default UEs, ${sum} active sessions, V-SMF ${v} V-UPF ${u} H-SMF 0 H-UPF 0"
      return 0
    fi
    [ "$SECONDS" -lt "$end" ] || break
    sleep 1
  done
  bad "core did not settle within ${SETTLE_WAIT}s"
  echo "  --- default UEs (container supi mm-state active other) ---"
  echo "${state:-  none found}"
  echo "  V-SMF ${v} V-UPF ${u} H-SMF ${hs} H-UPF ${hu}"
  return 1
}
settle || exit 1

step "1. hNRF profiles carry the home FQDNs"
for pair in AUSF:ausf UDM:udm UDR:udr SMF:smf; do
  type="${pair%%:*}"; short="${pair##*:}"
  body="$("${CURL[@]}" "https://hnrf.5gc.local:${HNRF_PORT}/nnrf-disc/v1/nf-instances?target-nf-type=${type}&requester-nf-type=AMF")"
  if grep -q "\"fqdn\":\"${short}.${DOM}\"" <<<"$body"; then
    ok "hNRF has ${type} with fqdn ${short}.${DOM}"
  else
    bad "hNRF has no ${type} profile with fqdn ${short}.${DOM}: $(head -c 200 <<<"$body")"
  fi
done

step "2. roaming UE ${SUPI} registers on the 001/01 core"
before="$(n32f_total)"
echo "  n32f messages on local SEPP before: ${before:-?}"
UE_MADE=1
docker cp "$UE_CFG_HOST" "${UE_CONTAINER}:${UE_CFG_CTR}" >/dev/null \
  && ok "ue-roaming.yaml copied into ${UE_CONTAINER}" || { bad "docker cp ue-roaming.yaml"; exit 1; }
start_ue "$UE_PIDFILE" "$UE_CFG_CTR" "$UE_LOG" \
  && ok "second nr-ue started" || { bad "docker exec nr-ue"; exit 1; }

registered=0; out=""
end=$((SECONDS + WAIT))
while [ "$SECONDS" -lt "$end" ]; do
  out="$(docker exec "$UE_CONTAINER" cat "$UE_LOG" 2>/dev/null)"
  if grep -qE "Registration accept|Initial Registration is successful|MM-REGISTERED/NORMAL-SERVICE" <<<"$out"; then
    registered=1; break
  fi
  amf="$(docker logs --since 2m amf 2>&1)"
  if grep -F "$SUPI" <<<"$amf" | grep -iE "registration accept|5GMM-REGISTERED" >/dev/null; then
    registered=1; break
  fi
  sleep 2
done
if [ "$registered" = 1 ]; then
  ok "roaming UE registered"
else
  bad "roaming UE not registered within ${WAIT}s"
  echo "  --- UE log tail ---"; docker exec "$UE_CONTAINER" tail -n 15 "$UE_LOG" 2>/dev/null
  if grep -q "No PLMN could be selected" <<<"$out"; then
    echo "  hint: UERANSIM does not select a non-HPLMN cell without the VPLMN-selection patch"
  fi
fi

step "3. N32-f traffic crossed local SEPP"
after="$(n32f_total)"
echo "  n32f messages on local SEPP after: ${after:-?}"
if [ -n "$before" ] && [ -n "$after" ] && [ "$after" -gt "$before" ]; then
  ok "fivegc_sepp_n32f_messages_total increased (${before} -> ${after})"
else
  bad "fivegc_sepp_n32f_messages_total did not increase (${before:-?} -> ${after:-?})"
fi

step "4. home-routed PDU session (PSI 1, DNN internet) exits at the H-UPF N6"
ue_ip=""
end=$((SECONDS + WAIT))
while [ "$SECONDS" -lt "$end" ]; do
  out="$(docker exec "$UE_CONTAINER" cat "$UE_LOG" 2>/dev/null)"
  ue_ip="$(grep -oE "TUN interface\[[a-z0-9]+, ${HR_UE_POOL//./\\.}[0-9]+\]" <<<"$out" | head -n 1 | grep -oE "${HR_UE_POOL//./\\.}[0-9]+")"
  [ -n "$ue_ip" ] && break
  sleep 2
done
if [ -n "$ue_ip" ]; then
  ok "PSI 1 established with UE IP ${ue_ip} from the H-SMF pool ${HR_UE_POOL}0/24"
  if docker exec "$UE_CONTAINER" ping -c 3 -W 2 -I "$ue_ip" "$HR_N6_TARGET" >/dev/null 2>&1; then
    ok "ping ${ue_ip} -> ${HR_N6_TARGET} (home N6) succeeded"
  else
    bad "ping ${ue_ip} -> ${HR_N6_TARGET} (home N6) failed"
  fi
else
  bad "no home-routed PDU session (no TUN with an address in ${HR_UE_POOL}0/24 within ${WAIT}s)"
  echo "  --- UE log tail ---"; docker exec "$UE_CONTAINER" tail -n 15 "$UE_LOG" 2>/dev/null
fi
if docker logs --since 5m smf 2>&1 | grep '"procedure":"HomeRoutedPduSession"' >/dev/null; then
  ok "visited SMF logged HomeRoutedPduSession (V-SMF role)"
else
  bad "visited SMF has no HomeRoutedPduSession log line"
fi
if docker logs --since 5m hsmf 2>&1 | grep '"procedure":"HomeRoutedPduSession"' >/dev/null; then
  ok "hsmf logged HomeRoutedPduSession (H-SMF role)"
else
  bad "hsmf has no HomeRoutedPduSession log line"
fi

step "5. UE switch-off deregistration releases the home-routed session (serving-network release, N16 Release)"
if [ -z "$HSMF_IP" ]; then
  bad "hsmf has no address on 5gc-hn4"; echo; echo "roaming-e2e: ${PASS} passed, ${FAIL} failed"; exit 1
fi
# The home-routed session must still be there, or "released" below would pass vacuously.
h0=0; end=$((SECONDS + 20))
while :; do
  h0="$(hsmf_sessions)"
  [ "$h0" -ge 1 ] && at_counts $((B + h0)) $((BU + h0)) "$h0" "$h0" && break
  if [ "$SECONDS" -ge "$end" ]; then
    bad "home-routed session lost before deregistration (baseline V-SMF ${B} V-UPF ${BU}; now $(counts))"
    break
  fi
  sleep 1
done
echo "  sessions before: $(counts)"
t_dereg="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker exec "$UE_CONTAINER" nr-cli "$SUPI" -e "deregister switch-off" >/dev/null 2>&1 \
  && ok "nr-cli deregister switch-off accepted" || bad "nr-cli deregister switch-off failed"
wait_for 20 "all roaming sessions released (H-SMF/H-UPF 0, V-SMF/V-UPF -${h0})" \
  at_counts "$B" "$BU" 0 0
echo "  sessions after: $(counts)"
smf_l="$(docker logs --since "$t_dereg" smf 2>&1)"
grep -F "PFCP Session Modification Request sent (V-UPF UL FAR DROP)" <<<"$smf_l" >/dev/null \
  && ok "V-SMF stopped V-UPF uplink forwarding before the N16 release" || bad "no V-UPF UL FAR DROP on deregistration"
grep -F "Nsmf_PDUSession_Release (ReleasePduSession) sent via SEPP" <<<"$smf_l" >/dev/null \
  && ok "V-SMF released the H-SMF session with Nsmf_PDUSession_Release (serving-network release)" \
  || bad "no N16 ReleasePduSession on deregistration"
cleanup_ue "$UE_MADE" "$UE_PIDFILE" "$UE_CFG_CTR" && UE_MADE=0

step "6. UE-initiated release of the home-routed session (Nsmf_PDUSession_Update UE_REQ_PDU_SES_REL)"
# A UE without configured sessions: UERANSIM re-requests every configured session that is not active about once
# a second, which would re-create PSI 1 right after the release and hide the end state.
ns_cfg="$(awk '/^sessions:/ { skip = 1; next } skip && /^[^ \t-]/ { skip = 0 } !skip' "$UE_CFG_HOST")"
if grep -q '^sessions:' <<<"$ns_cfg"; then bad "could not strip sessions from ${UE_CFG_HOST}"; fi
NS_MADE=1
docker exec -i "$UE_CONTAINER" sh -c "cat > ${UE_NS_CTR}" <<<"$ns_cfg" \
  && ok "session-less roaming UE config written" || bad "write ${UE_NS_CTR}"
start_ue "$UE_NS_PIDFILE" "$UE_NS_CTR" "$UE_NS_LOG" \
  && ok "session-less roaming nr-ue started" || bad "docker exec nr-ue (session-less)"
ns_registered() { docker exec "$UE_CONTAINER" cat "$UE_NS_LOG" 2>/dev/null \
  | grep -E "Initial Registration is successful|MM-REGISTERED/NORMAL-SERVICE" >/dev/null; }
wait_for "$WAIT" "roaming UE registered again (no sessions configured)" ns_registered
vB="$B"; uB="$BU"
echo "  baseline: $(counts)"
hr_ip() { docker exec "$UE_CONTAINER" ip -4 -o addr 2>/dev/null | grep -oE "inet ${HR_UE_POOL//./\\.}[0-9]+" | head -n 1 | cut -d' ' -f2; }
establish_and_ping() { # label
  local ip="" end
  docker exec "$UE_CONTAINER" nr-cli "$SUPI" -e "ps-establish IPv4 --sst 1 --sd 1 --dnn internet" >/dev/null 2>&1 \
    && ok "$1: nr-cli ps-establish accepted" || bad "$1: nr-cli ps-establish failed"
  end=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$end" ]; do ip="$(hr_ip)"; [ -n "$ip" ] && break; sleep 1; done
  if [ -z "$ip" ]; then bad "$1: no home-routed session within 30s"; return 1; fi
  ok "$1: home-routed session with UE IP ${ip}"
  docker exec "$UE_CONTAINER" ping -c 3 -W 2 -I "$ip" "$HR_N6_TARGET" >/dev/null 2>&1 \
    && ok "$1: ping ${ip} -> ${HR_N6_TARGET} (home N6) succeeded" || bad "$1: ping ${ip} -> ${HR_N6_TARGET} failed"
  HR_IP="$ip"
}
HR_IP=""
establish_and_ping "establish"
wait_for 20 "one home-routed session on V-SMF/V-UPF/H-SMF/H-UPF" at_counts $((vB + 1)) $((uB + 1)) 1 1
if [ -n "$HR_IP" ]; then
  t0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  psi="$(docker exec "$UE_CONTAINER" nr-cli "$SUPI" -e "ps-list" 2>/dev/null | grep -oE 'PDU Session[0-9]+' | head -n 1 | grep -oE '[0-9]+$')"
  psi="${psi:-1}"
  docker exec "$UE_CONTAINER" nr-cli "$SUPI" -e "ps-release ${psi}" >/dev/null 2>&1 \
    && ok "nr-cli ps-release ${psi} accepted" || bad "nr-cli ps-release ${psi} failed"
  ue_ip_gone() { ! docker exec "$UE_CONTAINER" ip -4 addr 2>/dev/null | grep -F "inet ${HR_IP}/" >/dev/null; }
  wait_for 20 "UE address ${HR_IP} removed (session released at the UE)" ue_ip_gone
  wait_for 20 "V-SMF/V-UPF back to baseline and H-SMF/H-UPF at 0" at_counts "$vB" "$uB" 0 0
  sleep 5
  if at_counts "$vB" "$uB" 0 0; then ok "end state stable 5s later: $(counts)"; else bad "end state changed: $(counts)"; fi
  amf_l="$(docker logs --since "$t0" amf 2>&1)"; smf_l="$(docker logs --since "$t0" smf 2>&1)"
  hsmf_l="$(docker logs --since "$t0" hsmf 2>&1)"
  grep -F "Nsmf_PDUSession_UpdateSMContext (UE release request) sent to V-SMF" <<<"$amf_l" >/dev/null \
    && ok "AMF forwarded the UE release request to the V-SMF (UpdateSMContext)" \
    || bad "AMF did not forward the release request to the V-SMF"
  grep -F "PDU Session Release Command (from V-SMF) sent" <<<"$amf_l" >/dev/null \
    && ok "AMF sent the V-SMF-built PDU SESSION RELEASE COMMAND" || bad "AMF did not send the V-SMF release command"
  grep -F "PFCP Session Modification Request sent (V-UPF UL FAR DROP)" <<<"$smf_l" >/dev/null \
    && ok "V-SMF stopped V-UPF uplink forwarding first" || bad "no V-UPF UL FAR DROP on UE release"
  grep -F "Nsmf_PDUSession_Update (UE_REQ_PDU_SES_REL) answered" <<<"$smf_l" >/dev/null \
    && ok "V-SMF sent Nsmf_PDUSession_Update UE_REQ_PDU_SES_REL via SEPP and the H-SMF answered" \
    || bad "V-SMF has no answered N16 Update UE_REQ_PDU_SES_REL"
  grep -F "Nsmf_PDUSession_Update UE_REQ_PDU_SES_REL" <<<"$hsmf_l" >/dev/null \
    && ok "H-SMF received Nsmf_PDUSession_Update UE_REQ_PDU_SES_REL" || bad "H-SMF has no Update UE_REQ_PDU_SES_REL line"
  if grep -F "ReleasePduSession) received" <<<"$hsmf_l" >/dev/null; then
    bad "H-SMF also received a ReleasePduSession (UE release must use Update only)"
  else
    ok "no Nsmf_PDUSession_Release on N16 for the UE-initiated release"
  fi

  step "7. re-establish the home-routed session after the release"
  establish_and_ping "re-establish"
fi

step "cleanup"
cleanup
stopped="roaming UEs stopped, "
left="$(ues_left)"
if [ -n "$left" ]; then
  stopped=""
  bad "cleanup failed, may still run in ${UE_CONTAINER}: ${left}"
fi
end=$((SECONDS + 20))
while ! at_counts "$B" "$BU" 0 0 && [ "$SECONDS" -lt "$end" ]; do sleep 1; done
if at_counts "$B" "$BU" 0 0; then
  echo "  ${stopped}gauges at baseline: $(counts)"
else
  bad "gauges not back to baseline V-SMF ${B} V-UPF ${BU} H-SMF 0 H-UPF 0 after cleanup: $(counts)"
fi

echo
echo "roaming-e2e: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
