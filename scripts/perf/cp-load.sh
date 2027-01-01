#!/usr/bin/env bash
# scripts/perf/cp-load.sh - control-plane load and soak runs with PacketRusher (one container, N UEs).
#
#   cp-load.sh load      ramp LEVELS UEs: register + PDU session, hold, deregister   (make load-test)
#   cp-load.sh soak      cycle SOAK_UES UEs for SOAK_MIN minutes: register, idle, service request,
#                        Xn handover, N2 handover, deregister, again                 (make soak-test)
#   cp-load.sh cleanup   undo everything a killed run left behind                    (make load-test-cleanup)
#
# Needs the core running (make up-obs) and the packetrusher-local image (make ran-up RAN=packetrusher
# PR_SCENARIO=none). No compose file is edited: the generator is a one-off `compose run` container and
# a larger UE IP pool, when a level needs it, comes from a generated override in STATE_DIR; it recreates
# smf and upf (and their pcap sidecars) at the start and again, with the repo config, at the end.
# A soak does the same with jaeger.
#
# Test subscribers: imsi-001010009000001 .. (UES), one random key per run, copied from the profile of
# TEMPLATE_SUPI, inserted at the start and deleted at the end, on failure and on Ctrl+C.
#
# Environment:
#   LEVELS="10 100 300 1000"  UEs per load level; the ramp stops at the first failed level
#   RATE=20        registrations per second        HOLD=30       seconds all UEs stay registered
#   P95_MS=500     registration p95 target         MEM_MIN_MIB=1024  stop below this free VM memory
#   SOAK_MIN=720   soak length, minutes            SOAK_UES=200  UEs in the soak
#   SOAK_RATE=4    UE starts per second in the soak
#   JAEGER_MAX_TRACES=5000    trace limit of jaeger during a soak (it has none by default)
#   FAULT=         prove the checks can fail: badkey (one UE has a wrong key), kill (the generator is
#                  killed without deregistration), nometrics (the sampler reads a dead address)
#   PERF_OUT_ROOT  run directories (default ~/.cache/claudia-5gc-load/runs)
#
# Exit: 0 every check passed; 1 a check failed or could not be measured; 2 prerequisite missing or
# clean-up failed; 130 interrupted. Method and results: docs/performance/control-plane-load.md.
set -uo pipefail

STATE_DIR="${STATE_DIR:-$HOME/.cache/claudia-5gc-load}"
PERF_OUT_ROOT="${PERF_OUT_ROOT:-$STATE_DIR/runs}"
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
cd "$REPO_ROOT" || exit 2

MODE="${1:-}"
LEVELS="${LEVELS:-10 100 300 1000}"
RATE="${RATE:-20}"
HOLD="${HOLD:-30}"
P95_MS="${P95_MS:-500}"
MEM_MIN_MIB="${MEM_MIN_MIB:-1024}"
SOAK_MIN="${SOAK_MIN:-720}"
SOAK_UES="${SOAK_UES:-200}"
SOAK_RATE="${SOAK_RATE:-4}"
FAULT="${FAULT:-}"
JAEGER_MAX_TRACES="${JAEGER_MAX_TRACES:-5000}"
TEMPLATE_SUPI="${TEMPLATE_SUPI:-imsi-001010000000101}"
MCP_URL="${MCP_URL:-http://localhost:9300}"

GEN=cp-load-gen
CAP=cp-load-cap
MAX_UES=4000                       # the generated /20 pool
SUPI_RE='^imsi-00101000900[0-9]{4}$'
FIRST_MSIN=0009000001
CYCLE_S=65                         # soak: TD 60 s + 5 s before the next registration
CORE="amf smf upf udm udr ausf pcf bsf nssf nrf postgres"
TABLES="subscription_auth subscription_am subscription_sm subscription_smf subscription_policy subscription_sm_policy"

RUN_DIR="" SAMPLER_PID="" TOOL="$STATE_DIR/cp-load" GEN_EXITS=0 CLEANED=0

db() { docker exec -i postgres psql -U 5gc -d 5gc -v ON_ERROR_STOP=1 -qtA "$@"; }
now() { date +%s; }
gauge() { curl -s -m 4 "localhost:$1/metrics" | awk -v m="$2" '$1 ~ "^"m"([{]|$)" {s+=$2; f=1} END{if(f) printf "%d", s; else print "?"}'; }
contexts() { echo "$(gauge 9101 fivegc_ue_registered) $(gauge 9105 fivegc_pdu_sessions_active) $(gauge 9107 fivegc_upf_pfcp_sessions_active) $(gauge 9111 fivegc_bsf_bindings_active)"; }
test_subscribers() { db -c "select count(*) from subscription_auth where supi ~ '$SUPI_RE'"; }

# wait_contexts <"amf smf upf bsf"> <seconds>
wait_contexts() {
    local want="$1" end=$(( $(now) + $2 )) c=""
    while [ "$(now)" -lt "$end" ]; do
        c="$(contexts)"; [ "$c" = "$want" ] && return 0
        sleep 2
    done
    pwarn "contexts (AMF SMF UPF BSF) are [$c], expected [$want]"
    return 1
}

compose() { docker compose --profile core "$@"; }

# recreate_up [-f override]: UPF first, then SMF, then the sidecars that share their network namespace.
recreate_up() {
    compose -f docker-compose.yml "$@" up -d --no-deps --force-recreate upf >/dev/null 2>&1 \
        && sleep 2 \
        && compose -f docker-compose.yml "$@" up -d --no-deps --force-recreate smf >/dev/null 2>&1 \
        && compose -f docker-compose.yml "$@" up -d --no-deps --force-recreate smf-pcap upf-pcap >/dev/null 2>&1
}

pool_override_on() {
    plog "temporary UE IP pool 10.60.0.0/20 for DNN internet (repo config: 10.60.0.0/24, 253 addresses); recreating upf and smf"
    sed 's#10\.60\.0\.0/24#10.60.0.0/20#' nf/smf/config/dev.yaml > "$STATE_DIR/smf.yaml"
    sed -e 's#10\.60\.0\.0/24#10.60.0.0/20#' -e 's#10\.60\.0\.254/24#10.60.15.254/20#' nf/upf/config/dev.yaml > "$STATE_DIR/upf.yaml"
    if ! grep -q '10.60.0.0/20' "$STATE_DIR/smf.yaml" || ! grep -q '10.60.15.254/20' "$STATE_DIR/upf.yaml"; then
        pwarn "the SMF/UPF dev configs no longer have the expected internet pool"; return 1
    fi
    cat > "$STATE_DIR/override.yml" <<YML
services:
  smf: { volumes: ["$STATE_DIR/smf.yaml:/etc/5gc/config.yaml:ro"] }
  upf: { volumes: ["$STATE_DIR/upf.yaml:/etc/5gc/config.yaml:ro"] }
YML
    touch "$STATE_DIR/pool-active"
    recreate_up -f "$STATE_DIR/override.yml"
}

pool_override_off() {
    [ -e "$STATE_DIR/pool-active" ] || return 0
    plog "restoring the repo SMF/UPF config"
    recreate_up || return 1
    docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' smf upf | grep -q "$STATE_DIR" && return 1
    rm -f "$STATE_DIR/pool-active"
}

# Jaeger keeps every trace in memory without a limit: a soak of 200 UEs adds about 40 MiB per minute
# and would use up the Docker VM within two hours. A soak therefore runs it with a trace limit.
jaeger_running() { [ "$(docker inspect -f '{{.State.Running}}' jaeger 2>/dev/null)" = true ]; }
jaeger_up() { docker compose --profile observability -f docker-compose.yml "$@" up -d --no-deps --force-recreate jaeger >/dev/null 2>&1; }

trace_limit_on() {
    jaeger_running || return 0
    plog "recreating jaeger with a limit of $JAEGER_MAX_TRACES traces (the traces it holds are lost)"
    printf 'services:\n  jaeger: { environment: { MEMORY_MAX_TRACES: "%s" } }\n' "$JAEGER_MAX_TRACES" > "$STATE_DIR/jaeger.yml"
    touch "$STATE_DIR/jaeger-active"
    jaeger_up -f "$STATE_DIR/jaeger.yml"
}

trace_limit_off() {
    [ -e "$STATE_DIR/jaeger-active" ] || return 0
    plog "restoring the repo jaeger settings"
    jaeger_up || return 1
    rm -f "$STATE_DIR/jaeger-active"
}

seed() {
    local n="$1" k opc badk
    k="$(openssl rand -hex 16)"; opc="$(openssl rand -hex 16)"; badk="$k"
    [ "$FAULT" = badkey ] && badk="$(openssl rand -hex 16)"
    db >/dev/null <<SQL || return 1
begin;
create temp table t as select i, 'imsi-00101000900'||lpad(i::text,4,'0') as s from generate_series(1,$n) i;
insert into subscription_auth (supi,authentication_method,enc_permanent_key,protection_parameter_id,sqn,sqn_scheme,amf,algorithm_id,enc_opc_key,enc_topc_key)
  select t.s,a.authentication_method,case when t.i=$n then '$badk' else '$k' end,a.protection_parameter_id,'000000000020',a.sqn_scheme,a.amf,a.algorithm_id,'$opc',''
  from t, subscription_auth a where a.supi='$TEMPLATE_SUPI';
insert into subscription_am (supi,gpsis,snssais,internal_group_ids,subscribed_ue_ambr_uplink,subscribed_ue_ambr_downlink)
  select t.s,jsonb_build_array('msisdn-49009'||lpad(t.i::text,8,'0')),a.snssais,a.internal_group_ids,a.subscribed_ue_ambr_uplink,a.subscribed_ue_ambr_downlink
  from t, subscription_am a where a.supi='$TEMPLATE_SUPI';
insert into subscription_sm (supi,sm_data) select t.s,a.sm_data from t, subscription_sm a where a.supi='$TEMPLATE_SUPI';
insert into subscription_smf (supi,subscribed_snssai_infos) select t.s,a.subscribed_snssai_infos from t, subscription_smf a where a.supi='$TEMPLATE_SUPI';
commit;
SQL
    [ "$(test_subscribers)" = "$n" ] || return 1
    ( umask 077; sed -e 's/^  msin:.*/  msin: "'"$FIRST_MSIN"'"/' -e 's/^  key:.*/  key: "'"$k"'"/' -e 's/^  opc:.*/  opc: "'"$opc"'"/' \
        config/packetrusher/packetrusher.yaml > "$STATE_DIR/generator.yaml" )
}

unseed() {
    local t left=0 n
    for t in $TABLES; do db -c "delete from $t where supi ~ '$SUPI_RE'" >/dev/null || return 1; done
    for t in $TABLES; do n="$(db -c "select count(*) from $t where supi ~ '$SUPI_RE'")"; left=$((left + ${n:-1})); done
    rm -f "$STATE_DIR/generator.yaml"
    [ "$left" = 0 ]
}

stop_measuring() {
    [ -n "$SAMPLER_PID" ] && { kill "$SAMPLER_PID" 2>/dev/null; wait "$SAMPLER_PID" 2>/dev/null; SAMPLER_PID=""; }
    docker stop -t 10 "$CAP" >/dev/null 2>&1
}

# stop_generator: SIGINT makes PacketRusher deregister what is still registered and exit.
stop_generator() {
    [ "$(docker inspect -f '{{.State.Running}}' "$GEN" 2>/dev/null)" = true ] || return 0
    docker kill -s INT "$GEN" >/dev/null 2>&1
    local i; for i in $(seq 1 60); do
        [ "$(docker inspect -f '{{.State.Running}}' "$GEN" 2>/dev/null)" = true ] || return 0; sleep 1
    done
    pwarn "the generator did not stop in 60 s, removing it"; return 1
}

undo() {
    local rc=0 left i
    [ "$CLEANED" = 1 ] && return 0
    CLEANED=1
    trap '' INT TERM                          # a second Ctrl+C must not abandon the clean-up
    stop_generator || true
    stop_measuring
    docker rm -f "$GEN" "$CAP" >/dev/null 2>&1
    # A UE that vanished without deregistration is released by the AMF's implicit deregistration
    # (mobile reachable timer, TS 23.501 §5.4.1.1): wait for it before removing its subscription.
    for i in $(seq 1 60); do
        left="$(curl -s -m 5 localhost:9002/amf/v1/ue-contexts | jq -r '[.[].supi|select(test("'"$SUPI_RE"'"))]|length' 2>/dev/null)"
        [ "$left" = 0 ] && break
        [ "$i" = 1 ] && plog "waiting for the AMF to release ${left:-?} test UE contexts (up to 5 min)"
        sleep 5
    done
    [ "$left" = 0 ] || { pwarn "${left:-?} test UE contexts are still in the AMF"; rc=1; }
    unseed || { pwarn "test subscribers could not be removed"; rc=1; }
    pool_override_off || { pwarn "the SMF/UPF config could not be restored"; rc=1; }
    trace_limit_off || { pwarn "jaeger could not be restored"; rc=1; }
    [ "$rc" = 0 ] || pwarn "clean-up incomplete: run 'make load-test-cleanup'"
    return $rc
}

on_signal() {
    trap '' INT TERM
    plog "interrupted, cleaning up"
    undo; exit 130
}

preflight() {
    require_cmds docker jq curl go openssl awk
    mkdir -p "$STATE_DIR" "$PERF_OUT_ROOT"
    local c
    for c in $CORE; do
        [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] || { pwarn "container $c is not running (make up-obs)"; exit 2; }
    done
    docker image inspect packetrusher-local >/dev/null 2>&1 || { pwarn "image packetrusher-local missing (make ran-up RAN=packetrusher PR_SCENARIO=none)"; exit 2; }
    for c in packetrusher packetrusher-n2 "$GEN"; do
        [ "$(docker inspect -f '{{.State.Running}}' "$c" 2>/dev/null)" = true ] && { pwarn "$c is running and holds the generator's addresses"; exit 2; }
    done
    if [ "$(test_subscribers)" != 0 ] || [ -e "$STATE_DIR/pool-active" ] || [ -e "$STATE_DIR/jaeger-active" ]; then
        pwarn "a previous run was not cleaned up: run 'make load-test-cleanup'"; exit 2
    fi
    [ "$(db -c "select count(*) from subscription_auth where supi='$TEMPLATE_SUPI'")" = 1 ] || { pwarn "template subscriber $TEMPLATE_SUPI missing"; exit 2; }
    GOWORK=off go build -o "$TOOL" ./tools/cp-load || exit 2
}

consistency() { # core_consistency_check through the MCP server: number of error findings, or "?"
    curl -s -m 60 -X POST "$MCP_URL/mcp" -H 'Content-Type: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"core_consistency_check","arguments":{}}}' \
        | jq -r '.result.content[0].text // empty' 2>/dev/null | tee "$1" \
        | jq -r '[.findings[]|select(.severity=="error" or (.check|endswith("_unreachable")))]|length' 2>/dev/null || echo "?"
}

# run_one <load|soak> <ues>
run_one() {
    local mode="$1" n="$2" t0 since start stop loaded drain base errs rc=0 mem drops host=localhost tr args loops=1 end idle=0
    RUN_DIR="$(perf_new_run "cp-$mode-$n")"; GEN_EXITS=0
    base="$(contexts)"
    plog "$mode: $n UEs, run directory $RUN_DIR, contexts before (AMF SMF UPF BSF): $base"
    case "$base" in *\?*) pwarn "an NF gauge is not readable before the run: cannot measure"; return 1 ;; esac
    [ "$FAULT" = nometrics ] && host=192.0.2.1   # TEST-NET-1 (RFC 5737)
    since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    docker rm -f "$CAP" "$GEN" >/dev/null 2>&1
    docker run -d --name "$CAP" --network container:amf --cap-add NET_ADMIN --cap-add NET_RAW -v "$RUN_DIR:/out" "$PERF_IMAGE" \
        tcpdump -i any -s 0 -B 16384 -w /out/n2.pcap 'sctp and (host 172.30.1.20 or host 172.30.1.21)' >/dev/null || return 1
    "$TOOL" sample -out "$RUN_DIR/samples.jsonl" -host "$host" 2> "$RUN_DIR/sampler.log" & SAMPLER_PID=$!
    sleep 12

    if [ "$mode" = load ]; then
        tr=$((1000 / RATE)); loaded=$((n * tr / 1000 + HOLD)); drain=$((n * tr / 1000 + 20))
        args="--tr $tr --td $(( (loaded + 10) * 1000 ))"
        [ "$FAULT" = kill ] && args="--tr $tr"
    else
        loops=$(( (SOAK_MIN * 60 + CYCLE_S - 1) / CYCLE_S ))
        tr=$((1000 / SOAK_RATE)); loaded=$((loops * CYCLE_S)); drain=$((n * tr / 1000 + 20 + loops * 2))   # each cycle runs a little longer than CYCLE_S
        args="--tr $tr --loop --lc $loops --idl 15000 --tbr 5000 --xnh 30000 --ngh 42000 --td 60000 --tbrr 5000"
        plog "soak: $loops cycles of $CYCLE_S s"
    fi
    # shellcheck disable=SC2086 # args is a flag list
    docker compose --profile handover run -d --no-deps --name "$GEN" -v "$STATE_DIR/generator.yaml:/cp-load.yaml:ro" \
        packetrusher --config /cp-load.yaml multi-ue-pdu -n "$n" $args >/dev/null 2>"$RUN_DIR/generator-start.log" \
        || { pwarn "the generator did not start: $(tail -1 "$RUN_DIR/generator-start.log")"; GEN_EXITS=1; }
    # The loaded period starts with the first UE, not with the container (its entrypoint probes addresses first).
    for _ in $(seq 1 30); do
        [ "$(docker logs "$GEN" 2>&1 | grep -c 'TESTING REGISTRATION')" -gt 0 ] && break
        [ "$(docker inspect -f '{{.State.Running}}' "$GEN" 2>/dev/null)" = true ] || break
        sleep 1
    done
    start="$(now)"; stop=$((start + loaded + 2)); t0=0
    while [ "$(now)" -lt $((stop + 10 + drain)) ]; do
        # Finished once every UE has deregistered (three polls in a row at the starting counts).
        if [ "$(now)" -ge $((stop + 10)) ]; then
            if [ "$(contexts)" = "$base" ]; then idle=$((idle + 1)); else idle=0; fi
            [ "$idle" -ge 3 ] && break
        fi
        if [ "$(docker inspect -f '{{.State.Running}}' "$GEN" 2>/dev/null)" != true ]; then
            pwarn "the generator exited early"; GEN_EXITS=1; break
        fi
        mem="$(tail -1 "$RUN_DIR/samples.jsonl" 2>/dev/null | jq -r '.host.mem_available // empty | ./1048576 | floor' 2>/dev/null)"
        if [ -n "$mem" ] && [ "$mem" -lt "$MEM_MIN_MIB" ]; then
            pwarn "only $mem MiB free in the Docker VM: stopping"; GEN_EXITS=1; break
        fi
        if [ "$FAULT" = kill ] && [ "$(now)" -ge "$stop" ]; then plog "fault: killing the generator"; docker kill "$GEN" >/dev/null; break; fi
        if [ $(( $(now) - t0 )) -ge 60 ]; then t0="$(now)"; plog "$(( (t0 - start) ))s contexts $(contexts), ${mem:-?} MiB free"; fi
        sleep 2
    done
    [ "$(now)" -lt "$stop" ] && stop="$(now)"
    [ "$stop" -gt "$start" ] || stop=$((start + 1))
    stop_generator || GEN_EXITS=1
    wait_contexts "$base" 60 || true
    sleep 11                                  # two more samples with the final state
    end="$(now)"
    stop_measuring
    docker logs "$GEN" > "$RUN_DIR/generator.log" 2>&1
    docker logs "$CAP" > "$RUN_DIR/capture.log" 2>&1
    { docker logs --since "$since" pcf; docker logs --since "$since" udm; } 2>&1 \
        | grep -E '"msg":"(SmPolicyControl_Create responded|SmPolicyControl_Delete|AM policy association (created|deleted)|SDM subscription (created|deleted)|AMF (de)?registered at UDM)"' > "$RUN_DIR/ledger.jsonl"
    drops="$(awk '/dropped by kernel/{print $1}' "$RUN_DIR/capture.log")"
    errs="$(consistency "$RUN_DIR/consistency.json")"
    perf_env_manifest "$RUN_DIR"
    args=""
    [ "$mode" = soak ] && args="-idle -handover -warmup $(( loaded / 5 > n * tr / 1000 + CYCLE_S ? loaded / 5 : n * tr / 1000 + CYCLE_S ))"
    # shellcheck disable=SC2086
    "$TOOL" report -dir "$RUN_DIR" -mode "$mode" -ues "$n" -rate "$([ "$mode" = load ] && echo "$RATE" || echo "$SOAK_RATE")" \
        -p95 "$P95_MS" -start "$start" -stop "$stop" -end "$end" -cycles "$loops" -generator-exits "$GEN_EXITS" \
        -capture-drops "${drops:--1}" -consistency-errors "$([ "$errs" = "?" ] || [ -z "$errs" ] && echo -1 || echo "$errs")" $args || rc=1
    docker rm -f "$GEN" "$CAP" >/dev/null 2>&1
    return $rc
}

main() {
    local n max=0 best=0 rc=0 before after others
    case "$MODE" in
        cleanup) mkdir -p "$STATE_DIR"; undo && plog "clean"; return $(( $? ? 2 : 0 )) ;;
        load) ;;
        soak) LEVELS="$SOAK_UES" ;;
        *) sed -n '2,38p' "${BASH_SOURCE[0]}"; return 2 ;;
    esac
    preflight
    for n in $LEVELS; do [ "$n" -gt "$max" ] && max="$n"; done
    [ "$max" -le "$MAX_UES" ] || { pwarn "at most $MAX_UES UEs"; return 2; }
    before="$(db -c 'select count(*) from subscription_auth')"
    others="$(db -c "select md5(string_agg(supi||enc_permanent_key||enc_opc_key, ',' order by supi)) from subscription_auth")"
    trap on_signal INT TERM
    trap 'undo' EXIT
    # 253 usable addresses in the repo pool; keep room for the sessions already up.
    if [ "$max" -gt 200 ]; then
        local base; base="$(contexts)"
        pool_override_on || return 2
        wait_contexts "$base" 90 || pwarn "continuing with the contexts above as the baseline"
    fi
    if [ "$MODE" = soak ]; then trace_limit_on || { pwarn "jaeger could not be recreated"; return 2; }; fi
    seed "$max" || { pwarn "could not create the test subscribers"; return 2; }
    plog "subscribers: $before before, $(db -c 'select count(*) from subscription_auth') with $max test subscribers"
    for n in $LEVELS; do
        if run_one "$MODE" "$n"; then best="$n"; else rc=1; plog "level $n FAILED, ramp stopped"; break; fi
    done
    undo || rc=2
    trap - EXIT
    after="$(db -c 'select count(*) from subscription_auth')"
    plog "subscribers: $before before, $after after"
    if [ "$after" != "$before" ] || [ "$others" != "$(db -c "select md5(string_agg(supi||enc_permanent_key||enc_opc_key, ',' order by supi)) from subscription_auth")" ]; then
        pwarn "the subscribers are not the same as before the run"; rc=2
    fi
    plog "highest clean level: $best UEs (requested $max); reports in $PERF_OUT_ROOT"
    return $rc
}

main
