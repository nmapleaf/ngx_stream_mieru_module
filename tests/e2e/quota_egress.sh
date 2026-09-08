#!/usr/bin/env bash
# Sourced only after the normal harness has established nginx/HTTP identities.
# All client launches, reloads and cleanup use run_e2e.sh's audited helpers.
v2c_client() { # label user protocol
    V2C_LABEL=$1
    V2C_CONFIG=$RUN_DIR/client-v2c-$1.json
    V2C_LOG=$LOG_DIR/client-v2c-$1.log
    render_client_conf "$V2C_CONFIG" "$PASS1" "$PORT_MIERU" "$3" "$2"
    client_start_checked "$V2C_CONFIG" "$V2C_LOG" "$1"
}

v2c_stop() {
    client_stop "$V2C_CONFIG" "$V2C_LOG"
    wait_port_free "$PORT_SOCKS5" 5 || die "V2c SOCKS port not released"
}

v2c_fetch() { # label host file success|quota|udp-reject|silent
    local label=$1 host=$2 file=$3 want=$4 rc=0 before log_before max_time=15
    before=$(wc -l < "$LOG_DIR/http.log")
    log_before=$(wc -l < "$V2C_LOG")
    [ "$want" = silent ] && max_time=3
    curl --noproxy '' -sS --max-time "$max_time" -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://$host:$PORT_HTTP/$file" > "$RUN_DIR/$label.out" \
        2> "$LOG_DIR/$label-curl.log" || rc=$?
    if [ "$want" = success ]; then
        [ "$rc" -eq 0 ] && cmp -s "$RUN_DIR/$label.out" "$RUN_DIR/www/$file" \
            || die "V2c $label transfer failed rc=$rc; stop for src investigation"
        ok "V2c $label byte-exact"
    else
        # TCP egress intentionally emits no close frame; a bounded timeout is
        # part of that wire contract. Quota/UDP must return a decoded close.
        [ "$rc" -ne 0 ] && { [ "$want" = silent ] || [ "$rc" -ne 28 ]; } \
            && [ ! -s "$RUN_DIR/$label.out" ] \
            || die "V2c $label expected empty failure, got rc=$rc"
        [ "$(wc -l < "$LOG_DIR/http.log")" -eq "$before" ] \
            || die "V2c $label unexpectedly reached HTTP upstream"
        ok "V2c $label rejected rc=$rc, empty body, zero HTTP requests"
    fi
    python3 "$SCRIPT_DIR/assert_quota_egress.py" request --run "$RUN_DIR" \
        --log "$V2C_LOG" --boundary "$log_before" --label "$label" --want "$want" \
        || die "V2c $label client session/wire evidence failed"
}

run_v2c_scenario() {
    local protocol quota_day sample
    case "$V2C_SCENARIO" in
        quota-*)
            quota_day=$(( $(date +%s) / 86400 ))
            protocol=${V2C_SCENARIO#quota-}
            # Go compares integer MiB strictly greater than quota_mb: 1.5 MiB
            # is still allowed for quota_mb=1; use 2.5 MiB to exceed it.
            python3 -c 'import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(bytes(range(256))*10240)' \
                "$RUN_DIR/www/quota.bin" || die "quota payload generation failed"
            v2c_client quota-first quota_user "$protocol"
            v2c_fetch quota-first 127.0.0.1 quota.bin success
            # A new curl opens a new SOCKS/mieru session in the same quota window.
            v2c_fetch quota-second 127.0.0.1 known.txt quota
            v2c_stop
            if [ "$WORKERS" -gt 1 ]; then
                # Fresh official UDP sockets/TCP connections sample reuseport.
                # Audit after quit must map quota-only failures to every worker.
                for sample in $(seq 1 16); do
                    v2c_client quota-sample-$sample quota_user "$protocol"
                    v2c_fetch quota-sample-$sample 127.0.0.1 known.txt quota
                    v2c_stop
                done
            fi
            v2c_client quota-control alice "$protocol"
            v2c_fetch quota-control 127.0.0.1 quota.bin success
            v2c_stop
            reload_nginx_checked "V2c quota same-size reload" "$PASS1" "$REPLAY_SHM_SIZE" \
                || die "V2c quota reload identity closure failed"
            v2c_client quota-reload quota_user "$protocol"
            v2c_fetch quota-reload 127.0.0.1 known.txt quota
            v2c_stop
            [ "$(( $(date +%s) / 86400 ))" -eq "$quota_day" ] \
                || die "quota scenario crossed UTC day boundary; rerun in one window"
            ok "V2c quota initial/second/control/reload share UTC day $quota_day"
            ;;
        egress)
            for protocol in TCP UDP; do
                v2c_client strict-$protocol strict_user "$protocol"
                if [ "$protocol" = TCP ]; then
                    v2c_fetch strict-loop-$protocol 127.0.0.1 known.txt silent
                    v2c_fetch strict-private 10.255.255.1 known.txt silent
                    # Allowed fallback in R3: failed request and no dial error
                    # or upstream connection log. No SYN claim is made here.
                    if grep -E 'connect\(\).*failed|upstream.*10\.255\.255\.1|connect to 10\.255\.255\.1' \
                        "$RUN_DIR/nginx-error.log"; then
                        die "private precheck attempted upstream connection"
                    fi
                    ok "V2c private rejection: no upstream connection/dial failure log"
                else
                    v2c_fetch strict-loop-$protocol 127.0.0.1 known.txt udp-reject
                fi
                v2c_stop
                v2c_client loop-$protocol loop_user "$protocol"
                v2c_fetch loop-$protocol 127.0.0.1 known.txt success
                v2c_stop
            done
            ;;
        global)
            v2c_client global strict_user TCP
            v2c_fetch global 127.0.0.1 known.txt success
            v2c_stop
            ;;
    esac
}
