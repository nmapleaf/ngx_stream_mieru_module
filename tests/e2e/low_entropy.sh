# Sourced by run_e2e.sh: isolated LE runs use its official-client, nginx,
# reload and pidfd ownership machinery. Relay is a direct child, no children.
LE_RELAY_PID=""
LE_RELAY_ST=""
LE_RELAY_EXE=""

le_relay_stop() {
    [ -n "$LE_RELAY_PID" ] || return 0
    local i rc=0 forced=0
    if pid_alive "$LE_RELAY_PID"; then
        timeout 5 python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$LE_RELAY_PID" \
            --starttime "$LE_RELAY_ST" --exe "$LE_RELAY_EXE" --sig TERM \
            >> "$LOG_DIR/le-relay-stop.log" 2>&1 || rc=$?
        [ "$rc" -eq 0 ] || [ "$rc" -eq 4 ] || return 1
    fi
    for i in $(seq 1 50); do pid_alive "$LE_RELAY_PID" || break; sleep 0.1; done
    if pid_alive "$LE_RELAY_PID"; then
        forced=1
        timeout 5 python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$LE_RELAY_PID" \
            --starttime "$LE_RELAY_ST" --exe "$LE_RELAY_EXE" --sig KILL \
            >> "$LOG_DIR/le-relay-stop.log" 2>&1 || return 1
        for i in $(seq 1 30); do pid_alive "$LE_RELAY_PID" || break; sleep 0.1; done
        pid_alive "$LE_RELAY_PID" && return 1
    fi
    rc=0
    wait "$LE_RELAY_PID" || rc=$?
    LE_RELAY_PID=""
    [ "$forced" -eq 0 ] && [ "$rc" -eq 0 ]
}

le_known() {
    local label=$1
    curl --noproxy '' -fsS --max-time 30 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
        "http://127.0.0.1:$PORT_HTTP/known.txt" > "$RUN_DIR/le-$label.out" \
        || die "LE $LE_SCENARIO $label known.txt download failed"
    cmp -s "$RUN_DIR/le-$label.out" "$RUN_DIR/www/known.txt" \
        || die "LE $LE_SCENARIO $label known.txt mismatch"
    ok "LE LOW_ENTROPY_MODE_32 $LE_SCENARIO $label known.txt byte-exact"
}

run_low_entropy() {
    local server=$PORT_MIERU i
    if [ "$LE_SCENARIO" = UDP ]; then
        make -C "$REPO_ROOT/tests" bin/udp_codec > "$LOG_DIR/le-codec-build.log" 2>&1 \
            || die "LE codec build failed"
        python3 "$SCRIPT_DIR/replay_probe_udp.py" serve --control "$RUN_DIR/le.sock" \
            --listen-port "$PORT_RELAY" --target-port "$PORT_MIERU" \
            --dump "$RUN_DIR/le-first.bin" --wire "$RUN_DIR/le-wire.json" \
            --counts "$RUN_DIR/le-counts.json" --ready "$RUN_DIR/le.ready" \
            > "$LOG_DIR/le-relay.log" 2>&1 &
        LE_RELAY_PID=$!
        LE_RELAY_ST=$(proc_starttime "$LE_RELAY_PID") || die "LE relay identity unavailable"
        LE_RELAY_EXE=$(readlink -f "$(command -v python3)")
        for i in $(seq 1 50); do
            [ -f "$RUN_DIR/le.ready" ] && break
            pid_alive "$LE_RELAY_PID" || die "LE relay exited before ready"
            sleep 0.1
        done
        [ -f "$RUN_DIR/le.ready" ] || die "LE relay readiness deadline exceeded"
        timeout 5 python3 "$SCRIPT_DIR/pidfd_sig.py" --pid "$LE_RELAY_PID" \
            --starttime "$LE_RELAY_ST" --exe "$LE_RELAY_EXE" --check-only \
            || die "LE relay ownership mismatch"
        server=$PORT_RELAY
    fi
    render_client_conf "$RUN_DIR/client-le.json" "$PASS1" "$server" "$LE_SCENARIO" "$MIERU_USER" LOW_ENTROPY_MODE_32
    client_start_checked "$RUN_DIR/client-le.json" "$LOG_DIR/client-le.log" "LE $LE_SCENARIO client"
    le_known initial
    if [ "$LE_SCENARIO" = UDP ]; then
        client_stop "$RUN_DIR/client-le.json" "$LOG_DIR/client-le.log"
        le_relay_stop || die "LE relay did not stop cleanly"
        timeout 40 python3 "$SCRIPT_DIR/assert_transport.py" wire "$RUN_DIR/le-wire.json" \
            --codec "$REPO_ROOT/tests/bin/udp_codec" --user "$MIERU_USER" --password "$PASS1" \
            > "$RUN_DIR/le-wire-proof.json" || die "LE authenticated wire proof failed"
        ok "LE UDP authenticated C2S DATA=10 / S2C DATA=7 (server LE send disabled)"
        # Keep the Python recording relay out of the high-throughput load path.
        render_client_conf "$RUN_DIR/client-le-direct.json" "$PASS1" "$PORT_MIERU" UDP "$MIERU_USER" LOW_ENTROPY_MODE_32
        client_start_checked "$RUN_DIR/client-le-direct.json" "$LOG_DIR/client-le-direct.log" "LE direct client"
    fi
    if [ "$LE_SCENARIO" = UDP ] && [ "$E2E_SKIP_BIG_FILE" -eq 0 ]; then
        curl --noproxy '' -fsS --max-time 900 -x "socks5h://127.0.0.1:$PORT_SOCKS5" \
            -o "$RUN_DIR/le-big.dl" "http://127.0.0.1:$PORT_HTTP/big.bin" \
            || die "LE UDP big file download failed"
        local h1 h2
        h1=$(sha256sum "$BIG" | cut -d' ' -f1)
        h2=$(sha256sum "$RUN_DIR/le-big.dl" | cut -d' ' -f1)
        [ "$h1" = "$h2" ] || die "LE UDP big file sha256 mismatch"
        ok "LE UDP ${BIG_FILE_MB}MB sha256 consistent ($h1)"
    fi
    le_known after_load
    local load_log=$LOG_DIR/client-le.log load_config=$RUN_DIR/client-le.json
    if [ "$LE_SCENARIO" = UDP ]; then
        load_log=$LOG_DIR/client-le-direct.log
        load_config=$RUN_DIR/client-le-direct.json
    fi
    cp "$load_log" "$LOG_DIR/client-le-load.log"
    timeout 5 python3 "$SCRIPT_DIR/assert_transport.py" log "$LOG_DIR/client-le-load.log" \
        || die "LE client unexpected close during load"
    client_stop "$load_config" "$load_log"
    reload_nginx_checked "LE $LE_SCENARIO same-size reload" "$PASS1" "$REPLAY_SHM_SIZE" \
        || die "LE reload audit failed"
    render_client_conf "$RUN_DIR/client-le-reload.json" "$PASS1" "$PORT_MIERU" "$LE_SCENARIO" "$MIERU_USER" LOW_ENTROPY_MODE_32
    client_start_checked "$RUN_DIR/client-le-reload.json" "$LOG_DIR/client-le-reload.log" "LE reload client"
    le_known reload
    client_stop "$RUN_DIR/client-le-reload.json" "$LOG_DIR/client-le-reload.log"
}
