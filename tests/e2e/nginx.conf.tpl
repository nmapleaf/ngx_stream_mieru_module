# nginx runtime config for tests/e2e/run_e2e.sh.
# Placeholders (@...@) are substituted by the script; do not run directly.
load_module @MODULE_SO@;
pid @RUN_DIR@/nginx.pid;
error_log @RUN_DIR@/nginx-error.log info;
worker_processes @WORKERS@;
events { worker_connections 1024; }
stream {
    log_format mieru_pid '$pid $remote_port';
    # Keep the per-run access log enabled in both modes for lifecycle and
    # worker-ownership evidence; only multi-worker runs consume its mappings.
    access_log @RUN_DIR@/mieru-access.log mieru_pid;
    mieru_replay_shm_size @REPLAY_SHM_SIZE@;

    @UDP_SERVER_BLOCK@
    server {
        listen 127.0.0.1:@PORT_MIERU@@REUSEPORT_OPT@;
        # Server-level logs replace inheritance: retain the combined log and
        # add a TCP-only log so other protocols cannot alias source ports.
        access_log @RUN_DIR@/mieru-access.log mieru_pid;
        access_log @RUN_DIR@/mieru-tcp-access.log mieru_pid;
        mieru on;
        mieru_user name=@MIERU_USER@ password=@MIERU_PASSWORD@;
        mieru_mtu 1400;
    }
}
