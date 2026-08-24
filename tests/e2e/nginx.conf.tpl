# nginx runtime config for tests/e2e/run_e2e.sh.
# Placeholders (@...@) are substituted by the script; do not run directly.
load_module @MODULE_SO@;
pid @RUN_DIR@/nginx.pid;
error_log @RUN_DIR@/nginx-error.log info;
worker_processes 1;
events { worker_connections 1024; }
stream {
    server {
        listen 127.0.0.1:@PORT_MIERU@;
        mieru on;
        mieru_user name=@MIERU_USER@ password=@MIERU_PASSWORD@;
        mieru_mtu 1400;
    }
}
