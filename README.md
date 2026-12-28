# ngx_stream_mieru_module

Mieru protocol module for Nginx stream.

`ngx_stream_mieru_module` implements the [Mieru](https://github.com/enfein/mieru)
proxy protocol inside Nginx's stream subsystem. It enables Nginx to act as a
Mieru server, interoperable with the official Mieru client, while retaining
the performance and deployment model of native stream modules.

The module supports Mieru over TCP and UDP underlay, with multi-worker
shared replay protection, per-user traffic quotas, and egress policy control.

## Features

- Mieru TCP and UDP underlay in the Nginx stream subsystem.
- Interoperable with the official Mieru client (byte-exact).
- Multi-worker support with shared replay cache via `SO_REUSEPORT`.
- Per-user daily traffic quotas with shared-memory accounting.
- Egress policy: private/loopback destination precheck, per-user overrides.
- CIDR and domain-based egress deny rules with configurable default action.
- Low-entropy payload decoding (client-to-server).
- User authentication with hashed credentials and optional user hint.
- Nginx `reload` preserves replay cache and quota state.

## Build

Build against an Nginx source tree with stream enabled.

```sh
./configure \
  --with-stream \
  --add-dynamic-module=/path/to/ngx_stream_mieru_module
make modules
```

Requires [libsodium](https://doc.libsodium.org/) for XChaCha20-Poly1305 AEAD.

## Example

```nginx
load_module /path/to/ngx_stream_mieru_module.so;

stream {
    server {
        listen 9000;
        mieru on;
        mieru_user name=alice password=s3cret;
        proxy_pass 127.0.0.1:8080;
    }
}
```

Multi-worker UDP with quota and egress control:

```nginx
worker_processes 2;

stream {
    mieru_replay_shm_size 64m;
    mieru_quota_shm_size 16m;

    server {
        listen 9000 udp reuseport;
        mieru on;
        mieru_user name=alice password=s3cret quota_days=1 quota_mb=1024;
        mieru_egress_deny cidr 10.0.0.0/8;
        mieru_egress_default deny;
        proxy_pass 127.0.0.1:8080;
    }
}
```

## Directives

| Directive | Context | Default | Description |
|-----------|---------|---------|-------------|
| `mieru on\|off` | server | `off` | Enable Mieru proxy |
| `mieru_user name=<u> password=<p> [quota_days=N quota_mb=M] [allow_private_ip] [allow_loopback_ip]` | server | — | User credentials with optional quota and egress overrides |
| `mieru_mtu <size>` | server | `1400` | MTU for UDP fragmentation |
| `mieru_user_hint_mandatory on\|off` | server | `off` | Require user hint match |
| `mieru_replay_shm_size <size>` | stream | `64m` | Shared replay cache size |
| `mieru_quota_shm_size <size>` | stream | `16m` | Shared quota counter size |
| `mieru_egress_deny cidr\|domain <value>` | server | — | Egress deny rule (repeatable) |
| `mieru_egress_default allow\|deny` | server | `allow` | Default egress action |
| `mieru_allow_loopback_destination on\|off` | server | `off` | Allow loopback targets through precheck |
| `mieru_tcp_idle_timeout <time>` | stream, server | `0` | Close idle TCP downstream connections; `0` disables, nonzero minimum `60s` |

## Client Configuration

Use the official Mieru client. For UDP underlay, add a UDP port binding:

```json
{
    "profiles": [{
        "profileName": "default",
        "user": {"name": "alice", "password": "s3cret"},
        "servers": [{
            "ipAddress": "example.com",
            "portBindings": [
                {"port": 9000, "protocol": "UDP"}
            ]
        }]
    }],
    "activeProfile": "default",
    "socks5Port": 1080
}
```

## Limitations

- SOCKS5 `CONNECT` only; no `UDP ASSOCIATE` or `BIND`.
- Low-entropy encoding is supported for inbound (client-to-server) traffic only.
- Quota counters are not persisted across process restarts (reload preserves them).
- UDP session migration (NAT rebinding) terminates the session on a different worker.

## License

BSD-2-Clause. See [LICENSE](LICENSE).

Bundled dependencies: [libsodium](https://doc.libsodium.org/) (ISC).
