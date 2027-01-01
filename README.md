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
- Low-entropy payload encoding and decoding in both directions (server
  replies in low-entropy mode after the client sends low-entropy data).
- Traffic pattern configuration (`nonce`, `padding`, `lowEntropy`) with
  deterministic implicit generation from a seed or explicit base64 config.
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
| `mieru_traffic_pattern on\|off` | stream, server | unset (`off`) | Enable or disable traffic pattern; `on` activates implicit generation from seed |
| `mieru_traffic_pattern_seed <int32>` | stream, server | host-derived | Seed for deterministic implicit traffic pattern generation |
| `mieru_traffic_pattern_unlock_all on\|off` | stream, server | `off` | Allow implicit generation to choose from the full option set |
| `mieru_traffic_pattern_nonce type=random\|printable\|printable_subset\|fixed [apply_to_all_udp=on\|off] [min_len=N] [max_len=N] [hex=...]` | stream, server | — | Nonce prefix rewriting; `min_len`/`max_len` in `[0,12]`; `hex=` is repeatable up to 32 prefixes of at most 12 bytes |
| `mieru_traffic_pattern_padding max_middle=N max_end=N` | stream, server | — | Middle and end padding length caps in `[0,255]` (`0` disables padding) |
| `mieru_traffic_pattern_low_entropy mode=off\|32\|40\|48\|56 [mask_rotation=none\|right_1..15\|left_1..15]` | stream, server | — | Low-entropy mode and mask rotation (`mode=56` is deprecated and mapped to `48`; `mode=ascii` is rejected) |
| `mieru_traffic_pattern_tcp_fragment [enable=on\|off] [max_sleep_ms=N] [target=session\|first_write] [min_len=N] [max_len=N] [max_fragments=N]` | stream, server | — | TCP segment fragmentation; `max_sleep_ms` in `[0,100]`, `min_len`/`max_len` in `[0,1024]` (`0` = automatic sizing), `max_fragments` `0` (default cap 16) or `2..16` |
| `mieru_traffic_pattern_encoded <base64>` | stream, server | — | Base64-encoded `TrafficPattern` protobuf; overrides inherited fine-grained settings |

All eight `mieru_traffic_pattern*` directives can appear in `stream` or
`server` context. In a `server` block, fine-grained directives inherit from
`stream` field by field, a server `encoded` directive replaces the parent
configuration as a whole, and `mieru_traffic_pattern off` disables an
inherited pattern. Within one scope, `mieru_traffic_pattern_encoded` and any
fine-grained `mieru_traffic_pattern_{seed,unlock_all,nonce,padding,low_entropy,tcp_fragment}`
directive are mutually exclusive.

Traffic pattern example:

```nginx
stream {
    server {
        listen 9000;
        mieru on;
        mieru_user name=alice password=s3cret;
        mieru_traffic_pattern on;
        mieru_traffic_pattern_seed 42;
        mieru_traffic_pattern_nonce type=printable min_len=4 max_len=8;
        mieru_traffic_pattern_padding max_middle=0 max_end=16;
        mieru_traffic_pattern_low_entropy mode=32 mask_rotation=left_2;
        mieru_traffic_pattern_tcp_fragment enable=on target=first_write min_len=8 max_len=32 max_sleep_ms=5 max_fragments=4;
        proxy_pass 127.0.0.1:8080;
    }
}
```

TCP fragmentation (`tcpFragment`) is supported both via the fine-grained
`mieru_traffic_pattern_tcp_fragment` directive and via `mieru_traffic_pattern_encoded`.
On TCP it splits matching outbound segments into pieces and optionally waits
between pieces with a non-blocking event timer (`max_sleep_ms` in `[0,100]` ms;
0 disables the wait). `target=session` fragments session control segments
(protocols 2..5); `target=first_write` fragments only the first outbound segment.
When `tcpFragment` is enabled on a TCP listener, the module also sets
`TCP_NODELAY` on the downstream socket (best effort, non-fatal) so fragments
are not coalesced by Nagle even when the sleep is 0. For UDP listeners
`tcpFragment` may be configured or inherited without error and has no effect
on the UDP transport. Note that configuring `mieru_traffic_pattern_tcp_fragment`
alone still enables `trafficPattern` (implicit generation still runs for
`nonce` and `padding` fields that are not explicitly set).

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
- Low-entropy traffic pattern applies to `stream` data segments and low-entropy
  UDP data after the client sends low-entropy data.
- Quota counters are not persisted across process restarts (reload preserves them).
- UDP session migration (NAT rebinding) terminates the session on a different worker.

## License

GPL-3.0. See [LICENSE](LICENSE).

Bundled dependencies: [libsodium](https://doc.libsodium.org/) (ISC).
