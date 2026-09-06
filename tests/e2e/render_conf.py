#!/usr/bin/env python3
"""Render scenario-specific configurations without TCP fallback in UDP tests."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def substitute(name, values):
    text = (ROOT / name).read_text()
    for key, value in values.items():
        text = text.replace('@' + key + '@', str(value))
    return text


def render_nginx(module, run, port, user, password, workers, replay_size, gate=''):
    udp = ''
    if workers == 1 or gate:
        udp = (f'server {{ listen 127.0.0.1:{port} udp; mieru on; '
               f'mieru_user name={user} password={password}; mieru_mtu 1400; }}')
    text = substitute('nginx.conf.tpl', {
        'MODULE_SO': module, 'RUN_DIR': run, 'PORT_MIERU': port,
        'MIERU_USER': user, 'MIERU_PASSWORD': password,
        'WORKERS': 2 if gate else workers, 'REPLAY_SHM_SIZE': replay_size,
        'REUSEPORT_OPT': ' reuseport' if workers > 1 else '',
        'UDP_SERVER_BLOCK': udp,
    })
    if gate == 'late':
        text = text.replace('worker_processes 2;\n', '') + '\nworker_processes 2;\n'
    return text


def render_client(port, socks, rpc, user, password, workers, protocol):
    if protocol == 'UDP' and workers != 1:
        raise ValueError('UDP scenarios require WORKERS=1')
    udp = ', ' + json.dumps({'port': port, 'protocol': 'UDP'}) if workers == 1 else ''
    text = substitute('client_config.json.tpl', {
        'PORT_SERVER': port, 'PORT_SOCKS5': socks, 'PORT_RPC': rpc,
        'MIERU_USER': user, 'MIERU_PASSWORD': password, 'UDP_PORT_BINDING': udp,
    })
    config = json.loads(text)
    server = config['profiles'][0]['servers'][0]
    server['portBindings'] = [b for b in server['portBindings'] if b['protocol'] == protocol]
    return json.dumps(config, indent=4) + '\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('kind', choices=['nginx', 'client'])
    parser.add_argument('--module')
    parser.add_argument('--run')
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--socks', type=int)
    parser.add_argument('--rpc', type=int)
    parser.add_argument('--user', required=True)
    parser.add_argument('--password', required=True)
    parser.add_argument('--workers', type=int, required=True)
    parser.add_argument('--replay-size', default='64m')
    parser.add_argument('--gate', choices=['early', 'late'], default='')
    parser.add_argument('--protocol', choices=['TCP', 'UDP'], default='TCP')
    args = parser.parse_args()
    if args.kind == 'nginx':
        print(render_nginx(args.module, args.run, args.port, args.user, args.password,
                           args.workers, args.replay_size, args.gate), end='')
    else:
        print(render_client(args.port, args.socks, args.rpc, args.user, args.password,
                            args.workers, args.protocol), end='')


if __name__ == '__main__':
    main()
