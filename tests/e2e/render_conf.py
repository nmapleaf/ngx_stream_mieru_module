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


def render_nginx(module, run, port, user, password, workers, replay_size, gate='',
                 udp_reuseport=True, udp=False, scenario=''):
    reuseport = ' reuseport' if workers >= 2 and udp_reuseport and not gate else ''
    tcp_reuseport = ' reuseport' if workers >= 2 else ''
    udp = (f'server {{ listen 127.0.0.1:{port} udp{reuseport}; mieru on; '
           f'mieru_user name={user} password={password}; mieru_mtu 1400; }}') if udp or gate else ''
    text = substitute('nginx.conf.tpl', {
        'MODULE_SO': module, 'RUN_DIR': run, 'PORT_MIERU': port,
        'MIERU_USER': user, 'MIERU_PASSWORD': password,
        'WORKERS': 2 if gate in ('early', 'late', 'udp-no-reuseport') else workers, 'REPLAY_SHM_SIZE': replay_size,

        'REUSEPORT_OPT': tcp_reuseport,
        'UDP_SERVER_BLOCK': udp,
    })
    if gate == 'late':
        text = text.replace('worker_processes 2;\n', '') + '\nworker_processes 2;\n'
    if scenario:
        primary = f'mieru_user name={user} password={password};'
        if scenario.startswith('quota-'):
            users = (f'mieru_user name=quota_user password={password} quota_days=1 quota_mb=1; '
                     f'mieru_user name=alice password={password};')
            text = text.replace('stream {', 'stream {\n    mieru_quota_shm_size 16m;')
        else:
            users = (f'mieru_user name=strict_user password={password}; '
                     f'mieru_user name=loop_user password={password} allow_loopback_ip;')
        text = text.replace(primary, users)
        if scenario == 'egress':
            return text
    return text.replace('mieru on;', 'mieru on; mieru_allow_loopback_destination on;')


def render_client(port, socks, rpc, user, password, workers, protocol, low_entropy=''):
    udp = ', ' + json.dumps({'port': port, 'protocol': 'UDP'}) if protocol == 'UDP' else ''
    text = substitute('client_config.json.tpl', {
        'PORT_SERVER': port, 'PORT_SOCKS5': socks, 'PORT_RPC': rpc,
        'MIERU_USER': user, 'MIERU_PASSWORD': password, 'UDP_PORT_BINDING': udp,
    })
    config = json.loads(text)
    if low_entropy:
        config['profiles'][0]['trafficPattern'] = {'lowEntropy': {'mode': low_entropy}}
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
    parser.add_argument('--gate', choices=['early', 'late', 'udp-no-reuseport'], default='')
    parser.add_argument('--quota-invalid', choices=['days-zero', 'mb-zero', 'days-33', 'unpaired'])
    parser.add_argument('--scenario', choices=['', 'quota-TCP', 'quota-UDP', 'egress', 'global'], default='')
    parser.add_argument('--udp', action='store_true')
    parser.add_argument('--no-udp-reuseport', action='store_true')
    parser.add_argument('--protocol', choices=['TCP', 'UDP'], default='TCP')
    parser.add_argument('--low-entropy', choices=['', 'LOW_ENTROPY_MODE_32',
                                                'LOW_ENTROPY_MODE_56'], default='')
    args = parser.parse_args()
    if args.kind == 'nginx':
        text = render_nginx(args.module, args.run, args.port, args.user, args.password,
                            args.workers, args.replay_size, args.gate,
                            not args.no_udp_reuseport, args.udp, args.scenario)
        if args.quota_invalid:
            if not args.scenario.startswith('quota-'):
                parser.error('--quota-invalid requires a quota scenario')
            invalid = {'days-zero': 'quota_days=0 quota_mb=1',
                       'mb-zero': 'quota_days=1 quota_mb=0',
                       'days-33': 'quota_days=33 quota_mb=1',
                       'unpaired': 'quota_days=1'}
            text = text.replace('quota_days=1 quota_mb=1', invalid[args.quota_invalid])
        print(text, end='')
    else:
        print(render_client(args.port, args.socks, args.rpc, args.user, args.password,
                            args.workers, args.protocol, args.low_entropy), end='')


if __name__ == '__main__':
    main()
