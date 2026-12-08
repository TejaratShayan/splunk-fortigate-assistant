"""Synthetic FortiGate traffic for demo mode. Documentation-only addresses (RFC 5737); no real network."""
import random
from collections import defaultdict
from datetime import UTC, datetime

from .models import Query
from .spl import BLOCKED_ACTIONS

FIREWALLS = [('FGT-EDGE-01', 'FGVM01DEMO000001'), ('FGT-DC-02', 'FGVM01DEMO000002')]
CLIENTS = [f'192.0.2.{n}' for n in (10, 11, 12, 15, 21, 34, 57, 88, 101, 140)]
SERVERS = {'web': '198.51.100.20', 'db': '198.51.100.31', 'mon': '198.51.100.45', 'dns': '198.51.100.53'}
EXTERNAL = ['203.0.113.7', '203.0.113.66', '203.0.113.129', '203.0.113.200']
SCANNER = '192.0.2.250'
POLICIES = {
    # policy id: (name, src pool, dst pool, ports, src intf, dst intf, nat, share)
    11: ('LAN-to-Internet', CLIENTS, EXTERNAL, [443, 80, 53], 'lan', 'wan1', 'snat', 34),
    22: ('Web-DMZ-Inbound', EXTERNAL, [SERVERS['web']], [443, 80], 'wan1', 'dmz', 'dnat', 20),
    31: ('Admin-SSH', CLIENTS[:3], list(SERVERS.values()), [22], 'lan', 'dmz', 'noop', 6),
    45: ('Monitoring-to-Servers', [SCANNER], list(SERVERS.values()), [10050, 161, 443], 'lan', 'dmz', 'noop', 14),
    52: ('App-to-DB', [SERVERS['web']], [SERVERS['db']], [5432], 'dmz', 'dmz', 'noop', 12),
    0: ('', EXTERNAL + CLIENTS[5:], list(SERVERS.values()), [3389, 445, 23, 3000, 8080], 'wan1', 'dmz', 'noop', 14),
}
ENDINGS = [('close', 70), ('client-rst', 8), ('server-rst', 6), ('timeout', 12), ('accept', 4)]


def _population(earliest: str, latest: str) -> list[dict]:
    start = datetime.strptime(earliest, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC).timestamp()
    end = datetime.strptime(latest, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC).timestamp()
    span = max(60, end - start)
    rng = random.Random(int(start // 3600))
    count = int(min(20000, max(300, span / 2.4)))
    ids, weights = list(POLICIES), [POLICIES[i][7] for i in POLICIES]
    events = []
    for n in range(count):
        policy = rng.choices(ids, weights)[0]
        name, sources, destinations, ports, srcintf, dstintf, nat, _ = POLICIES[policy]
        devname, devid = FIREWALLS[0] if policy in (11, 22, 0) else FIREWALLS[1]
        blocked = policy == 0 or (policy == 31 and rng.random() < 0.15)
        original = 'deny' if blocked else rng.choices([e for e, _ in ENDINGS], [w for _, w in ENDINGS])[0]
        src, dst = rng.choice(sources), rng.choice(destinations)
        port = rng.choice(ports)
        event = {'_time': f'{start + rng.random() * span:.3f}', 'devname': devname, 'devid': devid, 'vd': 'root',
                 'policyid': str(policy), 'srcip': src, 'srcport': str(rng.randint(32768, 60999)), 'srcintf': srcintf,
                 'dstip': dst, 'dstport': str(port), 'dstintf': dstintf, 'proto': '17' if port in (53, 161) else '6',
                 'service': {443: 'HTTPS', 80: 'HTTP', 53: 'DNS', 22: 'SSH', 3389: 'RDP', 445: 'SMB', 23: 'TELNET',
                             5432: 'PostgreSQL', 10050: 'tcp/10050', 161: 'SNMP', 3000: 'tcp/3000', 8080: 'tcp/8080'}[port],
                 'action': 'blocked' if blocked else ('allowed' if original == 'accept' else 'teardown'),
                 'original_action': original, 'trandisp': nat, 'sessionid': str(100000 + n),
                 'sentbyte': str(0 if blocked else rng.randint(300, 900000)), 'rcvdbyte': str(0 if blocked else rng.randint(200, 4000000))}
        if name:
            event['policyname'] = name
        if nat == 'snat':
            event.update(transip='203.0.113.10', transport=str(rng.randint(1024, 65000)))
        if nat == 'dnat':
            event.update(tranip='198.51.100.120', tranport=str(port))
        events.append(event)
    return events


def _match(event: dict, query: Query, excluded: list[str]) -> bool:
    checks = (('srcip', query.source_ip), ('dstip', query.destination_ip), ('transip', query.translated_source_ip),
              ('tranip', query.translated_destination_ip))
    if any(value is not None and event.get(field) != str(value) for field, value in checks):
        return False
    if query.source_interface and event['srcintf'] != query.source_interface:
        return False
    if query.destination_interface and event['dstintf'] != query.destination_interface:
        return False
    if query.nat != 'any' and event['trandisp'] != query.nat:
        return False
    if query.policy_id is not None and event['policyid'] != str(query.policy_id):
        return False
    if query.firewall and query.firewall not in (event['devname'], event['devid']):
        return False
    if query.port is not None and event['dstport'] != str(query.port):
        return False
    if query.blocked_only and event['action'] not in BLOCKED_ACTIONS:
        return False
    if query.exclude_sources and event['srcip'] in excluded:
        return False
    return True


def _values(items) -> list[str] | str | None:
    unique = sorted({str(item) for item in items if item not in (None, '')})
    return None if not unique else unique[0] if len(unique) == 1 else unique


def search(query: Query, view: str, *, earliest: str, latest: str, max_rows: int, excluded: list[str]) -> dict:
    events = [e for e in _population(earliest, latest) if _match(e, query, excluded)]
    events.sort(key=lambda e: float(e['_time']), reverse=True)
    total_logs = len(events)
    if view == 'events':
        rows = events[:max_rows]
        return _result(rows, max_rows, total_rows=total_logs, total_logs=total_logs)
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in events:
        firewall, policy = event['devname'], event['policyid']
        net = tuple(event.get(key, '(missing)') for key in ('srcintf', 'dstintf', 'trandisp', 'transip', 'tranip'))
        if view == 'usage':
            key = (firewall, 'root', policy)
        elif view == 'timeline':
            key = (int(float(event['_time']) // 3600 * 3600), firewall, 'root', policy, event['original_action'], *net)
        elif view == 'actions':
            key = (firewall, 'root', policy, event['action'], event['original_action'], *net)
        else:
            key = (firewall, 'root', policy, event['srcip'], event['dstip'], event['dstport'], event['original_action'], *net)
        groups[key].append(event)
    rows = []
    net_names = ('srcintf', 'dstintf', 'trandisp', 'transip', 'tranip')
    for key, items in groups.items():
        times = [float(e['_time']) for e in items]
        if view == 'usage':
            ports = sorted({e['dstport'] for e in items}, key=int)
            row = {'firewall': key[0], 'vd': key[1], 'policy_id': key[2], 'log_count': str(len(items)),
                   'first_seen': f'{min(times):.3f}', 'last_seen': f'{max(times):.3f}',
                   'blocked_logs': str(sum(e['action'] in BLOCKED_ACTIONS for e in items)),
                   'distinct_sources': str(len({e['srcip'] for e in items})),
                   'distinct_destinations': str(len({e['dstip'] for e in items})), 'distinct_ports': str(len(ports)),
                   'policy_name': _values(e.get('policyname') for e in items), 'actions': _values(e['action'] for e in items),
                   'bytes_sent': str(sum(int(e['sentbyte']) for e in items)),
                   'bytes_received': str(sum(int(e['rcvdbyte']) for e in items)),
                   'dst_ports': ports if len(ports) <= 10 else ports[:10] + [f'+{len(ports) - 10} more']}
        elif view == 'timeline':
            row = {'_time': str(key[0]), 'firewall': key[1], 'vd': key[2], 'policy_id': key[3], 'original_action': key[4],
                   **dict(zip(net_names, key[5:])), 'log_count': str(len(items)), 'actions': _values(e['action'] for e in items)}
        else:
            head = ('firewall', 'vd', 'policy_id', 'action') if view == 'actions' else ('firewall', 'vd', 'policy_id', 'srcip', 'dstip', 'dstport')
            row = {**dict(zip(head, key)), 'original_action': key[len(head)], **dict(zip(net_names, key[len(head) + 1:])),
                   'log_count': str(len(items)), 'first_seen': f'{min(times):.3f}', 'last_seen': f'{max(times):.3f}',
                   'policy_name': _values(e.get('policyname') for e in items), 'actions': _values(e['action'] for e in items)}
        rows.append(row)
    order = {'usage': lambda r: -int(r['log_count']), 'timeline': lambda r: -float(r['_time'])}.get(view, lambda r: -float(r['last_seen']))
    rows.sort(key=order)
    return _result(rows[:max_rows], max_rows, total_rows=len(rows), total_logs=total_logs)


def _result(rows, max_rows, *, total_rows, total_logs):
    return {'results': rows, 'row_count': len(rows), 'capped': total_rows > max_rows, 'partial': False,
            'elapsed_ms': 40 + len(rows) // 4, 'total_rows': total_rows, 'total_logs': total_logs}
