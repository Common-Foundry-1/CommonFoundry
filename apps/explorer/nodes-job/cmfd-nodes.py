#!/usr/bin/env python3
"""Common Foundry mainnet node map feed.

Reads the peers a relay has completed sessions with (its local /v1/status), keeps the
ones seen in the last day, looks each address up in the DB-IP City Lite file, and
publishes how many nodes are at each place as JSON. The published file holds places
and counts only, never an address.

Usage: cmfd-nodes.py --state DIR --geo FILE --config FILE [--status-url URL] [--output FILE]
                      [--once] [--interval SECONDS] [--window-hours N]
The config file names this relay and the nodes shown by name; see README.md.
"""
import argparse
import configparser
import csv
import gzip
import ipaddress
import json
import os
import tempfile
import time
import urllib.request
from pathlib import Path

SCHEMA = 'CMFD_NODES_V1'
AT_TIP_BLOCKS = 5     # a node this close to the relay's height counts as at the tip
FRESH_SECONDS = 300   # a height is compared with the relay's only for a session this recent
MAX_NODES = 5000      # bound on the state file


def log(*parts):
    print(time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), *parts, flush=True)


def read_config(path):
    """[observer] name, address; [labels] address = name; [coarse] one address per line."""
    parser = configparser.ConfigParser(allow_no_value=True, delimiters=('=',), interpolation=None)
    parser.optionxform = str
    with open(path, encoding='utf-8') as handle:
        parser.read_file(handle)
    return {
        'name': parser['observer']['name'],
        'address': parser['observer']['address'],
        'labels': dict(parser['labels']) if parser.has_section('labels') else {},
        'coarse': set(parser['coarse']) if parser.has_section('coarse') else set(),
    }


def fetch_status(url, timeout=45):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.loads(response.read())


def peer_ip(address):
    """The public IP in '1.2.3.4:29444', '1.2.3.4' or '[2001:db8::1]:29444', else None."""
    host = address
    if address.startswith('['):
        host = address[1:].split(']')[0]
    elif address.count(':') == 1:
        host = address.split(':')[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def observe(nodes, status, config, now, window):
    """Fold one status read into `nodes` (address -> seen, listening, behind) and drop old entries."""
    height = status['accepted_height']
    for peer in status['peers']:
        seen = peer.get('last_success')
        ip = peer_ip(peer['address'])
        if not seen or ip is None:
            continue   # no completed session, or a private address
        node = nodes.setdefault(ip, {'seen': 0, 'listening': False, 'behind': None})
        if peer['direction'] == 'outbound':
            node['listening'] = True   # the relay connected out to it, so it accepts connections
        node['seen'] = max(node['seen'], seen)
        if peer.get('remote_height') is not None and now - seen <= FRESH_SECONDS:
            node['behind'] = max(0, height - peer['remote_height'])
    nodes[config['address']] = {'seen': int(now), 'listening': True, 'behind': 0}
    for ip in [ip for ip, node in nodes.items() if node['seen'] < now - window]:
        del nodes[ip]
    for ip in sorted(nodes, key=lambda ip: nodes[ip]['seen'])[:max(0, len(nodes) - MAX_NODES)]:
        del nodes[ip]


def v4_number(text):
    a, b, c, d = text.split('.')
    return (int(a) << 24) | (int(b) << 16) | (int(c) << 8) | int(d)


def locate(addresses, geo_path):
    """Place of each IPv4 address, or None. One pass over the DB-IP CSV, which is sorted by range start."""
    places = {ip: None for ip in addresses}
    targets = sorted((v4_number(ip), ip) for ip in addresses if ':' not in ip)
    index = 0
    with gzip.open(geo_path, 'rt', encoding='utf-8', newline='') as handle:
        for row in csv.reader(handle):
            if index >= len(targets) or ':' in row[0]:
                break
            end = v4_number(row[1])
            if end < targets[index][0]:
                continue
            start = v4_number(row[0])
            while index < len(targets) and targets[index][0] <= end:
                if targets[index][0] >= start and len(row[3]) == 2 and row[3] != 'ZZ':
                    places[targets[index][1]] = {
                        'country': row[3], 'region': row[4][:80], 'city': row[5][:80],
                        'lat': round(float(row[6]), 2), 'lon': round(float(row[7]), 2),
                    }
                index += 1
    return places


def build_feed(nodes, geo, config, height, now, window):
    places, unlocated = {}, 0
    for ip, node in nodes.items():
        place = geo.get(ip)
        if not place:
            unlocated += 1
            continue
        if ip in config['coarse']:
            place = {**place, 'city': '', 'lat': round(place['lat']), 'lon': round(place['lon'])}
        key = (place['country'], place['region'], place['city'], place['lat'], place['lon'])
        entry = places.setdefault(key, {**place, 'nodes': 0, 'listening': 0, 'at_tip': 0, 'labels': []})
        entry['nodes'] += 1
        entry['listening'] += node['listening']
        entry['at_tip'] += node['behind'] is not None and node['behind'] <= AT_TIP_BLOCKS
        if ip in config['labels']:
            entry['labels'].append(config['labels'][ip])
    for entry in places.values():
        entry['labels'].sort()
    return {
        'schema': SCHEMA,
        'generated_at': int(now),
        'window_seconds': int(window),
        'observer': config['name'],
        'height': height,
        'unlocated': unlocated,
        'places': sorted(places.values(), key=lambda p: (-p['nodes'], p['country'], p['region'], p['city'])),
    }


def write_file(document, path, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(document, separators=(',', ':')) + '\n').encode()
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.nodes-')
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def run_once(state_path, config, status, geo_path, output, now, window):
    """One round: fold the status in, look up new addresses, save the state, publish the feed."""
    state = json.loads(state_path.read_text()) if state_path.exists() else {'nodes': {}, 'geo': {}}
    observe(state['nodes'], status, config, now, window)
    missing = [ip for ip in state['nodes'] if ip not in state['geo']]
    if missing:
        state['geo'].update(locate(missing, geo_path))
    state['geo'] = {ip: place for ip, place in state['geo'].items() if ip in state['nodes']}
    write_file(state, state_path, 0o600)   # holds addresses: readable by the service user only
    document = build_feed(state['nodes'], state['geo'], config, status['accepted_height'], now, window)
    write_file(document, output, 0o644)
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--geo', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--status-url', default='http://127.0.0.1:29443/v1/status')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--interval', type=float, default=120)
    parser.add_argument('--window-hours', type=float, default=24)
    args = parser.parse_args()
    config = read_config(args.config)
    output = args.output or args.state / 'nodes.json'
    while True:
        try:
            document = run_once(args.state / 'state.json', config, fetch_status(args.status_url), args.geo,
                                output, time.time(), args.window_hours * 3600)
            log('published places', len(document['places']),
                'nodes', sum(place['nodes'] for place in document['places']), 'unlocated', document['unlocated'])
        except Exception as error:  # keep the service alive; the last feed stays published and ages out
            log('error:', error)
            if args.once:
                raise
        if args.once:
            return
        time.sleep(args.interval)


if __name__ == '__main__':
    main()
