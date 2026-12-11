"""Unit tests for cmfd-nodes.py with made-up peers and a small location file (python -m unittest)."""
import gzip
import importlib.util
import json
import re
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('nodes', Path(__file__).with_name('cmfd-nodes.py'))
nodes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nodes)

NOW = 1_800_000_000
DAY = 86400
RELAY, LISTENER, WALLET, NEIGHBOUR, UNPLACED = '9.9.9.9', '8.8.4.4', '1.0.0.1', '1.0.0.2', '45.0.0.9'
GEO = '\n'.join([
    '1.0.0.0,1.0.0.255,OC,AU,Queensland,"South Brisbane",-27.4767,153.017',
    '8.8.4.0,8.8.4.255,NA,US,California,"Mountain View",37.4223,-122.085',
    '9.9.9.0,9.9.9.255,EU,DE,Hesse,Frankfurt,50.1109,8.6821',
    '45.0.0.0,45.0.0.255,ZZ,ZZ,,,0,0',
    '2001:db8::,2001:db8::ffff,EU,DE,Hesse,Frankfurt,50.1,8.6',
]) + '\n'
CONFIG = {'name': 'Test relay', 'address': RELAY, 'labels': {RELAY: 'Test relay'}, 'coarse': set()}


def peer(address, direction, seen=NOW - 10, height=1000):
    return {'address': address, 'direction': direction, 'last_success': seen, 'last_seen': seen or NOW,
            'remote_height': height if seen else None}


def status(*peers, height=1000):
    return {'accepted_height': height, 'peers': list(peers)}


class NodeFeedTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.geo, self.state, self.output = root / 'geo.csv.gz', root / 'state' / 'state.json', root / 'public' / 'nodes.json'
        with gzip.open(self.geo, 'wt', encoding='utf-8', newline='') as handle:
            handle.write(GEO)

    def run_once(self, document, config=CONFIG, now=NOW):
        return nodes.run_once(self.state, config, document, self.geo, self.output, now, DAY)

    def test_only_completed_sessions_at_public_addresses_are_kept(self):
        tracked = {}
        nodes.observe(tracked, status(
            peer(LISTENER + ':29444', 'outbound'), peer(WALLET, 'inbound'),
            peer(NEIGHBOUR + ':29444', 'outbound', seen=None),   # advertised, never answered
            peer('10.0.0.5', 'inbound'), peer('not an address', 'inbound'),
        ), CONFIG, NOW, DAY)
        self.assertEqual(set(tracked), {RELAY, LISTENER, WALLET})
        self.assertTrue(tracked[LISTENER]['listening'])
        self.assertFalse(tracked[WALLET]['listening'])

    def test_feed_holds_places_and_counts_and_never_an_address(self):
        document = self.run_once(status(
            peer(LISTENER + ':29444', 'outbound'), peer(WALLET, 'inbound'), peer(NEIGHBOUR, 'inbound', height=10),
            peer(UNPLACED, 'inbound'), peer('[2606:4700:4700::1111]:29444', 'outbound'),
        ))
        self.assertEqual(document['schema'], 'CMFD_NODES_V1')
        self.assertEqual((document['generated_at'], document['window_seconds'], document['observer'], document['height']),
                         (NOW, DAY, 'Test relay', 1000))
        self.assertEqual(document['unlocated'], 2)   # no usable location row, and an IPv6 address
        self.assertEqual(document['places'], [
            {'country': 'AU', 'region': 'Queensland', 'city': 'South Brisbane', 'lat': -27.48, 'lon': 153.02,
             'nodes': 2, 'listening': 0, 'at_tip': 1, 'labels': []},
            {'country': 'DE', 'region': 'Hesse', 'city': 'Frankfurt', 'lat': 50.11, 'lon': 8.68,
             'nodes': 1, 'listening': 1, 'at_tip': 1, 'labels': ['Test relay']},
            {'country': 'US', 'region': 'California', 'city': 'Mountain View', 'lat': 37.42, 'lon': -122.08,
             'nodes': 1, 'listening': 1, 'at_tip': 1, 'labels': []},
        ])
        published = self.output.read_text()
        self.assertEqual(json.loads(published), document)
        self.assertIsNone(re.search(r'\d+\.\d+\.\d+\.\d+', published))
        for address in (RELAY, LISTENER, WALLET, NEIGHBOUR, UNPLACED, '2606:4700'):
            self.assertNotIn(address, published)
        self.assertIn(WALLET, self.state.read_text())   # the private state is what remembers addresses

    def test_a_coarse_address_is_published_without_its_city(self):
        document = self.run_once(status(peer(WALLET, 'inbound')), {**CONFIG, 'coarse': {WALLET}})
        place = next(place for place in document['places'] if place['country'] == 'AU')
        self.assertEqual((place['city'], place['lat'], place['lon']), ('', -27, 153))

    def test_nodes_stay_for_the_window_and_then_drop_out(self):
        self.run_once(status(peer(WALLET, 'inbound', seen=NOW - 10)))
        later = self.run_once(status(), now=NOW + DAY - 60)   # the relay restarted and lists nobody
        self.assertEqual(sum(place['nodes'] for place in later['places']), 2)
        gone = self.run_once(status(), now=NOW + DAY + 60)
        self.assertEqual([place['labels'] for place in gone['places']], [['Test relay']])
        self.assertNotIn(WALLET, self.state.read_text())

    def test_a_height_from_an_old_session_is_not_compared_with_the_tip(self):
        document = self.run_once(status(peer(WALLET, 'inbound', seen=NOW - 3600, height=1000), height=1000))
        place = next(place for place in document['places'] if place['country'] == 'AU')
        self.assertEqual((place['nodes'], place['at_tip']), (1, 0))

    def test_a_failed_round_leaves_the_last_feed_in_place(self):
        self.run_once(status(peer(WALLET, 'inbound')))
        before = self.output.read_text()
        with self.assertRaises(KeyError):
            self.run_once({'accepted_height': 1001}, now=NOW + 120)   # a malformed status read
        self.assertEqual(self.output.read_text(), before)

    def test_an_address_that_cannot_be_placed_is_looked_up_once(self):
        peers = status(peer(UNPLACED, 'inbound'), peer('[2606:4700:4700::1111]:29444', 'outbound'))
        self.assertEqual(self.run_once(peers)['unlocated'], 2)
        self.geo.unlink()   # a second lookup would fail without the location file
        self.assertEqual(self.run_once(peers, now=NOW + 120)['unlocated'], 2)

    def test_config_file(self):
        path = Path(self.directory.name) / 'nodes.conf'
        path.write_text('[observer]\nname = Test relay\naddress = 9.9.9.9\n\n[labels]\n9.9.9.9 = Test relay\n'
                        '8.8.4.4 = Seed\n\n[coarse]\n1.0.0.1\n')
        self.assertEqual(nodes.read_config(path), {
            'name': 'Test relay', 'address': '9.9.9.9',
            'labels': {'9.9.9.9': 'Test relay', '8.8.4.4': 'Seed'}, 'coarse': {'1.0.0.1'},
        })


if __name__ == '__main__':
    unittest.main()
