import copy
import json
import unittest
from catalog_alignment import prepare, sql


def fixtures():
    primary = {
        'cloudflare_zones': [{'id': 10, 'cf_zone_id': 'zone-a', 'name': 'a.invalid', 'status': 'active', 'favorite': 1, 'created_at': 'old'},
                             {'id': 20, 'cf_zone_id': 'zone-b', 'name': 'b.invalid', 'status': 'active', 'favorite': 0, 'created_at': 'old'}],
        'cloudflare_records': [{'id': 100, 'zone_id': 10, 'cf_record_id': 'record-a', 'content': '192.0.2.1', 'created_at': 'primary'},
                               {'id': 200, 'zone_id': 20, 'cf_record_id': 'record-b', 'content': '192.0.2.2', 'created_at': 'primary'}],
    }
    peer = {'cloudflare_zones': [dict(primary['cloudflare_zones'][0], id=1, created_at='peer')],
            'cloudflare_records': [dict(primary['cloudflare_records'][0], id=2, zone_id=1, created_at='peer')],
            'cloudflare_load_balancers': [{'id': 30, 'zone_id': 1, 'description': 'preserve'}]}
    return primary, peer


class AlignmentTests(unittest.TestCase):
    def test_json_transport_preserves_numeric_id_mapping(self):
        primary, peer = fixtures()
        plan = prepare(primary, peer)
        self.assertEqual(sql(plan), sql(json.loads(json.dumps(plan))))
    def test_aligns_ids_and_preserves_history_and_related_load_balancers(self):
        primary, peer = fixtures()
        plan = prepare(primary, peer)
        self.assertEqual(plan['zoneMap'], {1: 10})
        self.assertEqual(plan['recordMap'], {2: 100})
        self.assertEqual(plan['desired']['cloudflare_records'][0]['created_at'], 'peer')
        self.assertEqual(plan['desired']['cloudflare_load_balancers'], [{'id': 30, 'zone_id': 10, 'description': 'preserve'}])
        self.assertEqual(plan['summary']['zonesInserted'], 1)
        self.assertEqual(plan['summary']['recordsInserted'], 1)
        self.assertNotIn('DELETE FROM', sql(plan).upper())

    def test_different_dns_content_is_not_silently_reconciled(self):
        primary, peer = fixtures()
        peer['cloudflare_records'][0]['content'] = '192.0.2.99'
        with self.assertRaisesRegex(ValueError, 'DNS record content differs'):
            prepare(primary, peer)

    def test_canonical_id_collision_is_rejected(self):
        primary, peer = fixtures()
        peer['cloudflare_zones'].append(dict(primary['cloudflare_zones'][1], id=10))
        with self.assertRaisesRegex(ValueError, 'occupied'):
            prepare(primary, peer)

    def test_primary_contains_every_peer_identity(self):
        primary, peer = fixtures()
        peer['cloudflare_records'][0]['cf_record_id'] = 'missing'
        with self.assertRaisesRegex(ValueError, 'missing'):
            prepare(primary, peer)


if __name__ == '__main__':
    unittest.main()
