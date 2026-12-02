import unittest
from catalog_merge import plan, verify_preimage

class MergeTests(unittest.TestCase):
    def test_adds_both_unique_sides_without_delete(self):
        p=plan([{'id':1,'cf_zone_id':'a','status':'active','favorite':1}], [{'id':2,'cf_zone_id':'b','status':'active'}], 'cloudflare_zones')
        self.assertEqual(p['primary'][0]['after']['cf_zone_id'],'b')
        self.assertEqual(p['peer'][0]['after']['favorite'],1)
        self.assertTrue(all(x['action']=='insert' for rows in p.values() for x in rows))
    def test_primary_state_preserved_for_matching_identity(self):
        a={'id':1,'cf_zone_id':'a','status':'active','deleted_at':'2026-01-01','favorite':1}
        b={**a,'status':'pending','deleted_at':None,'favorite':0}
        p=plan([a],[b],'cloudflare_zones')
        self.assertEqual(p['peer'][0]['after'],a)
        verify_preimage(p['peer'][0],b)
        with self.assertRaises(ValueError):verify_preimage(p['peer'][0],a)
    def test_identity_conflict_rejected(self):
        with self.assertRaises(ValueError):plan([{'id':1,'cf_zone_id':'a'}],[{'id':1,'cf_zone_id':'b'}],'cloudflare_zones')
    def test_same_provider_under_different_ids_requires_alignment(self):
        with self.assertRaisesRegex(ValueError,'explicit ID alignment'):
            plan([{'id':1,'cf_zone_id':'a'}],[{'id':2,'cf_zone_id':'a'}],'cloudflare_zones')
    def test_unreviewed_zone_change_rejected(self):
        with self.assertRaises(ValueError):plan([{'id':1,'cf_zone_id':'a','name':'a.example'}],[{'id':1,'cf_zone_id':'a','name':'b.example'}],'cloudflare_zones')
    def test_overlapping_dns_record_change_rejected(self):
        with self.assertRaises(ValueError):plan([{'id':1,'cf_record_id':'a','content':'one'}],[{'id':1,'cf_record_id':'a','content':'two'}],'cloudflare_records')
    def test_filled_insert_rejected(self):
        with self.assertRaises(ValueError):verify_preimage({'action':'insert','before':None},{'id':1})

if __name__=='__main__':unittest.main()
