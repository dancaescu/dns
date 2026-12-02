import unittest
from fleet_checks import database_profile_fingerprint, mydns_exec_path, same_soa_response


def response(serial=100, **changes):
    return dict({'name': 'example.invalid.', 'protocol': 'udp', 'rcode': 0,
                 'answers': [f'ns.example.invalid. hostmaster.example.invalid. {serial} 300 300 86400 3600']}, **changes)


class LiveChecks(unittest.TestCase):
    def test_known_native_paths_are_explicitly_supported(self):
        for path in ['/usr/local/sbin/mydns', '/usr/local/sbin/mydns.stable']:
            self.assertEqual(mydns_exec_path('{ path=' + path + ' ; argv[]=... }'), path)
        with self.assertRaises(ValueError):
            mydns_exec_path('{ path=/unexpected/program ; argv[]=... }')
    def test_monitor_observations_do_not_change_bound_profile(self):
        first = '[portal]\nhostname=localhost\nusername=user\npassword=secret\nactive=1\npriority=10\n'
        second = first.replace('active=1', 'active=0').replace('priority=10', 'priority=80')
        self.assertEqual(database_profile_fingerprint(first), database_profile_fingerprint(second))

    def test_credentials_endpoints_tls_and_structure_remain_bound(self):
        first = '[portal]\nhostname=localhost\npassword=secret\nssl_ca=/etc/ca.pem\nactive=1\npriority=10\n'
        for old, new in [('secret', 'changed'), ('localhost', 'remote'), ('ca.pem', 'other.pem'), ('portal', 'other'), ('\n', '\r\n')]:
            self.assertNotEqual(database_profile_fingerprint(first), database_profile_fingerprint(first.replace(old, new)))

    def test_ambiguous_monitor_fields_fail_closed(self):
        for value in ['yes', '1 extra', '2']:
            with self.assertRaises(ValueError):
                database_profile_fingerprint('[portal]\nactive=' + value + '\n')
        with self.assertRaises(Exception):
            database_profile_fingerprint('[portal]\nactive=1\nactive=0\n')

    def test_same_and_forward_serial(self):
        self.assertTrue(same_soa_response(response(), response()))
        self.assertTrue(same_soa_response(response(), response(105)))

    def test_rfc1982_wrap(self):
        self.assertTrue(same_soa_response(response(2**32 - 2), response(3)))

    def test_regression_and_ambiguous_half_range(self):
        self.assertFalse(same_soa_response(response(), response(99)))
        self.assertFalse(same_soa_response(response(0), response(2**31)))

    def test_missing_or_changed_nonserial_answer(self):
        self.assertFalse(same_soa_response(response(), response(answers=[])))
        self.assertFalse(same_soa_response(response(), response(answers=['other.invalid. hostmaster.example.invalid. 105 300 300 86400 3600'])))
        self.assertFalse(same_soa_response(response(), response(rcode=2)))


if __name__ == '__main__':
    unittest.main()
