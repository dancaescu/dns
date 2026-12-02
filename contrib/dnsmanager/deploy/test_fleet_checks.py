import unittest
from fleet_checks import same_soa_response


def response(serial=100, **changes):
    return dict({'name': 'example.invalid.', 'protocol': 'udp', 'rcode': 0,
                 'answers': [f'ns.example.invalid. hostmaster.example.invalid. {serial} 300 300 86400 3600']}, **changes)


class LiveChecks(unittest.TestCase):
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
