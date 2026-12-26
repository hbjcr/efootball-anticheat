import unittest
from match_session import MatchSessionTracker

def p2p():
    return b'\\x00\\x00' + bytes(14)

def cs(sig):
    return sig + bytes(20)

class MatchSessionTests(unittest.TestCase):
    def setUp(self):
        self.s = MatchSessionTracker()
        self.flow = ("peer", "local", 6000, 5000)
        self.out = ("local", "relay", 5000, 4000)
        self.inflow = ("relay", "local", 4000, 5000)

    def test_menu_signature_noise_does_not_enable_detector(self):
        for i in range(20):
            self.assertIsNone(self.s.observe(p2p(), True, self.flow, i * .018))
        self.assertNotIn(self.flow, self.s.p2p_active)

    def test_p2p_activates_only_after_100_game_packets(self):
        for i in range(99):
            self.assertIsNone(self.s.observe(p2p(), True, self.flow, i * .018))
        self.assertEqual(self.s.observe(p2p(), True, self.flow, 1.8), "p2p")
        self.assertIn(self.flow, self.s.p2p_active)

    def test_client_server_requires_e660_f088_pair(self):
        self.assertIsNone(self.s.observe(cs(b'\\xf1\\x88'), True, self.inflow, 1.0))
        self.assertIsNone(self.s.observe(cs(b'\\xe6\\x60'), False, self.out, 2.0))
        self.assertIsNone(self.s.observe(cs(b'\\xf0\\x88'), True, self.inflow, 2.1))
        self.assertIsNone(self.s.observe(cs(b'\\xf1\\x88'), True, self.inflow, 2.2))
        self.assertEqual(self.s.observe(cs(b'\\xf1\\x88'), True, self.inflow, 2.3), "client-server")

    def test_client_server_unpaired_reply_does_not_activate(self):
        self.s.observe(cs(b'\\xf0\\x88'), True, self.inflow, 3.0)
        self.assertIsNone(self.s.observe(cs(b'\\xf1\\x88'), True, self.inflow, 3.1))

    def test_timeout_resets_active_p2p_session(self):
        for i in range(100):
            self.s.observe(p2p(), True, self.flow, i * .01)
        self.s.expire(4.5)
        self.assertNotIn(self.flow, self.s.p2p_active)
        self.assertIsNone(self.s.observe(p2p(), True, self.flow, 4.6))

if __name__ == "__main__":
    unittest.main()
