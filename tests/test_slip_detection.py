import unittest
from anticheat import SlipClassifier, SequenceUnwrapper, CS_SERVER_MASK, SLOT_MS, SLIP_MS, PAUSE_MS

def p2p(seq, length=16):
    data = bytearray(length)
    data[:2] = b'\x00\x00'
    data[2:4] = (seq & 0xffff).to_bytes(2, "big")
    return bytes(data)

def cs(seq, length=24):
    data = bytearray(length)
    data[:2] = b'\xf1\x88'
    raw = (0xffff - (seq & 0xffff)) ^ CS_SERVER_MASK
    data[9:11] = raw.to_bytes(2, "big")
    return bytes(data)

class SequenceUnwrapperTests(unittest.TestCase):
    def test_forward_rollover(self):
        u = SequenceUnwrapper()
        self.assertEqual([u.push(x) for x in (65534, 65535, 0, 1)], [65534, 65535, 65536, 65537])

    def test_reverse_rollover(self):
        u = SequenceUnwrapper()
        self.assertEqual([u.push(x) for x in (1, 0, 65535, 65534)], [1, 0, -1, -2])

    def test_small_reorder_does_not_unwrap(self):
        u = SequenceUnwrapper()
        self.assertEqual([u.push(x) for x in (100, 99, 100)], [100, 99, 100])

class P2PClassifierTests(unittest.TestCase):
    def test_clean_54fps_sequence(self):
        c = SlipClassifier()
        for i in range(10):
            r = c.inspect(p2p(i), i / 54)
            if i:
                self.assertFalse(r.slip)
                self.assertAlmostEqual(r.expected_ms, SLOT_MS, places=5)
                self.assertEqual(r.mode, "p2p")

    def test_sequence_jump_flags_current_packet(self):
        c = SlipClassifier()
        c.inspect(p2p(0), 0.0)
        r = c.inspect(p2p(5), 1 / 54)
        self.assertTrue(r.slip)
        self.assertGreaterEqual(abs(r.jump_ms), SLIP_MS)

    def test_exact_threshold_is_flagged(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(11), (SLOT_MS + SLIP_MS) / 1000)
        self.assertTrue(r.slip)

    def test_below_threshold_is_not_flagged(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(11), (SLOT_MS + SLIP_MS - 1) / 1000)
        self.assertFalse(r.slip)

    def test_pause_reanchors_next_packet(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(11), (PAUSE_MS + 1) / 1000)
        self.assertTrue(r.paused)
        self.assertEqual((r.anomaly_type, r.types), ("HOLD", {"HOLD"}))
        self.assertFalse(c.inspect(p2p(12), (PAUSE_MS + 1) / 1000 + 1 / 54).slip)

    def test_short_and_wrong_signature_payloads_ignored(self):
        c = SlipClassifier()
        self.assertIsNone(c.inspect(b'\x00\x00', 0.0))
        self.assertIsNone(c.inspect(b'not eFootball data', 0.0))
        self.assertIsNone(c.inspect(b'\xf1\x88' + bytes(20), 0.0))

class ClientServerClassifierTests(unittest.TestCase):
    def test_clean_counter_timing(self):
        c = SlipClassifier()
        for i in range(10):
            r = c.inspect_client_server(cs(i), i / 54)
            if i:
                self.assertFalse(r.slip)
                self.assertAlmostEqual(r.expected_ms, SLOT_MS, places=5)
                self.assertEqual(r.mode, "client-server")

    def test_decodes_counter_and_detects_jump(self):
        c = SlipClassifier()
        c.inspect_client_server(cs(0), 0.0)
        r = c.inspect_client_server(cs(5), 1 / 54)
        self.assertTrue(r.slip)
        self.assertEqual(r.sequence, 5)
        self.assertEqual(r.mode, "client-server")

    def test_counter_rollover(self):
        c = SlipClassifier()
        c.inspect_client_server(cs(65534), 0.0)
        self.assertEqual(c.inspect_client_server(cs(65535), 1 / 54).sequence, 65535)
        self.assertEqual(c.inspect_client_server(cs(0), 2 / 54).sequence, 65536)
        self.assertFalse(c.inspect_client_server(cs(1), 3 / 54).slip)

    def test_short_and_wrong_signature_payloads_ignored(self):
        c = SlipClassifier()
        self.assertIsNone(c.inspect_client_server(b'\xf1\x88', 0.0))
        self.assertIsNone(c.inspect_client_server(b'\x00\x00' + bytes(20), 0.0))
        self.assertIsNone(c.inspect_client_server(b'ordinary UDP data', 0.0))

class NamedAnomalyTests(unittest.TestCase):
    def test_hold_classification(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(11), 0.060)
        self.assertTrue(r.slip)
        self.assertEqual(r.anomaly_type, "HOLD")

    def test_burst_classification(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(14), SLOT_MS / 1000)
        self.assertTrue(r.slip)
        self.assertEqual(r.anomaly_type, "BURST")

    def test_stall_classification(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(10), 0.060)
        self.assertTrue(r.slip)
        self.assertEqual(r.anomaly_type, "STALL")

    def test_reorder_classification(self):
        c = SlipClassifier()
        c.inspect(p2p(10), 0.0)
        r = c.inspect(p2p(9), SLOT_MS / 1000)
        self.assertTrue(r.slip)
        self.assertEqual(r.anomaly_type, "REORDER")
        self.assertEqual(r.sequence_delta, -1)

    def test_anomaly_counts_by_type(self):
        c = SlipClassifier()
        c.inspect(p2p(0), 0.0)
        c.inspect(p2p(1), 0.060)
        c.inspect(p2p(5), 0.060 + SLOT_MS / 1000)
        self.assertEqual(c.counts["HOLD"], 1)
        self.assertEqual(c.counts["BURST"], 1)

class DropPolicyTests(unittest.TestCase):
    def test_gap_after_loss_is_hold_and_idle_is_not(self):
        r = self.feed((1, 0), (6, 5 / 54), (7, 6 / 54), (8, 4.0))
        self.assertEqual([x.anomaly_type for x in r], [None, "HOLD", None, None])

    def feed(self, *items):
        c = SlipClassifier()
        return [c.inspect(p2p(s), t) for s, t in items]

    def test_hold_burst_and_stall_are_also_slip(self):
        for items, kind in ((((1, 0), (2, .06)), "HOLD"), (((1, 0), (5, .0185)), "BURST"), (((1, 0), (1, .06)), "STALL")):
            r = self.feed(*items)[-1]
            self.assertEqual(r.anomaly_type, kind)
            self.assertIn("SLIP", r.types)

    def test_duplicates_immediate_and_after_newer_packets(self):
        r = self.feed((1, 0), (1, .001), (2, .0185), (3, .037), (2, .038))
        self.assertEqual([x.anomaly_type for x in r], [None, "DUPLICATE", None, None, "DUPLICATE"])

    def test_late_packet_does_not_flag_the_next_good_one(self):
        r = self.feed((10, 0), (11, 1 / 54), (5, 1.1 / 54), (12, 2 / 54))
        self.assertEqual([x.anomaly_type for x in r], [None, None, "REORDER", None])

    def test_restarted_counter_recovers(self):
        for back in (1000, 100):
            c = SlipClassifier()
            for i in range(2000): c.inspect(p2p(i), i / 54)
            r = [c.inspect(p2p(2000 - back + i), (2000 + i) / 54) for i in range(60)]
            self.assertFalse(any(x.slip for x in r[12:]), back)

if __name__ == "__main__":
    unittest.main()
