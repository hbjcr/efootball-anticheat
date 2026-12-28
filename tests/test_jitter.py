import unittest
from engine import JitterMonitor, SLOT_MS

SLOT = SLOT_MS / 1000.0   # seconds


class JitterMonitorTests(unittest.TestCase):
    def feed(self, gaps_ms):
        j = JitterMonitor()
        t = 0.0
        j.observe(t)
        for g in gaps_ms:
            t += g / 1000.0
            j.observe(t)
        return j

    def test_clean_stream_has_no_stalls(self):
        j = self.feed([SLOT_MS] * 50)          # perfect 18.5 ms cadence
        self.assertEqual((j.stalls, j.catchups), (0, 0))

    def test_stall_then_catchup_is_the_buffering_signature(self):
        # a packet 45 ms late (a stall), then one 5 ms behind (the held packet bunched)
        j = self.feed([SLOT_MS, 45.0, 5.0, SLOT_MS])
        self.assertEqual(j.stalls, 1)
        self.assertEqual(j.catchups, 1)

    def test_stall_without_catchup_counts_only_the_stall(self):
        j = self.feed([SLOT_MS, 45.0, SLOT_MS, SLOT_MS])   # late, then back to normal cadence
        self.assertEqual(j.stalls, 1)
        self.assertEqual(j.catchups, 0)

    def test_a_long_pause_is_not_a_micro_stall(self):
        j = self.feed([SLOT_MS, 400.0, SLOT_MS])   # >250 ms = pause/match gap, ignored
        self.assertEqual(j.stalls, 0)

    def test_counts_inbound_packets_for_a_rate(self):
        j = self.feed([SLOT_MS] * 9)
        self.assertEqual(j.late, 10)


if __name__ == "__main__":
    unittest.main()
