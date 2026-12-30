import unittest
from engine import PacketRate, GAME_RATE, RATE_CEILING


class PacketRateTests(unittest.TestCase):
    def test_clean_is_capped_at_the_jitter_ceiling(self):
        # A burst of clean packets must not report clean above the jitter ceiling (56) — legit
        # seconds reach 55, so the cap is 56 not a hard 54; received keeps the true count.
        r = PacketRate()
        for i in range(60):
            r.add(i * 0.001, True)      # 60 clean packets inside second 0
        r.tick(1.5)                      # close second 0
        received, clean = r.current
        self.assertEqual(received, 60)   # received uncapped
        self.assertEqual(clean, RATE_CEILING)
        self.assertLessEqual(r.average()[1], RATE_CEILING)

    def test_normal_second_is_unchanged(self):
        r = PacketRate()
        for i in range(53):
            r.add(i * 0.001, True)
        r.add(0.054, False)              # one anomaly
        r.tick(1.5)
        self.assertEqual(r.current, (54, 53))   # under the cap: untouched


if __name__ == "__main__":
    unittest.main()
