import unittest
from engine import PacketRate, GAME_RATE


class PacketRateTests(unittest.TestCase):
    def test_clean_is_capped_at_the_game_rate(self):
        # A burst of more than 54 clean packets in one second must not report clean above 54,
        # though received keeps the true count (duplicates legitimately push it over).
        r = PacketRate()
        for i in range(60):
            r.add(i * 0.001, True)      # 60 clean packets inside second 0
        r.tick(1.5)                      # close second 0
        received, clean = r.current
        self.assertEqual(received, 60)   # received uncapped
        self.assertEqual(clean, GAME_RATE)
        self.assertLessEqual(r.average()[1], GAME_RATE)

    def test_normal_second_is_unchanged(self):
        r = PacketRate()
        for i in range(53):
            r.add(i * 0.001, True)
        r.add(0.054, False)              # one anomaly
        r.tick(1.5)
        self.assertEqual(r.current, (54, 53))   # under the cap: untouched


if __name__ == "__main__":
    unittest.main()
