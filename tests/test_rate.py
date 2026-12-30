import unittest
from engine import PacketRate, Engine, GAME_RATE, RATE_CEILING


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


class OutboundBudgetTests(unittest.TestCase):
    def _eng(self, clean):
        eng = Engine(block_types=frozenset(), limit_outbound=True)
        eng.rate.current = (max(clean, 0), clean)
        eng.rate.has_completed = True
        return eng

    def test_budget_is_floored_at_nominal_when_inbound_collapses(self):
        # A manipulated or dead inbound must never drag the outbound budget below the nominal rate.
        self.assertEqual(self._eng(0).outbound_budget(), GAME_RATE)    # dead inbound -> 54, not 0
        self.assertEqual(self._eng(20).outbound_budget(), GAME_RATE)   # throttled down -> floored

    def test_budget_tracks_clean_within_the_jitter_band(self):
        self.assertEqual(self._eng(55).outbound_budget(), 55)
        self.assertEqual(self._eng(100).outbound_budget(), RATE_CEILING)

    def test_budget_before_any_window_is_the_ceiling(self):
        eng = Engine(block_types=frozenset(), limit_outbound=True)
        self.assertEqual(eng.outbound_budget(), RATE_CEILING)


if __name__ == "__main__":
    unittest.main()
