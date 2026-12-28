import unittest
from engine import SmoothBuffer, SLOT_MS

SLOT = SLOT_MS / 1000.0


class SmoothBufferTests(unittest.TestCase):
    def test_even_cadence_stream_passes_through_unheld(self):
        b = SmoothBuffer()
        out, t = [], 0.0
        for i in range(20):
            out += b.offer(f"p{i}", t)
            t += SLOT
        self.assertEqual(out, [f"p{i}" for i in range(20)])
        self.assertEqual(b.paced, 0)                 # nothing needed holding
        self.assertEqual(b.passed, 20)

    def test_catch_up_burst_is_paced_out(self):
        b = SmoothBuffer()
        out = []
        out += b.offer("a", 0.000)                   # released at once
        out += b.offer("b", 0.001)                   # held ~1 slot
        out += b.offer("c", 0.002)                   # held ~2 slots
        self.assertEqual(out, ["a"])                 # only a is due immediately
        out += b.due(SLOT)                           # b's slot arrives
        out += b.due(2 * SLOT)                       # c's slot arrives
        self.assertEqual(out, ["a", "b", "c"])       # all delivered, in order
        self.assertEqual(b.paced, 2)
        self.assertGreater(b.max_hold_ms, 0.0)

    def test_depth_cap_lets_a_packet_through_unpaced(self):
        b = SmoothBuffer(max_hold_ms=SLOT_MS)        # allow at most ~1 slot of hold
        b.offer("a", 0.0)                            # released now; next_release = 1 slot
        b.offer("b", 0.0)                            # would wait 1 slot — within cap, held
        out = b.offer("c", 0.0)                      # would wait 2 slots — over cap → let through now
        self.assertIn("c", out)

    def test_order_is_preserved_across_a_drain(self):
        b = SmoothBuffer()
        b.offer("a", 0.0); b.offer("b", 0.001); b.offer("c", 0.002)
        tail = b.drain()
        self.assertEqual(tail, ["b", "c"])           # a already went; b,c flushed in order


if __name__ == "__main__":
    unittest.main()
