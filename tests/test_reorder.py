import unittest
from engine import ReorderBuffer

S = 0.018  # ~one game-packet interval at 54/s


def feed(buf, seqs, start=0.0, step=S, expire_each=True):
    """Offer each sequence as its own item; return the delivery order."""
    out, t = [], start
    for s in seqs:
        out += buf.offer(s, s, t)
        if expire_each:
            out += buf.expire(t)
        t += step
    return out, t


class ReorderBufferTests(unittest.TestCase):
    def test_in_order_stream_passes_through_untouched(self):
        b = ReorderBuffer()
        out, _ = feed(b, [0, 1, 2, 3, 4])
        self.assertEqual(out, [0, 1, 2, 3, 4])
        self.assertEqual((b.repaired, b.lost, b.dup), (0, 0, 0))
        self.assertEqual(b.held, {})
        self.assertEqual(b.max_hold_ms, 0.0)  # nothing was ever held → no added latency

    def test_single_reorder_is_repaired_in_order(self):
        b = ReorderBuffer()
        out, _ = feed(b, [0, 1, 3, 2, 4])     # 3 arrives before 2
        self.assertEqual(out, [0, 1, 2, 3, 4])
        self.assertEqual(b.repaired, 1)       # 3 was held then delivered in place
        self.assertEqual((b.lost, b.dup), (0, 0))

    def test_genuine_loss_is_skipped_after_deadline(self):
        b = ReorderBuffer(deadline_s=0.05)
        out = []
        out += b.offer(0, 0, 0.0)
        out += b.offer(1, 1, 0.018)
        out += b.offer(3, 3, 0.036)           # gap at 2 → hold 3
        out += b.offer(4, 4, 0.054)           # hold 4
        self.assertEqual(out, [0, 1])          # nothing delivered while the gap is open
        out += b.expire(0.2)                   # 2 never came; past deadline → skip it
        self.assertEqual(out, [0, 1, 3, 4])
        self.assertEqual(b.lost, 1)            # slot 2 is a true loss
        self.assertEqual(b.repaired, 2)        # 3 and 4 delivered from the buffer

    def test_duplicate_is_dropped(self):
        b = ReorderBuffer()
        out, _ = feed(b, [0, 1, 1, 2])
        self.assertEqual(out, [0, 1, 2])
        self.assertEqual(b.dup, 1)

    def test_stale_packet_already_delivered_is_dropped(self):
        b = ReorderBuffer()
        out, _ = feed(b, [0, 1, 2, 0])        # 0 arrives again after 2 (far late)
        self.assertEqual(out, [0, 1, 2])
        self.assertEqual(b.dup, 1)

    def test_restart_reanchors(self):
        b = ReorderBuffer()
        out = []
        for s in (1000, 1001, 1002):
            out += b.offer(s, s, 0.0)
        out += b.offer(5, 5, 0.1)             # drop > REORDER_WINDOW → reconnect/restart
        self.assertEqual(out, [1000, 1001, 1002, 5])
        self.assertEqual(b.held, {})
        self.assertEqual(b.next, 6)

    def test_held_packet_adds_bounded_latency(self):
        b = ReorderBuffer(deadline_s=0.05)
        b.offer(0, 0, 0.0)
        b.offer(2, 2, 0.010)                   # hold 2 (gap at 1)
        out = b.offer(1, 1, 0.030)             # 1 fills the gap 20 ms later
        self.assertEqual(out, [1, 2])
        self.assertGreater(b.max_hold_ms, 0.0)
        self.assertLessEqual(b.max_hold_ms, 50.0)  # bounded by the deadline

    def test_over_capacity_forces_a_flush(self):
        b = ReorderBuffer(max_held=4)
        out = []
        out += b.offer(0, 0, 0.0)
        for i, s in enumerate((2, 3, 4, 5, 6)):   # gap at 1, pile up ahead of it
            out += b.offer(s, s, 0.018 + i * 0.001)
        self.assertNotIn(1, out)                   # slot 1 skipped
        self.assertEqual(out, [0, 2, 3, 4, 5, 6])
        self.assertEqual(b.lost, 1)

    def test_drain_flushes_remaining_in_order(self):
        b = ReorderBuffer()
        b.offer(0, 0, 0.0)
        b.offer(3, 3, 0.01)
        b.offer(2, 2, 0.02)
        self.assertEqual(b.drain(), [2, 3])        # held, in order, on shutdown


if __name__ == "__main__":
    unittest.main()
