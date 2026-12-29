import unittest
from dashboard import Dashboard, GAME_RATE


class DashboardTests(unittest.TestCase):
    def test_render_shows_all_regions_and_content(self):
        d = Dashboard(version="v9", flags="· repair")
        d.add_trace(101, "HOLD (300ms)", "delivered seq 101")
        d.set_buffer(105, [(106, 18.0), (108, 36.0)], "repaired 2 · lost 0 · dup 0")
        for _ in range(50):
            d.record(42, "clean")
        d.record(42, "reorder")
        d.set_rate(42, rx=54)
        d.alert("client-server reorder-injection detected")
        d.set_totals("chk 100 · CHEAT SIGNATURE 1")
        out = d.render_str(width=100)
        for expected in ("packets", "reorder buffer", "rx clock windows", "tx clock windows", "alerts",
                         "101", "HOLD (300ms)", "delivered seq 101",
                         "next", "105", "held 18ms", "reorder-injection", "CHEAT SIGNATURE 1"):
            self.assertIn(expected, out)

    def test_clock_row_is_54_cells_and_labels_the_rate(self):
        d = Dashboard()
        rx = d._clock_row(7, ["clean"], 32, "rx")     # 1 recorded + 53 pending
        tx = d._clock_row(7, ["clean"], 51, "tx")
        self.assertIn("rx 32/54", rx.plain)
        self.assertIn("tx 51/54", tx.plain)
        self.assertEqual(rx.plain.count("✓") + rx.plain.count("·"), GAME_RATE)

    def test_rx_and_tx_are_independent_tracks(self):
        d = Dashboard()
        # inbound collapses this second; a beat later the stalled client's outbound is suppressed
        d.record(43, "drop"); d.record(43, "fill")
        d.set_rate(43, rx=3)
        d.record_tx(44, "clean"); d.record_tx(44, "suppressed")
        d.set_tx_rate(44, 2)
        out = d.render_str(width=108)
        self.assertIn("rx 3/54", out)
        self.assertIn("tx 2/54", out)
        self.assertIn("S suppressed", out)        # tx legend
        self.assertIn("✗ dropped", out)           # rx legend
        self.assertEqual(len(d.rx_clocks), 1)
        self.assertEqual(len(d.tx_clocks), 1)

    def test_buffer_empty_queue_renders(self):
        d = Dashboard()
        d.set_buffer(None, [], "")
        out = d.render_str()
        self.assertIn("queue empty", out)

    def test_trace_is_bounded(self):
        d = Dashboard(trace_rows=5)
        for i in range(20):
            d.add_trace(i, "clean", "sent")
        self.assertEqual(len(d.trace), 5)


if __name__ == "__main__":
    unittest.main()
