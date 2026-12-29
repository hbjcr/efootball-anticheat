import unittest
from dashboard import Dashboard, GAME_RATE


class DashboardTests(unittest.TestCase):
    def test_render_shows_the_three_regions_and_content(self):
        d = Dashboard(version="v9", flags="· repair")
        d.add_trace(101, "HOLD (300ms)", "delivered seq 101")
        d.set_buffer(105, [(106, 18.0), (108, 36.0)], "repaired 2 · lost 0 · dup 0")
        for _ in range(50):
            d.record(42, "clean", rx=54, cln=54)
        d.record(42, "reorder")
        d.alert("client-server reorder-injection detected")
        d.set_totals("chk 100 · CHEAT SIGNATURE 1")
        out = d.render_str(width=100)
        for expected in ("packets", "reorder buffer", "clock windows", "alerts",
                         "101", "HOLD (300ms)", "delivered seq 101",
                         "next", "105", "held 18ms", "reorder-injection", "CHEAT SIGNATURE 1"):
            self.assertIn(expected, out)

    def test_clock_row_is_54_cells_and_shows_rx_and_tx(self):
        d = Dashboard()
        row = d._clock_row(7, ["clean"], 32, 30, 51)     # 1 recorded + 53 pending
        self.assertIn("rx 32/54", row.plain)
        self.assertIn("tx 51/54", row.plain)
        self.assertEqual(row.plain.count("✓") + row.plain.count("·"), GAME_RATE)

    def test_tx_shows_through_set_rate_and_omitted_until_known(self):
        d = Dashboard()
        d.record(9, "clean")                 # current window, tx not known yet
        self.assertNotIn("tx ", d.render_str())
        d.set_rate(9, rx=54, cln=54, tx=48)  # window completes
        out = d.render_str()
        self.assertIn("rx 54/54", out)
        self.assertIn("tx 48/54", out)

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
