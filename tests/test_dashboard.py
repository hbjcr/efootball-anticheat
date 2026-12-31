import time
import types
import unittest
from unittest import mock

import dashboard
from dashboard import Dashboard, GAME_RATE


class DashboardTests(unittest.TestCase):
    def test_render_shows_all_regions_and_content(self):
        d = Dashboard(version="v9", flags="· repair")
        d.add_trace(101, "REORDER")
        d.set_buffer(104, [(103, 434, 52, "sent", None), (134, 434, 53, "held", 48.0)],
                     note="gap: 104–133 missing (30)", stats="repaired 2 · lost 0 · dup 0")
        for _ in range(50):
            d.record(42, "clean")
        d.record(42, "reorder")
        d.set_rate(42, rx=54)
        d.alert("client-server reorder-injection detected")
        d.set_totals("chk 100 · CHEAT SIGNATURE 1")
        out = d.render_str(width=120)
        for expected in ("packets", "buffer", "rx clock windows", "tx clock windows", "alerts",
                         "101", "REORDER",
                         "next", "104", "134", "held", "48.00ms", "missing", "reorder-injection", "CHEAT SIGNATURE 1"):
            self.assertIn(expected, out)

    def test_alerts_are_stamped_with_the_live_inbound_context(self):
        d = Dashboard()
        d.record(35, "clean", seq=34655)                 # live rx position
        d.alert("client-server reorder-injection detected")
        text, ctx = d.alerts[-1]
        self.assertEqual(ctx, "sec 35 · seq 34655")
        out = d.render_str(width=160)
        self.assertIn("sec 35 · seq 34655", out)
        # an alert before any packet still renders (no context)
        d2 = Dashboard()
        d2.alert("warming up")
        self.assertEqual(d2.alerts[-1], ("warming up", ""))

    def test_clock_row_labels_the_count_without_a_hard_54_target(self):
        d = Dashboard()
        # a healthy completed second: 53 or 55 are normal jitter, shown as the count, no "/54"
        row53 = d._clock_row(7, ["clean"] * 53, 53, 1001, 1053, "rx")
        self.assertIn("rx 53", row53.plain)
        self.assertNotIn("/54", row53.plain)
        self.assertNotIn("·", row53.plain)           # completed window never shows a "missing" dot
        self.assertIn("seq 1001–1053", row53.plain)  # first/last sequence this second covered
        # a 55-second shows all 55 cells (not clipped to 54) and reads "rx 55"
        row55 = d._clock_row(8, ["clean"] * 55, 55, 1054, 1108, "rx")
        self.assertEqual(row55.plain.count("✓"), 55)
        self.assertIn("rx 55", row55.plain)
        # the still-filling window (count None) does show pending dots
        filling = d._clock_row(9, ["clean"] * 20, None, 1109, 1128, "rx")
        self.assertIn("·", filling.plain)

    def test_clock_tracks_first_and_last_seq_per_window(self):
        d = Dashboard()
        for s in range(2001, 2055):                  # 54 packets, seq 2001..2054
            d.record(40, "clean", seq=s)
        d.set_rate(40, rx=54)
        w, fates, count, first, last = d.rx_clocks[-1]
        self.assertEqual((first, last), (2001, 2054))
        self.assertIn("seq 2001–2054", d.render_str(width=220))

    def test_rx_and_tx_are_independent_tracks(self):
        d = Dashboard()
        # inbound collapses this second; a beat later the stalled client's outbound is suppressed
        d.record(43, "drop"); d.record(43, "fill")
        d.set_rate(43, rx=3)
        d.record_tx(44, "clean"); d.record_tx(44, "suppressed")
        d.set_tx_rate(44, 2)
        out = d.render_str(width=220)
        self.assertIn("rx  3", out)
        self.assertIn("tx  2", out)
        self.assertIn("S suppressed", out)        # tx legend
        self.assertIn("✗ dropped", out)           # rx legend
        self.assertEqual(len(d.rx_clocks), 1)
        self.assertEqual(len(d.tx_clocks), 1)

    def test_buffer_status_shows_action_and_took_column(self):
        d = Dashboard()
        rows = [(100, 5, 1, "sent", 0.2),          # untouched passthrough
                (101, 5, 2, "hold", 1.0),          # HOLD anomaly delivered in order
                (102, 5, 3, "reorder", 47.0),      # was held, re-sequenced (corrected)
                (103, 5, 4, "fill", None),         # synthesised
                (104, 5, 5, "held", 22.0)]         # still waiting
        d.set_buffer(105, rows)
        out = d.render_str(width=160)
        self.assertIn("took", out)                 # the new processing-time column header
        self.assertIn("re-seq", out)               # a corrected packet is marked, not shown as sent
        self.assertIn("held-late", out)
        self.assertIn("47.00ms", out)                 # its in-tool processing time
        self.assertIn("22.00ms", out)

    def test_buffer_empty_renders(self):
        d = Dashboard()
        d.set_buffer(None, [])
        out = d.render_str()
        self.assertIn("empty", out)

    def test_buffer_multiple_entries_with_second_and_slot(self):
        d = Dashboard()
        rows = [(31205, 434, 52, "sent", None), (31206, 434, 54, "sent", None),
                (31234, 434, 53, "held", 48.0), (31235, 435, 1, "held", 30.0)]
        d.set_buffer(31207, rows, note="gap: 31207–31233 missing (27)")
        out = d.render_str(width=120)
        self.assertIn("31234", out)
        self.assertIn("434", out)
        self.assertIn("missing", out)
        self.assertGreaterEqual(len(d.buffer_rows), 4)   # multiple entries, not one

    def test_packets_are_listed_newest_arrival_first(self):
        d = Dashboard(trace_rows=4)
        for seq in (199, 200, 229, 201, 230):        # interleaved arrivals; 199 ages out
            d.add_trace(seq, "Clean")
        out = d.render_str(width=120)
        self.assertNotIn("199", out)
        pos = [out.index(str(s)) for s in (230, 201, 229, 200)]
        self.assertEqual(pos, sorted(pos))           # arrival order reversed, not sorted by seq

    def test_packet_delta_has_two_decimals(self):
        d = Dashboard()
        d.add_trace(500, "Clean")                    # first packet: nothing to compare with
        d.add_trace(501, "Clean", 18.519)
        d.add_trace(502, "HOLD", 145.2)
        lines = d.render_str(width=120).splitlines()
        row = lambda s: next(l for l in lines if s in l).split()
        self.assertIn("delta", " ".join(lines))
        self.assertEqual(row("500")[2], "-")
        self.assertEqual(row("501")[2], "18.52ms")
        self.assertEqual(row("502")[2], "145.20ms")

    def test_buffer_is_listed_highest_seq_first(self):
        d = Dashboard()
        d.set_buffer(777, [(31205, 434, 52, "sent", 0.0), (31206, 434, 53, "sent", 0.0),
                           (31234, 434, 54, "held", 48.0), (31235, 435, 1, "held", 30.0)])
        out = d.render_str(width=120)
        pos = [out.index(str(s)) for s in (31235, 31234, 31206, 31205)]
        self.assertEqual(pos, sorted(pos))

    def started(self):
        """A dashboard drawing in its real separate process, as if on a terminal."""
        d = Dashboard(version="v9")
        with mock.patch.object(dashboard, "Console", lambda: types.SimpleNamespace(is_terminal=True)):
            d.start()
        self.addCleanup(d.stop)
        return d

    def test_drawing_process_starts_and_leaves_cleanly(self):
        d = self.started()
        d.add_trace(1, "Clean", 18.5); d.record(1, "clean", seq=1)
        self.assertTrue(d._process.is_alive())
        d.stop()
        self.assertEqual(d._process.exitcode, 0)

    def test_losing_the_drawing_process_does_not_disturb_the_tool(self):
        for running_for in (0, 3):                   # dies while starting up, and while drawing
            with self.subTest(running_for=running_for):
                d = self.started()
                time.sleep(running_for)
                self.assertTrue(d._process.is_alive())
                d._process.terminate(); d._process.join(10)
                d._thread.join(10)                   # the sender notices and stops on its own
                self.assertFalse(d._thread.is_alive())
                d.add_trace(2, "Clean", 18.5)        # state updates still work
                d.stop()

    def test_snapshot_is_a_copy(self):
        d = Dashboard()
        d.record(1, "clean", seq=1); d.add_trace(1, "Clean")
        snap = d.snapshot()
        d.record(1, "drop", seq=2); d.add_trace(2, "Clean")
        self.assertEqual(snap["rx_clocks"][0][1], ["clean"])
        self.assertEqual(len(snap["trace"]), 1)

    def test_trace_is_bounded(self):
        d = Dashboard(trace_rows=5)
        for i in range(20):
            d.add_trace(i, "Clean")
        self.assertEqual(len(d.trace), 5)


if __name__ == "__main__":
    unittest.main()
