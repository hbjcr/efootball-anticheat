"""Command-line behaviour: defaults, option checks and logging."""
import io, sys, threading, unittest
from unittest import mock

import anticheat
from backends import linux_nfqueue

class CommandLineTests(unittest.TestCase):
    def main(self, *argv, run=lambda args, classifier: None, stderr=None):
        """Run the real main() with a stand-in backend; return the args the backend got."""
        got = []
        def backend(args, classifier):
            got.append(args)
            return run(args, classifier)
        root = anticheat.logging.getLogger()
        handlers, root.handlers = root.handlers, []       # let basicConfig configure logging afresh
        try:
            with mock.patch.object(sys, "argv", ["anticheat.py", "--backend", "linux", *argv]), \
                 mock.patch.object(linux_nfqueue, "run", backend), \
                 mock.patch.object(sys, "stderr", stderr or io.StringIO()):
                anticheat.main()
        finally: root.handlers = handlers
        return got[0]

    def test_defaults_block_every_type_with_no_limit(self):
        args = self.main()
        self.assertEqual(args.block_types, {"SLIP", "HOLD", "BURST", "STALL", "REORDER", "TIMING", "DUPLICATE"})
        self.assertEqual(args.max_drop_run, 0)
        self.assertFalse(args.monitor_only)
        self.assertFalse(args.limit_outbound)
        self.assertFalse(args.repair_reorder)

    def test_outbound_limit_is_opt_in(self):
        self.assertTrue(self.main("--limit-outbound").limit_outbound)

    def test_type_selection(self):
        self.assertEqual(self.main("--block-anomalies", "hold, slip").block_types, {"HOLD", "SLIP"})
        self.assertEqual(self.main("--block-anomalies", "none").block_types, set())
        with self.assertRaises(SystemExit): self.main("--block-anomalies", "LAG")
        with self.assertRaises(SystemExit): self.main("--max-drop-run", "-1")

    def test_log_line_format(self):
        out = io.StringIO()
        self.main(run=lambda *a: anticheat.logging.warning("BLOCKED %d", 7), stderr=out)
        self.assertRegex(out.getvalue(), r"^\S+ \S+ WARNING BLOCKED 7\n$")

    def show(self, terminal):
        class Screen(io.StringIO):
            def isatty(self): return terminal
        out = Screen()
        def backend(*a):
            log = anticheat.logging.info
            log("Running: 1", extra={"status": True})
            log("BLOCKED x")
            log("Running: 2", extra={"status": True})
            log("", extra={"status": True})
            log("Totals: 2")
        self.main(run=backend, stderr=out)
        return out.getvalue()

    def test_status_line_updates_in_place(self):
        text = self.show(terminal=True)
        lines = [line.split("\r")[-1] for line in text.split("\n")]     # what stays on screen
        self.assertEqual([line[-9:] for line in lines], ["BLOCKED x", "Totals: 2", ""])
        self.assertIn("Running: 2", text)

    def test_status_line_is_left_out_of_a_log_file(self):
        self.assertNotIn("Running", self.show(terminal=False))

    def test_paused_console_does_not_stop_packet_handling(self):
        released, finished = threading.Event(), threading.Event()
        class Paused(io.StringIO):
            def write(self, text): released.wait(10)
        def backend(*a):
            for i in range(500): anticheat.logging.warning("BLOCKED %d", i)
            finished.set()
        worker = threading.Thread(target=self.main, kwargs=dict(run=backend, stderr=Paused()), daemon=True)
        worker.start()
        try: self.assertTrue(finished.wait(5), "packet loop is waiting for the console")
        finally: released.set(); worker.join(10)

if __name__ == "__main__":
    unittest.main()
