"""Real WinDivert driver. Needs Windows, Administrator and pydivert; runs in CI."""
import os, socket, sys, threading, time, types, unittest

from backends import windows_windivert

@unittest.skipUnless(sys.platform == "win32" and os.environ.get("ANTICHEAT_DRIVER_TEST"),
                     "set ANTICHEAT_DRIVER_TEST=1 on Windows, as Administrator")
class WinDivertDriverTests(unittest.TestCase):
    def test_driver_opens_and_traffic_passes(self):
        """Loopback only, so this covers opening, reading and reinjecting, not blocking."""
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0)); receiver.settimeout(10)
        port = receiver.getsockname()[1]
        stamps, real_clock = [], windows_windivert._arrival_clock
        def clock():
            arrival = real_clock()
            def record(packet):
                stamps.append((arrival(packet), time.perf_counter(), packet.timestamp))
                return stamps[-1][0]
            return record
        windows_windivert._arrival_clock = clock
        self.addCleanup(setattr, windows_windivert, "_arrival_clock", real_clock)
        args = types.SimpleNamespace(filter=f"udp and udp.DstPort == {port}", block_types={"HOLD"},
                                     monitor_only=False, max_drop_run=0)
        with self.assertLogs(level="INFO") as logs:
            threading.Thread(target=windows_windivert.run, args=(args, None), daemon=True).start()
            for _ in range(100):
                if any("handle opened" in line for line in logs.output): break
                time.sleep(.1)
            else: self.fail("driver did not open: " + "\n".join(logs.output))
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for i in range(50): sender.sendto(b"\x00\x00" + i.to_bytes(2, "big") + bytes(12), ("127.0.0.1", port))
            got = [receiver.recv(100)[3] for _ in range(50)]
        self.assertEqual(got, list(range(50)))
        self.assertEqual(len(stamps), 50, "packets did not go through the blocker")
        for arrived, handled, stamp in stamps:
            self.assertGreater(stamp, 0)
            self.assertLess(abs(handled - arrived), 5, "driver timestamp is not on the expected clock")

if __name__ == "__main__":
    unittest.main()
