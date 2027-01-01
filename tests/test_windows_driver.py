"""Real WinDivert driver. Needs Windows, Administrator and pydivert; runs in CI."""
import csv, os, socket, struct, sys, tempfile, threading, time, types, unittest
from unittest import mock

from backends import windows_windivert
from replay import parse_udp, read_capture

@unittest.skipUnless(sys.platform == "win32" and os.environ.get("ANTICHEAT_DRIVER_TEST"),
                     "set ANTICHEAT_DRIVER_TEST=1 on Windows, as Administrator")
class WinDivertDriverTests(unittest.TestCase):
    def start_blocker(self, args):
        """Run the backend and return once its driver handle is really open (not once it logs)."""
        import pydivert
        opened, real_open = threading.Event(), pydivert.WinDivert.open
        def open_and_signal(handle):
            result = real_open(handle)
            opened.set()
            return result
        with mock.patch.object(pydivert.WinDivert, "open", open_and_signal):
            threading.Thread(target=windows_windivert.run, args=(args, None), daemon=True).start()
            self.assertTrue(opened.wait(10), "driver did not open")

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
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)   # the blocker keeps it open
        self.addCleanup(folder.cleanup)
        recording = os.path.join(folder.name, "session.pcap")
        args = types.SimpleNamespace(filter=f"udp and udp.DstPort == {port}", block_types={"HOLD"},
                                     monitor_only=False, max_drop_run=0, record=recording)
        with self.assertLogs(level="INFO"):
            self.start_blocker(args)
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for i in range(50): sender.sendto(b"\x00\x00" + i.to_bytes(2, "big") + bytes(12), ("127.0.0.1", port))
            got = [receiver.recv(100)[3] for _ in range(50)]
        self.assertEqual(got, list(range(50)))
        self.assertEqual(len(stamps), 50, "packets did not go through the blocker")
        time.sleep(1.5)                              # the recorder writes twice a second
        saved = list(read_capture(recording))
        self.assertEqual([parse_udp(link, frame)[4][3] for _, _, link, frame in saved], list(range(50)))
        self.assertLess(abs(saved[-1][1] - time.time()), 10, "recording does not carry the time of day")
        for arrived, handled, stamp in stamps:
            self.assertGreater(stamp, 0)
            self.assertLess(abs(handled - arrived), 5, "driver timestamp is not on the expected clock")

    def test_blocked_packets_never_reach_the_application(self):
        """Inject a P2P match from a made-up peer above the blocker and see what a socket receives."""
        import pydivert
        from pydivert.consts import Direction, Flag
        # Learn this machine's network interface and address from one outgoing packet.
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with pydivert.WinDivert("outbound and udp.DstPort == 45999", flags=Flag.SNIFF) as sniff:
            probe.sendto(b"x", ("8.8.4.4", 45999))
            sample = sniff.recv(timeout=10)
        local, interface = sample.src_addr, sample.interface
        game = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        game.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        game.bind((local, 0)); game.settimeout(3)
        port = game.getsockname()[1]

        def packet(seq, tag):
            payload = b"\x00\x00" + struct.pack(">HI", seq, tag) + bytes(10)
            udp = struct.pack(">HHHH", 1536, port, 8 + len(payload), 0) + payload
            ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                             socket.inet_aton("8.8.4.4"), socket.inet_aton(local))
            return pydivert.Packet(ip + udp, interface, Direction.INBOUND)

        slot = 1 / 54
        plan = [(i * slot, i) for i in range(200)]
        plan += [(200 * slot + .15 + i * slot, 200 + i) for i in range(100)]       # a 150 ms hold
        plan += [(250 * slot + .15 + .005, 250)]                                   # a duplicate
        plan.sort()

        dropped, passed, real_engine = [], [], windows_windivert.Engine
        timing_dir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)   # the blocker keeps it open
        self.addCleanup(timing_dir.cleanup)
        class Recorder(real_engine):
            def process(self, payload, inbound, flow, now):
                decision = super().process(payload, inbound, flow, now)
                if payload[:2] == b"\x00\x00":
                    (dropped if decision.drop else passed).append(struct.unpack(">I", payload[4:8])[0])
                return decision
        args = types.SimpleNamespace(filter=f"udp and udp.DstPort == {port}", monitor_only=False, max_drop_run=0,
                                     record=os.path.join(timing_dir.name, "s.pcap"),
                                     block_types={"SLIP", "HOLD", "BURST", "STALL", "REORDER", "TIMING", "DUPLICATE"})
        with mock.patch.object(windows_windivert, "Engine", Recorder), \
             mock.patch.object(windows_windivert, "PRIORITY", 1000), self.assertLogs(level="INFO"), \
             pydivert.WinDivert("false", priority=2000) as inject:
            self.start_blocker(args)
            start = time.perf_counter()
            for tag, (at, seq) in enumerate(plan):
                while time.perf_counter() - start < at: pass
                inject.send(packet(seq, tag))
            received = []
            try:
                while True: received.append(struct.unpack(">I", game.recv(100)[4:8])[0])
            except socket.timeout: pass
        print(f"\nsent {len(plan)}, blocker dropped {len(dropped)}, application received {len(received)}")
        self.assertEqual(sorted(dropped + passed), list(range(len(plan))), "not every packet went through the blocker")
        hold = next(tag for tag, (_, seq) in enumerate(plan) if seq == 200)
        duplicate = max(tag for tag, (_, seq) in enumerate(plan) if seq == 250)
        self.assertIn(hold, dropped)
        self.assertIn(duplicate, dropped)
        self.assertEqual(sorted(received), sorted(passed))
        self.assertFalse(set(received) & set(dropped))
        # driver -> tool, with the real driver's stamps
        with open(os.path.join(timing_dir.name, "s.timing.csv")) as f: rows = list(csv.DictReader(f))
        waits = sorted(float(r["wait_ms"]) for r in rows)
        print(f"driver to tool, {len(rows)} packets: typical {waits[len(waits) // 2]:.3f} ms, slowest {waits[-1]:.3f} ms")
        self.assertGreater(len(rows), 150)
        self.assertGreater(waits[0], -1)
        self.assertLess(waits[-1], 2000)

if __name__ == "__main__":
    unittest.main()
