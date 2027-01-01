"""Runs the real Windows backend loop against a stub WinDivert driver.

The classifier tests alone cannot catch a backend that never activates, or a
broken log call, so these push packets through run() and check what is dropped.
"""
import sys, types, unittest
from unittest import mock

from anticheat import ANOMALY_TYPES
from backends import windows_windivert

ALL = set(ANOMALY_TYPES)
PEER, LOCAL = "203.0.113.1", "10.0.0.30"

priorities = []  # priority of each handle opened by the last run()
sends = []       # packets re-injected by the last run(), in send order

def packet(t, payload, inbound=True):
    src, dst = (PEER, LOCAL) if inbound else (LOCAL, PEER)
    return types.SimpleNamespace(t=t, src_addr=src, dst_addr=dst, src_port=5735, dst_port=5735,
                                 payload=payload, is_inbound=inbound, udp=True)

def p2p(seq):
    return b"\x00\x00" + seq.to_bytes(2, "big") + bytes(12)

def cs(seq):
    raw = (0xFFFF - seq) ^ 0x113F
    return b"\xf1\x88" + bytes(7) + raw.to_bytes(2, "big") + bytes(13)

def run(packets, monitor_only=False, block=ALL, max_drop_run=0, limit_outbound=False,
        repair_reorder=False, repair_deadline_ms=50, fill_gaps=False,
        smooth=False, smooth_depth_ms=37, trace=False, dashboard=False, record=None):
    sent, clock = [], [0.0]
    priorities.clear()
    class Divert:
        def __init__(self, expression, priority=0):
            self.inbound_only = "inbound" in expression
            priorities.append(priority)
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def __iter__(self):
            for p in packets:
                clock[0] = p.t
                if self.inbound_only and not p.is_inbound: continue
                yield p
        def send(self, p): sent.append(p)
    args = types.SimpleNamespace(filter=None, block_types=block, monitor_only=monitor_only,
                                 max_drop_run=max_drop_run, limit_outbound=limit_outbound,
                                 repair_reorder=repair_reorder, repair_deadline_ms=repair_deadline_ms,
                                 fill_gaps=fill_gaps, smooth=smooth, smooth_depth_ms=smooth_depth_ms,
                                 trace=trace, dashboard=dashboard, record=record)
    with mock.patch.dict(sys.modules, {"pydivert": types.SimpleNamespace(WinDivert=Divert)}), \
         mock.patch("time.perf_counter", lambda: clock[0]):
        windows_windivert.run(args, None)
    sends.clear(); sends.extend(sent)
    return [p for p in packets if not any(p is s for s in sent)]

def _seq(p):
    return int.from_bytes(p.payload[2:4], "big")

def _game_sends(min_seq=0):
    return [_seq(p) for p in sends if p.payload[:2] == b"\x00\x00" and _seq(p) >= min_seq]

class WindowsBackendTests(unittest.TestCase):
    def stream(self, build, prefix=()):
        """150 clean packets, then one arriving 100 ms late."""
        out = list(prefix) + [packet(1 + i / 54, build(i)) for i in range(150)]
        return out + [packet(1 + 149 / 54 + 0.1, build(150))]

    def test_p2p_hold_is_dropped_and_logged(self):
        packets = self.stream(p2p)
        with self.assertLogs(level="DEBUG") as logs:   # per-block detail is debug-only now
            dropped = run(packets)
        self.assertEqual(len(dropped), 1)
        self.assertIs(dropped[0], packets[-1])
        self.assertTrue(any("Blocked inbound HOLD anomaly" in r.getMessage() for r in logs.records))

    def test_client_server_activates_and_drops(self):
        handshake = [packet(0.5, b"\xe6\x60" + bytes(20), inbound=False),
                     packet(0.6, b"\xf0\x88" + bytes(20))]
        packets = self.stream(cs, handshake)
        dropped = run(packets)
        self.assertEqual(len(dropped), 1)
        self.assertIs(dropped[0], packets[-1])

    def test_cs_reorder_injection_thumbprint_is_flagged(self):
        # 150 clean C-S packets, then an adjacent swap arriving together (151 just before 150) —
        # the injected-reorder fingerprint. It must be announced and counted as a cheat signature.
        hs = [packet(0.5, b"\xe6\x60" + bytes(20), inbound=False),
              packet(0.6, b"\xf0\x88" + bytes(20))]
        pkts = hs + [packet(1 + i / 54, cs(i)) for i in range(150)]
        t = 1 + 150 / 54
        pkts.append(packet(t, cs(151)))             # jump one ahead
        pkts.append(packet(t + 0.001, cs(150)))     # the swapped packet, 1 ms behind → thumbprint
        with self.assertLogs(level="INFO") as logs:
            run(pkts)
        self.assertTrue(any("reorder-injection detected" in l for l in logs.output))
        self.assertTrue(any("Session totals" in l and "CHEAT SIGNATURE" in l for l in logs.output))

    def test_scrolling_trace_fallback_when_rich_unavailable(self):
        # With --dashboard but rich missing, fall back to the scrolling three-pane trace.
        pkts = self.activated([100])
        pkts.append(packet(1 + 100 / 54 + 0.30, p2p(101)))   # a HOLD, delivered by repair
        with mock.patch.dict(sys.modules, {"dashboard": None}), self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=True, dashboard=True)
        hold = [l for l in logs.output if "seq=101" in l and "HOLD" in l and "delivered seq 101" in l]
        self.assertTrue(hold)
        self.assertGreaterEqual(hold[0].count("|"), 2)       # three panes

    def test_dashboard_run_completes(self):
        # With rich present (headless in tests), the dashboard path runs end to end without error.
        pkts = self.activated([100])
        pkts.append(packet(1 + 100 / 54 + 0.30, p2p(101)))
        with self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=True, dashboard=True)
        self.assertTrue(any("Session totals" in l for l in logs.output))

    def test_held_clean_packet_is_marked_hold_not_reorder(self):
        # A clean packet arriving ahead of a gap is HELD; its clock cell must read "hold", not
        # "reorder" (the bug: offer() returns [] for both a held packet and a dropped duplicate).
        recorded = []
        class SpyDash:
            def __init__(self, *a, **k): pass
            def __setattr__(self, k, v): object.__setattr__(self, k, v)
            def record(self, window, fate, count=None, seq=None): recorded.append((seq, fate))
            def __getattr__(self, name):            # swallow every other dash.* call
                return lambda *a, **k: None
        # activate, then deliver 100-102 in order, then 104,105 ahead of the missing 103 (held)
        pkts = self.activated([100, 101, 102, 104, 105])
        with mock.patch("dashboard.Dashboard", SpyDash):
            run(pkts, repair_reorder=True, dashboard=True)
        fates = dict(recorded)
        self.assertEqual(fates.get(104), "hold")
        self.assertEqual(fates.get(105), "hold")
        self.assertNotIn("reorder", (fates.get(104), fates.get(105)))

    def test_buffer_marks_resequenced_packets_and_records_processing_time(self):
        # A packet held out of order and then delivered must show as "reorder" (corrected) in the
        # buffer, with a non-zero in-tool processing time; an in-order one shows "sent".
        buffers = []
        class SpyDash:
            def __init__(self, *a, **k): pass
            def __setattr__(self, k, v): object.__setattr__(self, k, v)
            def set_buffer(self, next_seq, rows, note="", stats="", held=0, cap=0): buffers.append(list(rows))
            def __getattr__(self, name): return lambda *a, **k: None
        # activate; deliver 100-102; hold 104,105 (103 missing); then 103 fills the gap in time
        pkts = self.activated([100, 101, 102, 104, 105, 103])
        with mock.patch("dashboard.Dashboard", SpyDash):
            run(pkts, repair_reorder=True, dashboard=True)
        last = {row[0]: row for rows in buffers for row in rows}  # newest status per seq
        self.assertEqual(last[104][3], "reorder")        # was held, then re-sequenced
        self.assertEqual(last[105][3], "reorder")
        self.assertEqual(last[100][3], "sent")           # straight passthrough
        self.assertGreater(last[104][4], 0)              # took > 0 (it waited in the buffer)

    def test_packet_delta_is_the_gap_between_arrivals(self):
        import dashboard
        for repair in (True, False):                 # both the repair and the block path feed the pane
            made = []
            class Keep(dashboard.Dashboard):
                def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
            pkts = self.activated([100])
            t = pkts[-1].t
            pkts += [packet(t + .0185, p2p(101)), packet(t + .0635, p2p(103)), packet(t + .0660, p2p(102))]
            with mock.patch("dashboard.Dashboard", Keep):
                run(pkts, repair_reorder=repair, dashboard=True)
            got = [(seq, round(delta, 2)) for seq, _, delta, _ in list(made[0].trace)[-3:]]
            self.assertEqual(got, [(101, 18.5), (103, 45.0), (102, 2.5)])   # arrival order

    def test_micro_stall_replaces_clean_in_the_packets_pane(self):
        import dashboard
        for repair in (True, False):
            made = []
            class Keep(dashboard.Dashboard):
                def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
            pkts = self.activated([100])
            t = pkts[-1].t
            for seq, gap in ((101, .0185), (102, .0462), (103, .0041), (104, .0185), (105, .120)):
                t += gap; pkts.append(packet(t, p2p(seq)))
            with mock.patch("dashboard.Dashboard", Keep):
                dropped = run(pkts, repair_reorder=repair, dashboard=True)
            got = [(seq, label) for seq, label, *_ in list(made[0].trace)[-5:]]
            self.assertEqual(got[:4], [(101, "Clean"), (102, "Micro-stall"), (103, "Clean"), (104, "Clean")])
            self.assertEqual(got[4], (105, "HOLD"))              # an existing label is never replaced
            self.assertNotIn(102, [_seq(p) for p in dropped])    # label only: not blocked

    def test_match_type_is_shown_and_cleared(self):
        import dashboard
        for build, label in ((p2p, "P2P"), (cs, "C-S")):
            made = []
            class Keep(dashboard.Dashboard):
                def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self); self.seen = []
                def set_match_type(self, m): super().set_match_type(m); self.seen.append(m)
            game = [packet(1 + i / 54, build(i)) for i in range(200)]
            with mock.patch("dashboard.Dashboard", Keep):
                run(game, dashboard=True)
                self.assertIn(label, made[0].render_str(160).splitlines()[0])
                # 5 s of silence, then unrelated UDP: the match is over
                run(game + [packet(10, b"zz" + bytes(20))], dashboard=True)
            self.assertEqual(made[1].seen, [label, None])
            self.assertIn("waiting for a match", made[1].render_str(160).splitlines()[0])
            for repair in (True, False):                          # plain status line, no dashboard
                with self.assertLogs(level="INFO") as logs: run(game, repair_reorder=repair)
                self.assertTrue(any(f"{label} lim=OFF" in l for l in logs.output), logs.output)

    def cluster_alerts(self, gaps, sends=True, build=p2p, lose=()):
        """Arrivals with the given gaps (ms) after activation; returns the micro-stall alerts."""
        import dashboard
        made = []
        class Keep(dashboard.Dashboard):
            def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
        pkts = [packet(1 + i / 54, build(i)) for i in range(150)]
        t = pkts[-1].t
        for n, gap in enumerate(gaps):
            t += gap / 1000
            if n not in lose: pkts.append(packet(t, build(150 + n)))
        if sends: pkts += [packet(1.007 + i / 54, build(i), inbound=False) for i in range(int((t - 1) * 54))]
        with mock.patch("dashboard.Dashboard", Keep): run(sorted(pkts, key=lambda p: p.t), dashboard=True)
        return [a for a in made[0].alerts if "micro-stalls in" in a[0]]

    def test_micro_stalls_close_together_raise_one_alert(self):
        # 12 skipped beats, one a second, then steady: the sender ends 12 beats behind
        got = self.cluster_alerts(([37.0] + [1000 / 54] * 52) * 12 + [1000 / 54] * 200)
        self.assertEqual(len(got), 1)
        count, behind = (int(got[0][0].split()[i]) for i in (0, -3))
        self.assertEqual(count, 12)
        self.assertAlmostEqual(behind, 12 * 18.52, delta=19)
        self.assertIn("opponent", got[0][0])
        self.assertRegex(got[0][1], r"^\d\d:\d\d:\d\d$")

    def test_stalls_that_catch_up_are_not_left_behind(self):
        got = self.cluster_alerts(([36.0, 1.04] + [1000 / 54] * 52) * 8)
        self.assertEqual(len(got), 1)
        self.assertLessEqual(int(got[0][0].split()[-3]), 19)

    def test_scattered_micro_stalls_raise_no_alert(self):
        self.assertEqual(self.cluster_alerts(([37.0] + [1000 / 54] * 161) * 8), [])   # one every 3 s

    def test_lost_packets_do_not_count_as_behind(self):
        got = self.cluster_alerts([1000 / 54] * 600, lose=set(range(10, 500, 50)))
        self.assertEqual(len(got), 1)                            # each loss leaves a 37 ms gap
        self.assertLessEqual(int(got[0][0].split()[-3]), 19)     # but the sender's clock kept time

    def test_clock_titles_follow_the_actual_rate(self):
        import dashboard
        titles = []
        class Keep(dashboard.Dashboard):
            def set_tx_rate(self, *a): super().set_tx_rate(*a); titles.append((self.rx_rate, self.tx_rate))
        # both at 54/s for 4 s, then inbound at 46/s, then inbound stops while we keep sending
        pkts = [packet(1 + i / 54, p2p(i)) for i in range(216)]
        pkts += [packet(5 + i / 46, p2p(216 + i)) for i in range(184)]
        pkts += [packet(1.005 + i / 54, p2p(i), inbound=False) for i in range(54 * 10)]
        with mock.patch("dashboard.Dashboard", Keep):
            run(sorted(pkts, key=lambda p: p.t), dashboard=True)
        self.assertIn((54, 54), titles)
        self.assertIn(46, [rx for rx, _ in titles])
        self.assertEqual(titles[-1][0], 0)           # no stale rate once the stream stops

    def test_recording_holds_everything_as_it_arrived(self):
        import os, tempfile
        from replay import analyze, parse_udp, read_capture
        import socket, struct
        def raw(p):
            udp = struct.pack(">HHHH", p.src_port, p.dst_port, 8 + len(p.payload), 0) + p.payload
            return memoryview(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                              socket.inet_aton(p.src_addr), socket.inet_aton(p.dst_addr)) + udp)
        pkts = self.stream(p2p)                      # its last packet is a HOLD, which gets blocked
        pkts += [packet(p.t + .004, p2p(i), inbound=False) for i, p in enumerate(pkts)]
        pkts.sort(key=lambda p: p.t)
        dns = packet(pkts[-1].t + .1, b"dns" + bytes(20)); dns.src_port = 53
        pkts.append(dns)
        for p in pkts: p.raw = raw(p)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "session.pcap")
            for expected in ("session.pcap", "session-2.pcap"):      # never overwrites
                with mock.patch("time.time", lambda: 1_798_800_000.0):
                    dropped = run(pkts, record=path)
                self.assertEqual(len(dropped), 1)
                got = list(read_capture(os.path.join(folder, expected)))
                self.assertEqual([bytes(f) for *_, f in got], [bytes(p.raw) for p in pkts[:-1]])
                for (_, seconds, link, _), p in zip(got, pkts):
                    self.assertAlmostEqual(seconds - got[0][1], p.t - pkts[0].t, delta=2e-6)
            # replaying the recording reaches the same decision as the live run
            flows, rows, _ = analyze(got, ALL, local_ip=LOCAL)   # PEER is a reserved address
            self.assertEqual(sum(sum(f.blocked.values()) for f in flows.values()), 1)

    def test_micro_stall_shows_in_the_rx_clock_window(self):
        import dashboard
        for repair in (True, False):
            made = []
            class Keep(dashboard.Dashboard):
                def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
            pkts = self.activated([100])
            t = pkts[-1].t
            for seq, gap in ((101, .0185), (102, .0381), (103, .0185), (104, .120)):
                t += gap; pkts.append(packet(t, p2p(seq)))
            with mock.patch("dashboard.Dashboard", Keep):
                run(pkts, repair_reorder=repair, dashboard=True)
            cells = [f for row in made[0].rx_clocks for f in row[1]]
            labels = [label for _, label, *_ in made[0].trace]
            self.assertEqual(cells[-5:-1], ["clean", "clean", "stall", "clean"])
            self.assertEqual(cells[-1], "hold" if repair else "drop")      # a HOLD keeps its own mark
            self.assertEqual(cells.count("stall"), labels.count("Micro-stall"))
            self.assertIn("M micro-stall", made[0].render_str(200))

    def test_recording_saves_driver_and_tool_times(self):
        import csv, os, tempfile
        pkts = self.activated([100, 101])
        pkts += [packet(p.t + .004, p2p(i), inbound=False) for i, p in enumerate(pkts)]
        pkts.sort(key=lambda p: p.t)
        for p in pkts: p.raw, p.timestamp = memoryview(b"x" * 40), 1
        slow = pkts[-3]                               # the tool gets this one 80 ms after the driver did
        clock = lambda: lambda p: p.t - (.080 if p is slow else .0005)
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(windows_windivert, "_arrival_clock", clock):
            with self.assertLogs(level="INFO") as logs: run(pkts, record=os.path.join(folder, "s.pcap"))
            with open(os.path.join(folder, "s.timing.csv")) as f: rows = list(csv.DictReader(f))
        self.assertEqual({r["direction"] for r in rows}, {"in", "out"})
        waits = sorted(float(r["wait_ms"]) for r in rows)
        self.assertAlmostEqual(waits[0], .5, places=2); self.assertAlmostEqual(waits[-1], 80, places=2)
        self.assertTrue(all(float(r["total_ms"]) >= float(r["wait_ms"]) for r in rows))
        self.assertTrue(any("typical 0.50 ms, slowest 80.00 ms" in line for line in logs.output), logs.output)

    def test_tx_rows_go_to_zero_when_the_game_stops_sending(self):
        import dashboard
        made = []
        class Keep(dashboard.Dashboard):
            def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
        pkts = [packet(1 + i / 54, p2p(i)) for i in range(54 * 12)]              # the server keeps going
        pkts += [packet(1.005 + i / 54, p2p(i), inbound=False) for i in range(54 * 7)]
        with mock.patch("dashboard.Dashboard", Keep):
            run(sorted(pkts, key=lambda p: p.t), dashboard=True)
        counts = [row[2] for row in made[0].tx_clocks]
        self.assertEqual(counts[-3:], [0, 0, 0])
        self.assertIn(54, counts)                                                # earlier rows are kept
        self.assertEqual([row[0] for row in made[0].tx_clocks], sorted({row[0] for row in made[0].tx_clocks}))
        self.assertIn("tx  0", made[0].render_str(200))

    def test_driver_latency_is_shown_for_every_packet(self):
        import dashboard
        for repair in (True, False):
            made = []
            class Keep(dashboard.Dashboard):
                def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
            pkts = self.activated([100, 101, 102])
            for p in pkts: p.timestamp = 1
            slow = pkts[-2]                           # the tool got to this one 7 ms after the driver
            clock = lambda: lambda p: p.t - (.007 if p is slow else .00008)
            with mock.patch("dashboard.Dashboard", Keep), \
                 mock.patch.object(windows_windivert, "_arrival_clock", clock):
                run(pkts, repair_reorder=repair, dashboard=True)
            self.assertEqual([round(latency, 2) for *_, latency in list(made[0].trace)[-3:]], [.08, 7.0, .08])
            out = made[0].render_str(200)
            self.assertIn("driver latency", out); self.assertIn("7.00ms", out)

    def test_took_measures_real_time_for_a_passthrough(self):
        # The driver stamped each packet 0.25 ms before the tool finished sending it.
        import dashboard
        made = []
        class Keep(dashboard.Dashboard):
            def __init__(self, *a, **k): super().__init__(*a, **k); made.append(self)
        pkts = self.activated([100, 101])
        with mock.patch("dashboard.Dashboard", Keep), \
             mock.patch.object(windows_windivert, "_arrival_clock", lambda: lambda p: p.t - 0.00025):
            run(pkts, repair_reorder=True, dashboard=True)
        row = {r[0]: r for r in made[0].buffer_rows}[101]
        self.assertEqual((row[3], round(row[4], 2)), ("sent", 0.25))

    def test_manipulation_spike_is_flagged_on_rate_collapse(self):
        pkts = [packet(1 + i / 54, p2p(i)) for i in range(100)]   # activate p2p
        seq = 100
        for k in range(15):                                        # a second with only 15 packets
            pkts.append(packet(3.0 + k * 0.06, p2p(seq))); seq += 1
        pkts.append(packet(4.0, p2p(seq)))                         # closes the sparse second
        with self.assertLogs(level="WARNING") as logs:
            run(pkts)
        self.assertTrue(any("manipulation spike" in l and "15/s" in l for l in logs.output))

    def test_monitor_only_and_unselected_types_pass(self):
        self.assertEqual(run(self.stream(p2p), monitor_only=True), [])
        self.assertEqual(run(self.stream(p2p), block={"BURST"}), [])

    def test_uses_the_driver_timestamp_not_processing_time(self):
        packets = self.stream(p2p)[:-1]                      # an on-time stream...
        for p in packets: p.timestamp = int(p.t * 10_000_000)
        for p in packets[120:]: p.t += 0.2                   # ...that Python reads 200 ms late
        def frequency(ref):
            ref._obj.value = 10_000_000
        k32 = types.SimpleNamespace(QueryPerformanceFrequency=frequency)
        with mock.patch("ctypes.windll", types.SimpleNamespace(kernel32=k32), create=True):
            self.assertEqual(run(packets), [])

    def test_drop_limit_is_off_by_default_and_optional(self):
        for hz in (13, 5, 1):
            packets = self.stream(p2p)[:-1]
            start = packets[-1].t
            packets += [packet(start + (i + 1) / hz, p2p(150 + i)) for i in range(60)]
            self.assertEqual(len(run(packets, max_drop_run=2)), 2, hz)
            self.assertEqual(len(run(packets)), 60, hz)

    def test_blocking_resumes_after_recovery(self):
        times = [1 + i / 54 for i in range(150)]
        for _ in range(5): times.append(times[-1] + .1)       # slow: 2 dropped, then pass
        for _ in range(20): times.append(times[-1] + 1 / 54)  # normal again
        times.append(times[-1] + .1)                          # a new hold
        packets = [packet(t, p2p(i)) for i, t in enumerate(times)]
        self.assertEqual(run(packets, max_drop_run=2), [packets[150], packets[151], packets[-1]])

    def test_status_line_shows_game_packets_out_of_54(self):
        packets = [packet(1 + i / 54, p2p(i)) for i in range(400)]
        packets += [packet(p.t + .001, p.payload) for p in packets[27::54]]
        with self.assertLogs(level="INFO") as logs: run(sorted(packets, key=lambda p: p.t))
        self.assertTrue(any("rx 55/54 cln 54/54" in line for line in logs.output))
        stalled = [packet(1 + i / 54, p2p(i)) for i in range(400)]
        stalled += [packet(stalled[-1].t + 1.1 * i, b"other traffic", inbound=False) for i in (1, 2, 3)]
        with self.assertLogs(level="INFO") as logs: run(stalled)
        status = [line for line in logs.output if " | rx " in line]
        self.assertIn("rx 0/54 cln 0/54", status[-1])
        # Every counter must survive an 80-column console (width-1 = 79).
        for line in status:
            self.assertLessEqual(len(line.split(":", 2)[2]), 79, line)
        # The previously-unprinted "passed" counter is now surfaced.
        self.assertTrue(any(" psd " in line for line in status))

    def test_tx_reports_packets_actually_sent_not_attempted(self):
        # Activate p2p (100 inbound), then send 60 outbound in the same second.
        # Before any second completes the budget is the jitter ceiling (56), so packets
        # 57-60 are rate-limited and dropped; tx must report 56 sent, not 60 attempted.
        pkts = [packet(1.0 + i * 0.001, p2p(i)) for i in range(100)]
        pkts += [packet(1.1 + j * 0.001, p2p(9000 + j), inbound=False) for j in range(60)]
        pkts += [packet(2.5, p2p(100))]  # advances the window so window 0's tx is reported
        with self.assertLogs(level="INFO") as logs:
            run(pkts, limit_outbound=True)
        status = [line for line in logs.output if " | rx " in line]
        self.assertTrue(any("tx 56/54" in line for line in status), status)
        self.assertFalse(any("tx 60/54" in line for line in status), status)

    def test_totals_are_logged_on_exit(self):
        with self.assertLogs(level="INFO") as logs: run(self.stream(p2p))
        self.assertIn("Session totals — checked 52 · blocked 1", logs.output[-1])

    def test_opens_at_highest_windivert_priority(self):
        run([])
        self.assertEqual(priorities, [30000])

    def activated(self, extra):
        """100 in-order packets to activate p2p, then packets for the given sequences."""
        pkts = [packet(1 + i / 54, p2p(i)) for i in range(100)]
        t = 1 + 100 / 54
        for s in extra:
            pkts.append(packet(t, p2p(s))); t += 1 / 54
        return pkts

    def test_repair_reorder_delivers_the_reordered_packet_in_sequence(self):
        # 103 arrives before 102; with repair on, nothing is dropped and the game
        # receives them in order.
        dropped = run(self.activated([100, 101, 103, 102, 104]), repair_reorder=True)
        self.assertEqual(dropped, [])
        self.assertEqual(_game_sends(min_seq=100), [100, 101, 102, 103, 104])

    def test_repair_status_line_shows_resequence_fields_and_fits(self):
        pkts = self.activated([100, 101, 103, 102] + list(range(104, 400)))
        with self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=True)
        status = [line for line in logs.output if " | rx " in line]
        self.assertTrue(status)
        self.assertTrue(any(" seq " in l and " skip " in l and "dly" in l for l in status))
        self.assertFalse(any(" blk " in l for l in status))          # drop tail replaced
        for line in status:
            self.assertLessEqual(len(line.split(":", 2)[2]), 79, line)  # 80-col console safe

    def test_without_repair_the_reorder_is_dropped(self):
        dropped = run(self.activated([100, 101, 103, 102, 104]), repair_reorder=False)
        self.assertEqual([_seq(p) for p in dropped], [102])

    def test_repair_skips_a_genuinely_missing_packet_after_the_deadline(self):
        # 102 never arrives; 103 is held, then a packet 200 ms later trips the deadline flush.
        pkts = self.activated([100, 101])
        pkts.append(packet(1 + 102 / 54, p2p(103)))              # gap at 102 → hold 103
        pkts.append(packet(1 + 102 / 54 + 0.2, p2p(104)))        # 200 ms later → flush the gap
        run(pkts, repair_reorder=True, repair_deadline_ms=50)
        delivered = _game_sends(min_seq=100)
        self.assertIn(103, delivered)
        self.assertIn(104, delivered)
        self.assertNotIn(102, delivered)                         # the lost slot stays lost

    def test_smooth_paces_out_a_catch_up_burst_and_keeps_order(self):
        pkts = [packet(1 + i / 54, p2p(i)) for i in range(100)]
        t = 1 + 99 / 54
        pkts.append(packet(t + 0.001, p2p(100)))      # a 3-packet catch-up burst
        pkts.append(packet(t + 0.002, p2p(101)))      # arriving bunched
        pkts.append(packet(t + 0.003, p2p(102)))
        for k in range(103, 112):                     # trailing packets so paced releases fire
            pkts.append(packet(t + 0.06 + (k - 103) / 54, p2p(k)))
        with self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=True, smooth=True)
        self.assertTrue(any("Session totals" in l and "smoothed: paced" in l for l in logs.output))
        delivered = _game_sends(min_seq=100)
        self.assertEqual(delivered, sorted(delivered))   # still in order, nothing dropped
        self.assertIn(101, delivered)

    def test_micro_stall_is_reported_in_totals(self):
        # 100 clean activation packets, then one 45 ms late (a stall the SLIP/HOLD thresholds miss),
        # then one 5 ms behind (the catch-up). Detection runs in every mode; here, plain block mode.
        pkts = [packet(1 + i / 54, p2p(i)) for i in range(100)]
        t = 1 + 99 / 54
        pkts.append(packet(t + 0.045, p2p(100)))     # 45 ms stall
        pkts.append(packet(t + 0.050, p2p(101)))     # 5 ms later → catch-up
        with self.assertLogs(level="INFO") as logs:
            run(pkts)
        self.assertTrue(any("Session totals" in l and "sync:" in l and "micro-stall" in l
                            for l in logs.output))

    def test_fill_gaps_synthesises_a_standin_for_a_lost_packet(self):
        # EXPERIMENTAL --fill-gaps: 102 never arrives; a stand-in forged from 101 fills the slot.
        pkts = self.activated([100, 101])
        pkts.append(packet(1 + 102 / 54, p2p(103)))              # gap at 102 → hold 103
        pkts.append(packet(1 + 102 / 54 + 0.2, p2p(104)))        # 200 ms later → flush the gap
        with self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=True, repair_deadline_ms=50, fill_gaps=True)
        delivered = _game_sends(min_seq=100)
        self.assertIn(102, delivered)                            # lost slot now carries a stand-in
        self.assertTrue(any("Session totals" in l and "gaps filled 1" in l for l in logs.output))

    def test_fill_gaps_off_by_default_leaves_the_loss(self):
        pkts = self.activated([100, 101])
        pkts.append(packet(1 + 102 / 54, p2p(103)))
        pkts.append(packet(1 + 102 / 54 + 0.2, p2p(104)))
        run(pkts, repair_reorder=True, repair_deadline_ms=50)    # no --fill-gaps
        self.assertNotIn(102, _game_sends(min_seq=100))

    def test_repair_delivers_a_hold_instead_of_dropping(self):
        pkts = self.activated([100])
        pkts.append(packet(1 + 100 / 54 + 0.30, p2p(101)))   # 300 ms gap → HOLD, in order
        self.assertEqual([_seq(p) for p in run(pkts, repair_reorder=False)], [101])  # dropped by default
        run(pkts, repair_reorder=True)
        self.assertIn(101, _game_sends(min_seq=100))          # delivered by repair

    def test_detected_anomaly_types_are_announced_and_totalled(self):
        pkts = self.activated([100])
        pkts.append(packet(1 + 100 / 54 + 0.30, p2p(101)))   # HOLD
        with self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=False)
        self.assertTrue(any("detecting inbound HOLD" in l for l in logs.output))
        self.assertTrue(any("Session totals" in l and "detected HOLD" in l for l in logs.output))

    def test_periodic_summary_scrolls_while_inspecting(self):
        pkts = self.activated([100])
        pkts.append(packet(1 + 100 / 54 + 61.0, p2p(101)))   # ~61 s later → crosses the 60 s mark
        with self.assertLogs(level="INFO") as logs:
            run(pkts, repair_reorder=False)
        self.assertTrue(any("inspecting — checked" in l for l in logs.output))

    def test_slip_and_duplicate_can_be_selected(self):
        packets = self.stream(p2p)
        self.assertEqual(run(packets, block={"SLIP"}), [packets[-1]])
        packets.insert(121, packet(packets[120].t + .001, p2p(120)))
        self.assertEqual(run(packets, block={"DUPLICATE"}), [packets[121]])

if __name__ == "__main__":
    unittest.main()
