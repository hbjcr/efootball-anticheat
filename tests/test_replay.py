import csv, io, os, struct, tempfile, types, unittest
from contextlib import redirect_stdout
from unittest import mock

import replay
from anticheat import ANOMALY_TYPES, SlipClassifier

ALL = set(ANOMALY_TYPES)
S = 1 / 54

def frame(seq, link=1):
    payload = b"\x00\x00" + (seq & 0xFFFF).to_bytes(2, "big") + bytes(16)
    udp = struct.pack(">HHHH", 1536, 30231, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes((8, 8, 4, 4)), bytes((10, 0, 0, 30)))
    return (bytes(12) + b"\x08\x00" if link == 1 else b"") + ip + udp

def pcap(items):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for t, seq in items:
        us, f = round(t * 1e6), frame(seq)
        out += struct.pack("<IIII", us // 10**6, us % 10**6, len(f), len(f)) + f
    return out

def pcapng(items):
    def block(kind, body): return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 101, 0, 0) + struct.pack("<HHB3x", 9, 1, 9) + bytes(4))   # raw IP, ns
    for t, seq in items:
        ns, f = round(t * 1e9), frame(seq, 101)
        out += block(6, struct.pack("<IIIII", 0, ns >> 32, ns & 0xFFFFFFFF, len(f), len(f)) + f + bytes(-len(f) % 4))
    return out

def match(bad=True):
    """A P2P match with one hold, one duplicate and one late packet."""
    t = {i: 100 + i * S for i in range(600)}
    if bad:
        for i in range(300, 600): t[i] = max(t[i], 100 + 300 * S + .12 + (i - 300) * .0005)
        t[500] = t[501] + .002
    items = [(v, k) for k, v in t.items()]
    if bad: items.append((t[400] + .001, 400))
    return sorted(items)

class ReplayTests(unittest.TestCase):
    def report(self, data, **kw):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()) as out:
            path = os.path.join(folder, "match.pcap")
            with open(path, "wb") as f: f.write(data)
            args = dict(replay=path, block_types=ALL, max_drop_run=0, local_ip=None, csv=None)
            code = replay.run_replay(types.SimpleNamespace(**{**args, **kw}))
        return code, out.getvalue()

    def test_both_formats_block_every_anomaly(self):
        for write in (pcap, pcapng):
            code, text = self.report(write(match()))
            self.assertIn("of which SLIP: 1", text); self.assertIn("HOLD 1", text); self.assertIn("DUPLICATE 1", text); self.assertIn("REORDER 1", text)
            self.assertEqual(code, 0, text)

    def test_clean_match_blocks_nothing(self):
        code, text = self.report(pcap(match(bad=False)))
        self.assertIn("Blocked: 0", text)
        self.assertEqual(code, 0, text)

    def test_unselected_type_is_reported_as_getting_past(self):
        code, text = self.report(pcap(match()), block_types=ALL - {"DUPLICATE"})
        self.assertEqual(code, 1)
        self.assertIn("1  type not selected", text)

    def test_anomaly_before_the_match_is_recognized_is_reported(self):
        items = match(bad=False)
        code, text = self.report(pcap(sorted(items + [(items[50][0] + .001, 50)])))
        self.assertEqual(code, 1)
        self.assertIn("1  blocker not active yet", text)

    def test_csv_lists_each_packet(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "out.csv")
            self.report(pcap(match()), csv=path)
            with open(path, newline="") as f: rows = list(csv.DictReader(f))
        self.assertEqual([r["anomaly"] for r in rows if r["action"] == "blocked"], ["HOLD+SLIP", "DUPLICATE", "REORDER"])
        self.assertEqual({r["why_passed"] for r in rows if r["action"] == "passed"}, {"catch-up packet right after a hold"})

    def test_audit_catches_a_broken_classifier(self):
        real = SlipClassifier._compare
        def broken(self, *a):
            r = real(self, *a)
            r.types = frozenset()
            return r
        with mock.patch.object(SlipClassifier, "_compare", broken):
            code, text = self.report(pcap(match()))
        self.assertEqual(code, 1)
        self.assertIn("UNEXPLAINED", text)

    def test_sequence_restart_is_not_counted_as_duplicates(self):
        # A reconnect/void restarts the sequence counter mid-match. The replayed low numbers
        # must not be mistaken for a flood of duplicates (the pre-fix behaviour on any reset).
        first = [(100 + i * S, i) for i in range(300)]          # epoch 1: seq 0..299
        t0 = 100 + 300 * S + 1.0                                # 1 s gap, under the 3 s expiry
        second = [(t0 + i * S, i) for i in range(300)]          # epoch 2: sequence restarts at 0
        code, text = self.report(pcap(first + second))
        self.assertNotIn("UNEXPLAINED", text)
        self.assertNotIn("DUPLICATE", text)
        self.assertIn("Blocked: 0", text)
        self.assertEqual(code, 0, text)

    def test_game_packets_per_second_out_of_54(self):
        items = [(100 + i * S, i) for i in range(600)]
        self.assertIn("received 54.0/54, clean 54.0/54", self.report(pcap(items))[1])
        extra = [(t + .001, seq) for t, seq in items[::54]]            # one duplicate a second
        self.assertIn("received 55.0/54, clean 54.0/54", self.report(pcap(sorted(items + extra)))[1])

    def test_no_match_and_wrong_file(self):
        self.assertEqual(self.report(pcap(match()[:50]))[0], 2)
        with self.assertRaises(SystemExit): self.report(b"not a capture")

if __name__ == "__main__":
    unittest.main()
