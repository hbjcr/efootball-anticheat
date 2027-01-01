"""Driver -> tool delay with the real driver, tool and sender in separate processes."""
import csv, os, pathlib, socket, struct, subprocess, sys, tempfile, textwrap, time, unittest
ROOT = str(pathlib.Path(__file__).resolve().parents[1])
SENDER = textwrap.dedent('''
    import socket, struct, sys, time, pydivert
    from pydivert.consts import Direction
    local, port, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
    probe = pydivert.WinDivert("false", priority=2000)
    import json; interface = tuple(json.loads(sys.argv[4]))
    with probe as w:
        t0 = time.perf_counter()
        for i in range(int(secs * 54)):
            while time.perf_counter() - t0 < i / 54: time.sleep(0)
            pl = b"\\0\\0" + struct.pack(">HI", i, i) + bytes(120)
            u = struct.pack(">HHHH", 1536, port, 8 + len(pl), 0) + pl
            ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0, socket.inet_aton("8.8.4.4"), socket.inet_aton(local))
            w.send(pydivert.Packet(ip + u, interface, Direction.INBOUND))
''')
TOOL = textwrap.dedent('''
    import sys, types; sys.path.insert(0, sys.argv[1])
    from unittest import mock
    if __name__ == "__main__":
        import dashboard
        from backends import windows_windivert as w
        dash = sys.argv[4] == "1"
        if dash: dashboard.Console = lambda *a, **k: types.SimpleNamespace(is_terminal=True)
        w.PRIORITY = 1000
        w.run(types.SimpleNamespace(filter="udp and udp.DstPort == " + sys.argv[2], block_types=set(), monitor_only=False, max_drop_run=0,
              repair_reorder=True, dashboard=dash, record=sys.argv[3]), None)
''')
@unittest.skipUnless(sys.platform == "win32" and os.environ.get("CI"), "Windows CI only")
class Latency(unittest.TestCase):
    def test_latency(self):
        import json, pydivert
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 53)); local = s.getsockname()[0]; s.close()
        game = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); game.bind((local, 0)); port = game.getsockname()[1]
        with pydivert.WinDivert("udp and outbound and udp.DstPort == 9", flags=pydivert.Flag.SNIFF) as w:
            x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); x.sendto(b"x", ("8.8.8.8", 9)); iface = w.recv().interface
        for dash in ("0", "1"):
            d = tempfile.mkdtemp(); rec = os.path.join(d, "s.pcap"); ts = os.path.join(d, "tool.py"); open(ts, "w").write(TOOL)
            tool = subprocess.Popen([sys.executable, ts, ROOT, str(port), rec, dash], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(5)
            subprocess.run([sys.executable, "-c", SENDER, local, str(port), "40", json.dumps(list(iface))], check=True)
            time.sleep(2); tool.kill(); time.sleep(1)
            rows = list(csv.DictReader(open(os.path.join(d, "s.timing.csv"))))[100:]
            for c in ("wait_ms", "total_ms"):
                v = sorted(float(r[c]) for r in rows); n = len(v)
                print(f"\nLATENCY dashboard={dash} {c}: n={n} median {v[n//2]:.3f} p99 {v[int(n*.99)]:.3f} max {v[-1]:.3f} over5ms {sum(y>5 for y in v)}", flush=True)
