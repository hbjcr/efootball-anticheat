"""Check a capture: run it through the live blocker's decision code, then audit the result.

The audit does not reuse the classifier. It applies efootball-monitor's per-packet rules
(SLIP, HOLD, duplicate, reorder, catch-up burst) to every inbound game packet and lists the
ones the blocker let through, with the reason.
"""
import csv, ipaddress, struct
from collections import Counter

from engine import GAME_RATE, Engine, PacketRate

SLOT = 1000.0 / 54.0
# efootball-monitor src/p2p_delay.rs: SLIP_MS, STALL_MS, BUNCH_MS, PAUSE_MS, RATE_LOW, RATE_NOMINAL
SLIP, STALL, BUNCH, PAUSE, RATE_LOW, RATE_NOMINAL = 40.0, 70.0, 9.0, 250.0, 35, 53
IDLE = 3000.0
# A sequence this far behind the newest one is a restarted counter (reconnect / match
# restart), not a late packet. Matches engine.py's SlipClassifier REORDER_WINDOW.
REORDER_WINDOW = 256

# ---------------------------------------------------------------- capture files

def read_capture(path):
    """Yield (packet number, seconds, link type, frame bytes) from pcap or pcapng."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == b"\x0a\x0d\x0d\x0a": yield from _pcapng(f)
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            yield from _pcap(f, magic)
        else: raise SystemExit(f"{path} is not a pcap or pcapng capture.")

def _pcap(f, magic):
    e = "<" if magic[0] in (0xd4, 0x4d) else ">"
    unit = 1e9 if b"\x3c" in magic else 1e6
    link = struct.unpack(e + "I", f.read(20)[16:20])[0] & 0xFFFF
    n = 0
    while len(h := f.read(16)) == 16:
        sec, frac, size, _ = struct.unpack(e + "IIII", h)
        data = f.read(size)
        if len(data) < size: return     # capture cut off mid-packet
        n += 1
        yield n, sec + frac / unit, link, data

def _pcapng(f):
    f.seek(0)
    e, links, n = "<", [], 0
    while len(h := f.read(8)) == 8:
        if h[:4] == b"\x0a\x0d\x0d\x0a":            # section header sets the byte order
            order = f.read(4)
            e = "<" if order == b"\x4d\x3c\x2b\x1a" else ">"
            f.read(struct.unpack(e + "I", h[4:])[0] - 12)
            links = []
            continue
        kind, size = struct.unpack(e + "II", h)
        body = f.read(size - 8)
        if size < 12 or len(body) < size - 8: return
        if kind == 1:                               # interface description
            unit, o = 1e6, 8
            while o + 4 <= len(body) - 4:
                code, length = struct.unpack(e + "HH", body[o:o + 4])
                if code == 0: break
                if code == 9: unit = 2.0 ** (body[o + 4] & 0x7F) if body[o + 4] & 0x80 else 10.0 ** body[o + 4]
                o += 4 + (length + 3) // 4 * 4
            links.append((struct.unpack(e + "H", body[:2])[0], unit))
        elif kind == 6:                             # enhanced packet
            iface, hi, lo, cap, _ = struct.unpack(e + "IIIII", body[:20])
            n += 1
            link, unit = links[iface]
            yield n, ((hi << 32) | lo) / unit, link, body[20:20 + cap]
        elif kind in (2, 3): n += 1                 # no usable timestamp; keep numbering in step

def parse_udp(link, frame):
    """Return (src, dst, sport, dport, payload), or None if this is not a whole UDP header."""
    if link == 1:
        o, proto = 14, frame[12:14]
        while proto in (b"\x81\x00", b"\x88\xa8"): proto, o = frame[o + 2:o + 4], o + 4
        if proto not in (b"\x08\x00", b"\x86\xdd"): return None
    elif link in (12, 14, 101, 228, 229): o = 0     # raw IP
    elif link == 113: o = 16                        # Linux cooked
    elif link == 276: o = 20                        # Linux cooked v2
    elif link in (0, 108): o = 4                    # loopback
    else: return None
    ip = frame[o:]
    if len(ip) < 28: return None
    if ip[0] >> 4 == 4:
        h = (ip[0] & 15) * 4
        if ip[9] != 17 or ((ip[6] & 0x1F) << 8 | ip[7]): return None   # not UDP, or a later fragment
        src, dst = ip[12:16], ip[16:20]
    elif ip[0] >> 4 == 6 and ip[6] == 17: h, src, dst = 40, ip[8:24], ip[24:40]
    else: return None
    if len(ip) < h + 8: return None
    sport, dport, size = struct.unpack(">HHH", ip[h:h + 6])
    return src, dst, sport, dport, bytes(ip[h + 8:h + max(size, 8)])

# ---------------------------------------------------------------- independent audit

class Audit:
    """efootball-monitor's per-packet rules, for one inbound stream."""
    def __init__(self):
        self.prev = self.newest = None
        self.base = self.last_raw = 0
        self.seen = {}
        self.held = False

    def check(self, raw, ms):
        """Return (kinds, gap): what the monitor's rules say about this packet."""
        if self.prev is None:
            self.base, self.last_raw = 0, raw
            self.prev = (ms, raw); self.newest = raw; self.seen = {raw: ms}
            return set(), 0.0
        if raw - self.last_raw < -30000: self.base += 65536
        elif raw - self.last_raw > 30000: self.base -= 65536
        self.last_raw = raw
        seq = raw + self.base
        gap = ms - self.prev[0]
        if seq < self.newest - REORDER_WINDOW:
            # The sequence counter restarted (a reconnect or match restart), not a late or
            # duplicate packet. Re-anchor a fresh epoch the way the live engine does, so the
            # replayed low sequence numbers aren't miscounted as hundreds of duplicates.
            self.prev = (ms, seq); self.newest = seq; self.seen = {seq: ms}
            self.held = False; self.after_late = False
            return set(), gap
        kinds = set()
        if gap <= PAUSE and abs(gap - (seq - self.prev[1]) * SLOT) >= SLIP: kinds.add("SLIP")
        if gap > STALL: kinds.add("HOLD")
        if seq in self.seen: kinds.add("DUPLICATE")
        elif seq < self.newest: kinds.add("REORDER")
        if self.held and gap < BUNCH: kinds.add("CATCH-UP")
        self.held = gap > STALL or (self.held and gap < BUNCH)
        self.after_late = self.prev[1] < self.newest
        self.prev = (ms, seq)
        self.newest = max(self.newest, seq)
        self.seen[seq] = ms
        if len(self.seen) > 1024: self.seen = {s: 1 for s in self.seen if s > self.newest - 512}
        return kinds, gap

def raw_sequence(payload):
    if payload[:2] == b"\x00\x00" and len(payload) >= 6: return "p2p", payload[2] << 8 | payload[3]
    if payload[:2] == b"\xf1\x88" and len(payload) >= 11:
        return "client-server", 0xFFFF - ((payload[9] << 8 | payload[10]) ^ 0x113F)
    return None

# ---------------------------------------------------------------- report

class Flow:
    def __init__(self, mode, ms):
        self.mode, self.first, self.last = mode, ms, ms
        self.packets = self.inspected = self.slips = 0
        self.blocked, self.missed, self.seconds = Counter(), Counter(), Counter()
        self.audit = Audit()
        self.rate = PacketRate()

def _why_passed(kinds, gap, decision, audit, first):
    if decision.flagged: return "let through by --max-drop-run"
    if decision.result is not None and decision.result.types: return "type not selected in --block-anomalies"
    if decision.mode is None or first: return "blocker not active yet (before the match was recognized)"
    if gap > IDLE: return "first packet after a gap over 3 s"
    if kinds == {"CATCH-UP"}: return "catch-up packet right after a hold"
    if kinds <= {"SLIP", "CATCH-UP"} and audit.after_late: return "on time; only looks off next to the late packet before it"
    if decision.result.sequence_delta < 0: return "sequence restarted; blocker resynced"
    return "UNEXPLAINED"

def analyze(packets, block_types, max_drop_run=0, local_ip=None):
    """packets: (number, seconds, link type, frame). Returns (flows, rows, UDP packet count)."""
    engine, flows, rows, udp = Engine(block_types, max_drop_run), {}, [], 0
    local = {}
    def is_local(raw):
        if raw not in local:
            ip = ipaddress.ip_address(raw)
            local[raw] = str(ip) == local_ip if local_ip else ip.is_private or ip.is_loopback or ip.is_link_local
        return local[raw]
    start = None
    for number, seconds, link, frame in packets:
        parsed = parse_udp(link, frame)
        if parsed is None: continue
        src, dst, sport, dport, payload = parsed
        udp += 1
        if start is None: start = seconds
        flow = (src, dst, sport, dport)
        inbound = is_local(dst) and not is_local(src)
        decision = engine.process(payload, inbound, flow, seconds)
        game = raw_sequence(payload) if inbound else None
        if game is None: continue
        ms = seconds * 1000.0
        f = flows.get(flow)
        if f is None: f = flows[flow] = Flow(game[0], ms)
        f.packets += 1; f.last = ms
        f.inspected += decision.mode is not None
        f.seconds[int((ms - f.first) // 1000)] += 1
        kinds, gap = f.audit.check(game[1], ms)
        if decision.mode: f.rate.add(seconds, not decision.result.types)
        if decision.drop:
            f.blocked[decision.result.anomaly_type] += 1
            f.slips += "SLIP" in decision.result.types
            action, reason, names = "blocked", "", decision.result.types
        elif kinds or decision.flagged:
            reason = _why_passed(kinds, gap, decision, f.audit, f.inspected == 1)
            f.missed[reason] += 1
            action, names = "passed", kinds or decision.result.types
        else: continue
        rows.append((number, round(seconds - start, 6), str(ipaddress.ip_address(src)), sport, f.mode, game[1],
                     round(gap, 1), "+".join(sorted(names)), action, reason))
    return flows, rows, udp

EXPECTED = ("catch-up packet right after a hold", "on time; only looks off next to the late packet before it")

def run_replay(args):
    try: flows, rows, udp = analyze(read_capture(args.replay), args.block_types, args.max_drop_run, args.local_ip)
    except OSError as e: raise SystemExit(f"Cannot read {args.replay}: {e.strerror}")
    matches = {k: f for k, f in flows.items() if f.inspected}
    print(f"{args.replay}: {udp} UDP packets, {len(matches)} match stream(s)")
    if not matches:
        print("No match found. The capture must include the start of the match in client-server mode, and both directions.")
        if not args.local_ip: print("If the gaming PC has a public or VPN address in the capture, add --local-ip ADDRESS.")
        return 2
    leaks = 0
    for (src, _, sport, _), f in matches.items():
        print(f"\n{f.mode} from {ipaddress.ip_address(src)}:{sport}, {(f.last - f.first) / 1000:.0f} s, {f.packets} game packets")
        total = sum(f.blocked.values())
        print(f"  Blocked: {total}" + (" (" + ", ".join(f"{k} {v}" for k, v in f.blocked.most_common()) + f"), of which SLIP: {f.slips}" if total else ""))
        bad = {k: v for k, v in f.missed.items() if k not in EXPECTED}
        leaks += sum(bad.values())
        print(f"  Anomalies that got past: {sum(bad.values())}")
        for reason, count in sorted(bad.items(), key=lambda x: -x[1]): print(f"    {count:6d}  {reason}")
        for reason in EXPECTED:
            if f.missed[reason]: print(f"  Passed by design: {f.missed[reason]}  {reason}")
        received, clean = f.rate.average()
        print(f"  Game packets per second, average: received {received:.1f}/{GAME_RATE}, clean {clean:.1f}/{GAME_RATE}")
        whole = [f.seconds[s] for s in range(1, int((f.last - f.first) // 1000))]
        slow = [c for c in whole if RATE_LOW <= c < RATE_NOMINAL]
        if whole:
            print(f"  Seconds at {RATE_LOW}-{RATE_NOMINAL - 1} packets (normal is about 54): {len(slow)} of {len(whole)}"
                  + (f", average {sum(slow) / len(slow):.1f}" if slow else ""))
    if args.csv:
        with open(args.csv, "w", newline="") as out:
            w = csv.writer(out)
            w.writerow(("packet", "seconds", "from", "port", "mode", "sequence", "gap_ms", "anomaly", "action", "why_passed"))
            w.writerows(rows)
        print(f"\nWrote {len(rows)} packets to {args.csv}")
    print("\nRESULT: " + ("every anomaly in this capture is blocked." if not leaks else f"{leaks} anomalies got past; see above."))
    return 1 if leaks else 0
