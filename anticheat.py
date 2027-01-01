#!/usr/bin/env python3
"""eFootball protocol-aware timing anomaly classifier and packet blocker."""
from __future__ import annotations
import argparse, logging, logging.handlers, multiprocessing, queue, shutil, sys, time
from dataclasses import dataclass
from typing import Optional

__version__ = "0.1.0-beta.27"

SLOT_MS = 1000.0 / 54.0
SLIP_MS = 40.0
PAUSE_MS = 250.0   # past this the sequence-vs-clock comparison is re-anchored
HOLD_GAP_MS = 70.0  # arrival gap that is a HOLD on its own (efootball-monitor's STALL_MS)
IDLE_MS = 3000.0   # past this the stream was idle, not held
CS_SERVER_MASK = 0x113F

ANOMALY_TYPES = ('SLIP', 'HOLD', 'BURST', 'STALL', 'REORDER', 'TIMING', 'DUPLICATE')
# A sequence further behind the newest one than this is a restarted counter, not a late packet.
REORDER_WINDOW = 256
# This many consecutive +1 steps behind the newest sequence is also a restarted counter.
RESTART_RUN = 10
# Optional cap on new-data packets dropped in a row; 0 = no limit. With no limit, a stream
# slowed to ~13 packets/s or less is dropped entirely, which can freeze a lockstep match.
MAX_DROP_RUN = 0

@dataclass
class SlipResult:
    slip: bool
    sequence: int
    elapsed_ms: float
    expected_ms: float
    jump_ms: float
    paused: bool = False
    mode: str = "p2p"
    anomaly_type: Optional[str] = None
    sequence_delta: int = 0
    # Every type this packet matches; anomaly_type is the most specific one.
    types: frozenset = frozenset()

class SequenceUnwrapper:
    def __init__(self):
        self.base = 0
        self.last: Optional[int] = None
    def push(self, value: int) -> int:
        if self.last is not None:
            if value < self.last and self.last - value > 30000: self.base += 65536
            elif value > self.last and value - self.last > 30000: self.base -= 65536
        self.last = value
        return value + self.base
    def value_diff(self, value: int) -> int:
        return value - (self.last or 0)

class SlipClassifier:
    """Classifies one packet stream.

    Timing is always measured from the newest sequence seen, so a late or repeated
    packet cannot shift the reference and get the next good packet flagged.
    """
    def __init__(self):
        self.unwrap = SequenceUnwrapper()
        self.count = 0
        self.counts = {}
        self.newest: Optional[tuple[float, int]] = None
        self.last_arrival = 0.0
        self.last_seq = 0
        self.behind_run = 0
        self.seen = set()
        self.drop_run = 0
        self.passthrough = False

    def _anchor(self, now: float, seq: int, reset: bool = False):
        self.newest = (now, seq)
        self.behind_run = 0
        if reset: self.seen.clear()
        self.seen.add(seq)
        if len(self.seen) > 2 * REORDER_WINDOW:
            self.seen = {s for s in self.seen if s >= seq - REORDER_WINDOW}

    def _tally(self, anomaly: str):
        self.count += 1
        self.counts[anomaly] = self.counts.get(anomaly, 0) + 1

    def should_drop(self, result: Optional[SlipResult], block_types, max_run: int = MAX_DROP_RUN) -> bool:
        """Decide on the packet just inspected. Call once per packet, in order.

        After max_run drops in a row, packets pass until one arrives on time (0 = no limit).
        Repeats of data already received are always safe to drop.
        """
        if result is None: return False
        if not result.types:
            self.drop_run, self.passthrough = 0, False
            return False
        if not result.types & block_types: return False
        if "DUPLICATE" in result.types: return True
        if max_run == 0: return True
        if self.passthrough: return False
        self.drop_run += 1
        if self.drop_run > max_run:
            self.passthrough = True
            logging.warning("Inbound stream is behind and not catching up; passing packets through until the timing recovers.")
            return False
        return True

    def _compare(self, seq16: int, timestamp: Optional[float], mode: str) -> SlipResult:
        seq = self.unwrap.push(seq16)
        now = time.monotonic() if timestamp is None else timestamp
        if self.newest is None:
            self._anchor(now, seq)
            self.last_arrival, self.last_seq = now, seq
            return SlipResult(False, seq, 0.0, 0.0, 0.0, mode=mode)
        newest_ts, newest_seq = self.newest
        gap = (now - self.last_arrival) * 1000.0
        paused = gap > PAUSE_MS
        delta = seq - newest_seq
        elapsed = max(0.0, (now - newest_ts) * 1000.0)
        expected = delta * SLOT_MS
        jump = elapsed - expected
        self.behind_run = self.behind_run + 1 if delta <= 0 and seq == self.last_seq + 1 else 0
        restarted = delta < -REORDER_WINDOW or self.behind_run >= RESTART_RUN
        self.last_arrival, self.last_seq = now, seq
        if paused or restarted:
            self._anchor(now, seq, reset=True)
            # A long gap is still a HOLD, but too long for a meaningful SLIP figure.
            held = paused and not restarted and gap <= IDLE_MS
            if held: self._tally("HOLD")
            return SlipResult(held, seq, elapsed, expected, jump, paused, mode, "HOLD" if held else None, delta,
                              frozenset({"HOLD"}) if held else frozenset())

        slipped = abs(jump) >= SLIP_MS
        types = set()
        anomaly = None
        if seq in self.seen:
            types.add("DUPLICATE")
            anomaly = "DUPLICATE"
            if delta == 0 and elapsed >= SLOT_MS + SLIP_MS: anomaly = "STALL"
        elif delta < 0: anomaly = "REORDER"
        elif jump >= SLIP_MS: anomaly = "HOLD"
        elif jump <= -SLIP_MS: anomaly = "BURST"
        elif slipped: anomaly = "TIMING"
        elif gap > HOLD_GAP_MS: anomaly = "HOLD"
        if anomaly: types.add(anomaly)
        if slipped: types.add("SLIP")

        if delta > 0: self._anchor(now, seq)
        else: self.seen.add(seq)
        if anomaly: self._tally(anomaly)
        return SlipResult(anomaly is not None, seq, elapsed, expected, jump, False, mode, anomaly, delta, frozenset(types))
    def inspect(self, payload: bytes, timestamp: Optional[float] = None) -> Optional[SlipResult]:
        """P2P 0000 packets: 16-bit sequence at payload bytes 2-3."""
        if len(payload) < 6 or payload[:2] != b'\x00\x00': return None
        return self._compare(int.from_bytes(payload[2:4], 'big'), timestamp, "p2p")
    def inspect_client_server(self, payload: bytes, timestamp: Optional[float] = None) -> Optional[SlipResult]:
        """F188 relay packets: reverse-engineered server counter at bytes 9-10."""
        if len(payload) < 11 or payload[:2] != b'\xf1\x88': return None
        raw = int.from_bytes(payload[9:11], 'big')
        seq = (0xFFFF - (raw ^ CS_SERVER_MASK)) & 0xFFFF
        return self._compare(seq, timestamp, "client-server")

class Console(logging.StreamHandler):
    """Prints log lines, and keeps one status line updating in place below them.

    Records logged with extra={"status": True} replace the status line; an empty one
    removes it. Without a real console (output sent to a file) they are not printed.
    """
    status = ""
    def emit(self, record):
        live = self.stream.isatty()
        if live and self.status: self.stream.write("\r" + " " * len(self.status) + "\r")
        if getattr(record, "status", False):
            width = shutil.get_terminal_size().columns - 1
            self.status = record.getMessage()[:width] if live else ""
        else: super().emit(record)
        if self.status: self.stream.write(self.status)
        self.flush()

def build_parser():
    p = argparse.ArgumentParser(description='Detect/block eFootball P2P and client-server UDP timing anomaly candidates.')
    p.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    p.add_argument('--backend', choices=('linux','windows'))
    p.add_argument('--monitor-only', action='store_true')
    p.add_argument('--limit-outbound', action='store_true', help='Limit outbound game packets to the clean inbound budget; disabled by default.')
    p.add_argument('--repair', dest='repair_reorder', action='store_true', help='Repair inbound game packets instead of dropping anomalies: deliver hold/slip/burst/stall in order, re-sequence reordered packets, drop only true duplicates. Adds latency only around a real reorder gap (see --repair-deadline-ms). Windows only.')
    p.add_argument('--repair-deadline-ms', type=int, default=50, help='With --repair: how long to wait for a missing packet before skipping the gap. Default %(default)s.')
    p.add_argument('--fill-gaps', dest='fill_gaps', action='store_true', help='EXPERIMENTAL. With --repair: when a packet is genuinely lost (never arrives before the deadline), synthesise a stand-in for it from the last delivered packet so the game still receives ~54 packets/s, instead of leaving the gap. Only touches your own inbound stream to your own client; nothing is sent to anyone. Likely counterproductive (stale data vs the game\'s own extrapolation) — on to let you observe it.')
    p.add_argument('--smooth', dest='smooth', action='store_true', help='EXPERIMENTAL. With --repair: a playout (de-jitter) buffer that releases inbound packets to the game on an even ~18.5ms cadence, spreading a held-and-released catch-up burst back out instead of forwarding it bunched. Delivers the real packets in order (invents nothing, drops nothing); added latency is bounded by --smooth-depth-ms. May help smoothness or may add felt lag / fight the game\'s own netcode — on to let you A/B it against plain --repair.')
    p.add_argument('--smooth-depth-ms', type=int, default=37, help='With --smooth: most added latency (ms) the playout buffer may apply before it lets a packet through unpaced. Default %(default)s (~2 slots).')
    p.add_argument('--dashboard', '--trace', dest='dashboard', action='store_true', help='Live terminal dashboard (needs "rich"): three redrawing panes — recent packets (seq | action | sent), the reorder buffer (next + held queue), and the clock windows (each second as 54 cells by fate), plus alerts and totals. Takes over the terminal; replaces the per-event debug lines. If rich is missing, falls back to a scrolling per-packet trace.')
    p.add_argument('--block-anomalies', default='all', help='Comma-separated anomaly types to drop: ' + ','.join(ANOMALY_TYPES) + '; default all. Use none to allow all.')
    p.add_argument('--max-drop-run', type=int, default=MAX_DROP_RUN, help='Optional cap on new-data packets dropped in a row; after it, packets pass until one is on time. Default %(default)s = no limit.')
    p.add_argument('--log-level', choices=('debug','info','warning','error'), default='info')
    p.add_argument('--queue-num', type=int, default=230)
    p.add_argument('--filter', help='backend-specific packet filter override')
    p.add_argument('--record', metavar='FILE', help='Also save the traffic to this .pcap file, as it arrived: before anything is blocked, repaired or limited. Records until you stop the tool. Never overwrites: if the file exists, a number is added to the name. Open it with --replay, efootball-monitor replay or Wireshark.')
    p.add_argument('--replay', metavar='FILE', help='Check a .pcap/.pcapng capture instead of live traffic: report what is blocked and what gets past. Needs no driver or administrator rights.')
    p.add_argument('--csv', metavar='FILE', help='With --replay: write every blocked or missed packet to this file.')
    p.add_argument('--local-ip', help='With --replay: IP of the gaming PC, if the capture does not use private addresses.')
    return p

def main():
    args = build_parser().parse_args()
    # Write logs from a separate thread. Selecting text in a Windows console blocks writes to
    # it; done from the packet loop, that would freeze all diverted traffic.
    console = Console()
    console.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    lines = queue.SimpleQueue()
    to_queue = logging.handlers.QueueHandler(lines)
    to_queue.setFormatter(logging.Formatter('%(message)s'))
    logging.basicConfig(level='WARNING' if args.replay else args.log_level.upper(), handlers=[to_queue])
    listener = logging.handlers.QueueListener(lines, console)
    listener.start()
    try: return start(args)
    finally: listener.stop()

def start(args):
    if args.max_drop_run < 0: raise SystemExit('--max-drop-run must be 0 or more')
    valid_types = set(ANOMALY_TYPES)
    requested = args.block_anomalies.strip().upper()
    if requested == 'ALL': args.block_types = valid_types
    elif requested == 'NONE': args.block_types = set()
    else:
        args.block_types = {item.strip() for item in requested.split(',') if item.strip()}
        unknown = args.block_types - valid_types
        if unknown: raise SystemExit('Unknown anomaly type(s): ' + ', '.join(sorted(unknown)))
    if args.replay and args.record: raise SystemExit('--record saves live traffic; it cannot be used with --replay')
    if args.replay:
        from replay import run_replay
        return run_replay(args)
    args.backend = args.backend or ('windows' if sys.platform == 'win32' else 'linux')
    if args.backend == 'linux': from backends.linux_nfqueue import run
    else: from backends.windows_windivert import run
    try: run(args, SlipClassifier())
    except KeyboardInterrupt: logging.info('Stopping the eFootball packet blocker.'); return 0
    return 0

if __name__ == '__main__':
    multiprocessing.freeze_support()   # the dashboard's drawing process, when built as a standalone .exe
    raise SystemExit(main())
