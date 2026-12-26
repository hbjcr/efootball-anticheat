#!/usr/bin/env python3
"""Shared SLIP classifier and CLI entry point for Linux/Windows backends."""
from __future__ import annotations
import argparse, logging, sys, time
from dataclasses import dataclass
from typing import Optional

SLOT_MS = 1000.0 / 54.0
SLIP_MS = 40.0
PAUSE_MS = 250.0

@dataclass
class SlipResult:
    slip: bool
    sequence: int
    elapsed_ms: float
    expected_ms: float
    jump_ms: float
    paused: bool = False

class SequenceUnwrapper:
    """Match the Rust monitor's 16-bit sequence rollover handling."""
    def __init__(self):
        self.base = 0
        self.last: Optional[int] = None
    def push(self, value: int) -> int:
        if self.last is not None:
            if value < self.last and self.last - value > 30000: self.base += 65536
            elif value > self.last and value - self.last > 30000: self.base -= 65536
        self.last = value
        return value + self.base

class SlipClassifier:
    """Stateful classifier for one inbound P2P UDP stream."""
    def __init__(self):
        self.unwrap = SequenceUnwrapper()
        self.previous: Optional[tuple[float, int]] = None
        self.count = 0
    def inspect(self, payload: bytes, timestamp: Optional[float] = None) -> Optional[SlipResult]:
        if len(payload) < 6 or payload[:2] != b'\\x00\\x00': return None
        seq = self.unwrap.push(int.from_bytes(payload[2:4], 'big'))
        now = time.monotonic() if timestamp is None else timestamp
        if self.previous is None:
            self.previous = (now, seq)
            return SlipResult(False, seq, 0.0, 0.0, 0.0)
        prev_ts, prev_seq = self.previous
        elapsed = (now - prev_ts) * 1000.0
        paused = elapsed > PAUSE_MS
        expected = (seq - prev_seq) * SLOT_MS
        jump = elapsed - expected
        flagged = not paused and abs(jump) >= SLIP_MS
        self.previous = (now, seq)
        if flagged: self.count += 1
        return SlipResult(flagged, seq, elapsed, expected, jump, paused)

def build_parser():
    p = argparse.ArgumentParser(description='Detect and block eFootball P2P SLIP-like UDP packets.')
    p.add_argument('--backend', choices=('linux','windows'), help='backend (auto-detected if omitted)')
    p.add_argument('--monitor-only', action='store_true', help='log detections but allow packets')
    p.add_argument('--log-level', choices=('debug','info','warning','error'), default='info')
    p.add_argument('--queue-num', type=int, default=230, help='Linux NFQUEUE number (default 230)')
    p.add_argument('--filter', help='backend-specific packet filter override')
    return p

def main():
    args = build_parser().parse_args()
    logging.basicConfig(level=getattr(logging,args.log_level.upper()), format='%(asctime)s %(levelname)s %(message)s')
    args.backend = args.backend or ('windows' if sys.platform == 'win32' else 'linux')
    if args.backend == 'linux': from backends.linux_nfqueue import run
    else: from backends.windows_windivert import run
    try: run(args, SlipClassifier())
    except KeyboardInterrupt: logging.info('Stopping SLIP blocker.'); return 0
    return 0

if __name__ == '__main__': raise SystemExit(main())
