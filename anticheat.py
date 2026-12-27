#!/usr/bin/env python3
"""eFootball protocol-aware timing anomaly classifier and packet blocker."""
from __future__ import annotations
import argparse, logging, sys, time
from dataclasses import dataclass
from typing import Optional

SLOT_MS = 1000.0 / 54.0
SLIP_MS = 40.0
PAUSE_MS = 250.0
CS_SERVER_MASK = 0x113F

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
    """Classifies per-stream HOLD, BURST, STALL, REORDER and generic timing anomalies."""
    def __init__(self):
        self.unwrap = SequenceUnwrapper()
        self.previous: Optional[tuple[float, int]] = None
        self.count = 0
        self.counts = {}
    def _compare(self, seq16: int, timestamp: Optional[float], mode: str) -> SlipResult:
        seq = self.unwrap.push(seq16)
        now = time.monotonic() if timestamp is None else timestamp
        if self.previous is None:
            self.previous = (now, seq)
            return SlipResult(False, seq, 0.0, 0.0, 0.0, mode=mode)
        prev_ts, prev_seq = self.previous
        elapsed = max(0.0, (now - prev_ts) * 1000.0)
        seq_delta = seq - prev_seq
        paused = elapsed > PAUSE_MS
        expected = abs(seq_delta) * SLOT_MS
        jump = elapsed - expected
        anomaly = None
        if not paused:
            if seq_delta < 0:
                anomaly = "REORDER"
            elif seq_delta == 0 and elapsed >= SLOT_MS + SLIP_MS:
                anomaly = "STALL"
            elif jump >= SLIP_MS:
                anomaly = "HOLD"
            elif jump <= -SLIP_MS and seq_delta > 0:
                anomaly = "BURST"
            elif abs(jump) >= SLIP_MS:
                anomaly = "TIMING"
        flagged = anomaly is not None
        self.previous = (now, seq)
        if flagged:
            self.count += 1
            self.counts[anomaly] = self.counts.get(anomaly, 0) + 1
        return SlipResult(flagged, seq, elapsed, expected, jump, paused, mode, anomaly, seq_delta)
    def inspect(self, payload: bytes, timestamp: Optional[float] = None) -> Optional[SlipResult]:
        """P2P 0000 packets: 16-bit sequence at payload bytes 2-3."""
        if len(payload) < 6 or payload[:2] != b'\\x00\\x00': return None
        return self._compare(int.from_bytes(payload[2:4], 'big'), timestamp, "p2p")
    def inspect_client_server(self, payload: bytes, timestamp: Optional[float] = None) -> Optional[SlipResult]:
        """F188 relay packets: reverse-engineered server counter at bytes 9-10."""
        if len(payload) < 11 or payload[:2] != b'\\xf1\\x88': return None
        raw = int.from_bytes(payload[9:11], 'big')
        seq = (0xFFFF - (raw ^ CS_SERVER_MASK)) & 0xFFFF
        return self._compare(seq, timestamp, "client-server")

def build_parser():
    p = argparse.ArgumentParser(description='Detect/block eFootball P2P and client-server UDP timing anomaly candidates.')
    p.add_argument('--backend', choices=('linux','windows'))
    p.add_argument('--monitor-only', action='store_true')
    p.add_argument('--block-anomalies', default='all', help='Comma-separated anomaly types to drop: HOLD,BURST,STALL,REORDER,TIMING; default all. Use none to allow all.')
    p.add_argument('--log-level', choices=('debug','info','warning','error'), default='info')
    p.add_argument('--queue-num', type=int, default=230)
    p.add_argument('--filter', help='backend-specific packet filter override')
    return p

def main():
    args = build_parser().parse_args()
    logging.basicConfig(level=getattr(logging,args.log_level.upper()), format='%(asctime)s %(levelname)s %(message)s')
    valid_types = {'HOLD', 'BURST', 'STALL', 'REORDER', 'TIMING'}
    requested = args.block_anomalies.strip().upper()
    if requested == 'ALL': args.block_types = valid_types
    elif requested == 'NONE': args.block_types = set()
    else:
        args.block_types = {item.strip() for item in requested.split(',') if item.strip()}
        unknown = args.block_types - valid_types
        if unknown: raise SystemExit('Unknown anomaly type(s): ' + ', '.join(sorted(unknown)))
    args.backend = args.backend or ('windows' if sys.platform == 'win32' else 'linux')
    if args.backend == 'linux': from backends.linux_nfqueue import run
    else: from backends.windows_windivert import run
    try: run(args, SlipClassifier())
    except KeyboardInterrupt: logging.info('Stopping eFootball packet blocker.'); return 0
    return 0

if __name__ == '__main__': raise SystemExit(main())
