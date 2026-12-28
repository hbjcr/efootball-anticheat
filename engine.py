"""The per-packet decision, shared by the live backends and the capture replay."""
from dataclasses import dataclass
from typing import Optional

from anticheat import SlipClassifier, SlipResult
from match_session import MatchSessionTracker

@dataclass
class Decision:
    mode: Optional[str] = None            # "p2p", "client-server", or None outside a match
    result: Optional[SlipResult] = None
    flagged: bool = False                 # matches one of the selected anomaly types
    drop: bool = False                    # flagged, and not let through by --max-drop-run
    rate_limited: bool = False             # outbound game packet exceeds clean inbound PPS budget

    def describe(self) -> str:
        r = self.result
        kinds = "+".join([r.anomaly_type] + sorted(r.types - {r.anomaly_type}))
        return "%s %s seq=%d seq_delta=%+d timing_delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (
            self.mode, kinds, r.sequence, r.sequence_delta, r.jump_ms, r.elapsed_ms, r.expected_ms)

GAME_RATE = 54  # game packets each side sends per second

class PacketRate:
    """Game packets received per second, and how many were clean (no anomaly of any type)."""
    def __init__(self):
        self.start = None
        self.bucket, self.current, self.sums = [0, 0], (0, 0), [0, 0]
        self.seconds = self.empty = 0
        self.has_completed = False
        self.window_index = 0

    def tick(self, now):
        """Close every second that has ended. Call it for any packet, so a stalled match reads 0."""
        while self.start is not None and now - self.start >= 1.0:
            self.current = tuple(self.bucket)
            self.has_completed = True
            self.window_index += 1
            self.sums = [a + b for a, b in zip(self.sums, self.bucket)]
            self.empty += 1                 # empty seconds count only if more packets follow
            if self.bucket[0]: self.seconds, self.empty = self.seconds + self.empty, 0
            self.bucket = [0, 0]
            self.start += 1.0

    def add(self, now, clean):
        if self.start is None: self.start = now
        self.tick(now)
        self.bucket[0] += 1
        self.bucket[1] += clean

    def window(self, now):
        """Return the one-second bucket containing now, relative to this stream."""
        return None if self.start is None else self.window_index

    def average(self):
        return tuple(s / self.seconds for s in self.sums) if self.seconds else (0.0, 0.0)

class Engine:
    def __init__(self, block_types, max_drop_run=0, limit_outbound=False):
        self.block_types, self.max_drop_run = block_types, max_drop_run
        self.limit_outbound = limit_outbound
        self.streams, self.sessions = {}, MatchSessionTracker()
        self.rate = PacketRate()
        self.outbound_counts = {}

    def outbound_packets_per_second(self, now: float, completed: bool = False) -> int:
        """Count outbound packets in a stream-aligned one-second bucket."""
        bucket = self.rate.window(now)
        if bucket is None:
            return 0
        if completed:
            bucket -= 1
        return sum(count for (flow, second), count in self.outbound_counts.items() if second == bucket)

    def outbound_budget(self) -> int:
        """Return the clean inbound budget for the current outbound window."""
        if not self.rate.has_completed:
            return GAME_RATE
        return min(self.rate.current[1], GAME_RATE)

    def process(self, payload: bytes, inbound: bool, flow, now: float) -> Decision:
        self.rate.tick(now)
        # Match the outbound direction to a confirmed inbound game-data flow.
        if not inbound:
            reverse = MatchSessionTracker.reverse(flow)
            active_mode = ("p2p" if reverse in self.sessions.p2p_active else
                           "client-server" if reverse in self.sessions.cs_active else None)
            if active_mode and self.rate.start is not None:
                budget = self.outbound_budget()
                bucket = self.rate.window(now)
                key = (reverse, bucket)
                sent = self.outbound_counts.get(key, 0)
                self.outbound_counts = {k: v for k, v in self.outbound_counts.items() if k[1] >= bucket - 1}
                self.outbound_counts[key] = sent + 1
                return Decision(mode=active_mode, rate_limited=self.limit_outbound and sent >= budget)
        mode = self.sessions.observe(payload, inbound, flow, now)
        for expired in self.sessions.expire(now):
            self.streams.pop(expired, None)
            if not self.streams: self.rate = PacketRate()
            if not self.streams: self.outbound_counts.clear()
        if mode is None: return Decision()
        stream = self.streams.setdefault(flow, SlipClassifier())
        result = stream.inspect(payload, now) if mode == "p2p" else stream.inspect_client_server(payload, now)
        self.rate.add(now, not (result and result.types))
        flagged = bool(result and result.types & self.block_types)
        return Decision(mode, result, flagged, stream.should_drop(result, self.block_types, self.max_drop_run))
