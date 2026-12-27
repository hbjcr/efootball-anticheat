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

    def describe(self) -> str:
        r = self.result
        kinds = "+".join([r.anomaly_type] + sorted(r.types - {r.anomaly_type}))
        return "%s %s seq=%d seq_delta=%+d timing_delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (
            self.mode, kinds, r.sequence, r.sequence_delta, r.jump_ms, r.elapsed_ms, r.expected_ms)

class Engine:
    def __init__(self, block_types, max_drop_run=0):
        self.block_types, self.max_drop_run = block_types, max_drop_run
        self.streams, self.sessions = {}, MatchSessionTracker()

    def process(self, payload: bytes, inbound: bool, flow, now: float) -> Decision:
        mode = self.sessions.observe(payload, inbound, flow, now)
        for expired in self.sessions.expire(now):
            self.streams.pop(expired, None)
        if mode is None: return Decision()
        stream = self.streams.setdefault(flow, SlipClassifier())
        result = stream.inspect(payload, now) if mode == "p2p" else stream.inspect_client_server(payload, now)
        flagged = bool(result and result.types & self.block_types)
        return Decision(mode, result, flagged, stream.should_drop(result, self.block_types, self.max_drop_run))
