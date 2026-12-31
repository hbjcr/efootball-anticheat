"""Protocol-level eFootball match/session gate for packet classifiers."""
import logging
import time

# A flow that was a confirmed match, went quiet, then comes back WITHIN this window with its game
# sequence CONTINUING (not reset to a new epoch) is the same match resuming — a half-time recess, a
# brief void, or a disconnect-bait. It re-arms after REACTIVATE_COUNT packets instead of the full
# 100-packet warmup, so the second-half kickoff (where cheaters ramp up hardest) is inspected from
# the first packet instead of handing them a ~2 s blind window. Sequence continuation is the gate:
# a genuinely NEW match resets the sequence, so it fails the check and warms up normally — which is
# why the window can be long enough to cover a half-time recess without fast-tracking a fresh match.
RESUME_GRACE = 120.0
REACTIVATE_COUNT = 10
CS_SERVER_MASK = 0x113F   # client-server sequence obfuscation (also in anticheat.py)


def _seq(payload):
    """Decode the game sequence (p2p plain at 2-3, client-server obfuscated at 9-10)."""
    sig = payload[:2]
    if sig == b'\x00\x00' and len(payload) >= 4:
        return int.from_bytes(payload[2:4], 'big')
    if sig == b'\xf1\x88' and len(payload) >= 11:
        return (0xFFFF - (int.from_bytes(payload[9:11], 'big') ^ CS_SERVER_MASK)) & 0xFFFF
    return None


def _continues(prev, cur):
    """True if cur looks like prev's stream continuing (a small forward step, 16-bit wrap allowed),
    False if it looks like a reset to a new epoch — i.e. a new match. A recess lasts seconds, so the
    counter advances at most a few thousand; a reset from a real match-end sequence lands far away."""
    if prev is None or cur is None:
        return False
    return 0 <= ((cur - prev) & 0xFFFF) <= 5000


class MatchSessionTracker:
    """Require match lifecycle signals before enabling game-data inspection."""
    def __init__(self):
        self.p2p_counts = {}
        self.p2p_active = set()
        self.e660 = {}
        self.cs_active = set()
        self.cs_counts = {}
        self.last_game = {}
        self.last_seq = {}       # flow -> last game sequence seen (for continuation on resume)
        self.resume = {}         # flow -> (last_active_time, last_seq) for a paused confirmed match

    @staticmethod
    def reverse(flow):
        return (flow[1], flow[0], flow[3], flow[2])

    @property
    def match_type(self):
        """"P2P" or "C-S" for the match being inspected (the latest, if several), else None."""
        active = self.p2p_active | self.cs_active
        if not active:
            return None
        flow = max(active, key=lambda f: self.last_game.get(f, 0.0))
        return "P2P" if flow in self.p2p_active else "C-S"

    def _resuming(self, flow, now, seq):
        r = self.resume.get(flow)
        return r is not None and now - r[0] <= RESUME_GRACE and _continues(r[1], seq)

    def observe(self, payload, inbound, flow, timestamp=None):
        now = time.monotonic() if timestamp is None else timestamp
        sig = payload[:2]
        if sig == b'\x08\x0b' and not inbound:
            return None
        if sig == b'\x09\x0b' and inbound:
            return None
        if sig == b'\xe6\x60' and not inbound:
            self.e660[flow] = now
            return None
        if sig == b'\xf0\x88' and inbound:
            outbound_flow = self.reverse(flow)
            sent = self.e660.get(outbound_flow)
            if sent is not None and 0 <= now - sent <= 15:
                self.cs_active.add(flow)
                self.last_game[flow] = now
                logging.info("client-server match detected (handshake) — inspecting")
            return None
        if sig == b'\x00\x00' and inbound and len(payload) >= 6:
            seq = _seq(payload)
            self.last_game[flow] = now
            if flow not in self.p2p_active:
                resuming = self._resuming(flow, now, seq)
                needed = REACTIVATE_COUNT if resuming else 100
                count = self.p2p_counts.get(flow, 0) + 1
                self.p2p_counts[flow] = count
                if count >= needed:
                    self.p2p_active.add(flow)
                    self.resume.pop(flow, None)
                    logging.info("peer-to-peer match resumed — inspecting" if resuming
                                 else "peer-to-peer match detected — inspecting")
            self.last_seq[flow] = seq
            return "p2p" if flow in self.p2p_active else None
        if sig == b'\xf1\x88' and inbound and len(payload) >= 11:
            seq = _seq(payload)
            self.last_game[flow] = now
            if flow not in self.cs_active:
                # The handshake path above arms instantly at a real kickoff. If that was missed
                # (started mid-match, or a half-time resume with no new handshake), arm on sustained
                # game packets — fast (REACTIVATE_COUNT) when the sequence continues a paused match,
                # otherwise the full 100-packet warmup.
                resuming = self._resuming(flow, now, seq)
                needed = REACTIVATE_COUNT if resuming else 100
                count = self.cs_counts.get(flow, 0) + 1
                self.cs_counts[flow] = count
                if count >= needed:
                    self.cs_active.add(flow)
                    self.resume.pop(flow, None)
                    logging.info("client-server match resumed — inspecting" if resuming
                                 else "client-server match detected (joined mid-match) — inspecting")
            self.last_seq[flow] = seq
            return "client-server" if flow in self.cs_active else None
        return None

    def expire(self, now=None):
        now = time.monotonic() if now is None else now
        expired = []
        for flow, last in list(self.last_game.items()):
            if now - last > 3:
                was_active = flow in self.p2p_active or flow in self.cs_active
                self.p2p_active.discard(flow)
                self.cs_active.discard(flow)
                self.p2p_counts.pop(flow, None)
                self.cs_counts.pop(flow, None)
                self.last_game.pop(flow, None)
                expired.append(flow)
                if was_active:
                    # Remember the match's last sequence so a resume on the same flow whose sequence
                    # continues (half-time recess, brief void) re-arms fast; a new match resets the
                    # sequence and warms up normally.
                    self.resume[flow] = (last, self.last_seq.get(flow))
                    logging.info("match ended (data stopped 3s) — paused until next match")
                # A flow that never reached activation going idle is ordinary background UDP churn
                # (anything starting 00 00 briefly matches the signature); it is not logged.
        self.resume = {f: v for f, v in self.resume.items() if now - v[0] <= RESUME_GRACE}
        return expired
