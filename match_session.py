"""Protocol-level eFootball match/session gate for packet classifiers."""
import logging
import time

# A flow that went quiet only briefly (<= REACTIVATE_GRACE s) and comes back is treated as the
# same match resuming after a reconnect/void: it resumes inspection after REACTIVATE_COUNT packets
# instead of the full 100-packet warmup, closing the window a disconnect-bait cheater would get.
# The grace is deliberately short so a genuinely new match (a longer gap) still warms up normally;
# the short count lets the reconnection settle so its startup jitter isn't mistaken for a hold.
REACTIVATE_GRACE = 10.0
REACTIVATE_COUNT = 10

class MatchSessionTracker:
    """Require match lifecycle signals before enabling game-data inspection."""
    def __init__(self):
        self.p2p_counts = {}
        self.p2p_active = set()
        self.p2p_recent = {}
        self.e660 = {}
        self.cs_active = set()
        self.cs_counts = {}
        self.last_game = {}

    @staticmethod
    def reverse(flow):
        return (flow[1], flow[0], flow[3], flow[2])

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
                logging.info("eFootball client-server match detected (relay handshake seen); inspecting game packets now.")
            return None
        if sig == b'\x00\x00' and inbound and len(payload) >= 6:
            self.last_game[flow] = now
            if flow not in self.p2p_active:
                recent = self.p2p_recent.get(flow)
                resuming = recent is not None and now - recent <= REACTIVATE_GRACE
                needed = REACTIVATE_COUNT if resuming else 100
                count = self.p2p_counts.get(flow, 0) + 1
                self.p2p_counts[flow] = count
                if count >= needed:
                    self.p2p_active.add(flow)
                    self.p2p_recent.pop(flow, None)
                    if resuming:
                        logging.info("eFootball peer-to-peer match resumed after a brief drop; inspecting game packets again.")
                    else:
                        logging.info("eFootball peer-to-peer match detected (100 inbound game packets seen); inspecting game packets now.")
            return "p2p" if flow in self.p2p_active else None
        if sig == b'\xf1\x88' and inbound and len(payload) >= 11:
            self.last_game[flow] = now
            if flow not in self.cs_active:
                # Fallback: the handshake path above arms instantly at kickoff, but if the tool
                # was started mid-match the E660->F088 is already gone. Arm on sustained game
                # packets instead, the same way p2p does, so joining late still works.
                count = self.cs_counts.get(flow, 0) + 1
                self.cs_counts[flow] = count
                if count >= 100:
                    self.cs_active.add(flow)
                    logging.info("eFootball client-server match detected (100 inbound game packets seen; joined mid-match, no handshake needed); inspecting game packets now.")
            return "client-server" if flow in self.cs_active else None
        return None

    def expire(self, now=None):
        now = time.monotonic() if now is None else now
        expired = []
        for flow, last in list(self.last_game.items()):
            if now - last > 3:
                was_p2p = flow in self.p2p_active
                was_active = was_p2p or flow in self.cs_active
                self.p2p_active.discard(flow)
                self.cs_active.discard(flow)
                self.p2p_counts.pop(flow, None)
                self.cs_counts.pop(flow, None)
                self.last_game.pop(flow, None)
                expired.append(flow)
                if was_p2p:
                    self.p2p_recent[flow] = last   # let a reconnect resume without re-warming up
                if was_active:
                    logging.info("Match data stopped for 3 s; session ended — inspection pauses until the next match.")
                else:
                    logging.debug("Unconfirmed flow idle for 3 s; temporary state cleared.")
        # Forget flows that dropped too long ago to count as the same match resuming.
        self.p2p_recent = {f: t for f, t in self.p2p_recent.items() if now - t <= REACTIVATE_GRACE}
        return expired
