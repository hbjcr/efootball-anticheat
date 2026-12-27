"""Protocol-level eFootball match/session gate for packet classifiers."""
import logging
import time

class MatchSessionTracker:
    """Require match lifecycle signals before enabling game-data inspection."""
    def __init__(self):
        self.p2p_counts = {}
        self.p2p_active = set()
        self.e660 = {}
        self.cs_active = set()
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
            count = self.p2p_counts.get(flow, 0) + 1
            self.p2p_counts[flow] = count
            self.last_game[flow] = now
            if count >= 100 and flow not in self.p2p_active:
                self.p2p_active.add(flow)
                logging.info("eFootball peer-to-peer match detected (100 inbound game packets seen); inspecting game packets now.")
            return "p2p" if flow in self.p2p_active else None
        if sig == b'\xf1\x88' and inbound and len(payload) >= 11:
            if flow in self.cs_active:
                self.last_game[flow] = now
                return "client-server"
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
                self.last_game.pop(flow, None)
                expired.append(flow)
                if was_active:
                    logging.info("Match data stopped for 3 s; session ended — inspection pauses until the next match.")
                else:
                    logging.debug("Unconfirmed flow idle for 3 s; temporary state cleared.")
        return expired
