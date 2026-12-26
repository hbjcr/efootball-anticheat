class MatchSessionTracker:
    """Protocol lifecycle gate: only classify inbound game data in confirmed matches.

    P2P starts from match negotiation and confirms after 100 inbound 0000 packets.
    Client-server pairs outbound E660 with inbound F088; F188 is then accepted
    only on that relay flow. A 3-second game-data timeout ends a P2P session.
    """
    def __init__(self):
        self.p2p_candidates = set()
        self.p2p_counts = {}
        self.p2p_active = set()
        self.e660 = {}
        self.cs_active = set()
        self.last_game = {}
        self.started = set()

    @staticmethod
    def reverse(flow):
        return (flow[1], flow[0], flow[3], flow[2])

    def observe(self, payload, inbound, flow, timestamp=None):
        now = time.monotonic() if timestamp is None else timestamp
        sig = payload[:2]
        if sig == b'\\x08\\x0b' and not inbound:
            self.p2p_candidates.add(flow)
            return None
        if sig == b'\\x09\\x0b' and inbound:
            self.p2p_candidates.add(flow)
            self.p2p_candidates.add(self.reverse(flow))
            return None
        if sig == b'\\x08\\x0c' and not inbound and len(payload) >= 20:
            self.e660[flow] = now
            return None
        if sig == b'\\xf0\\x88' and inbound:
            reverse = self.reverse(flow)
            if reverse in self.e660 and now - self.e660[reverse] < 15:
                self.cs_active.add(flow)
                self.last_game[flow] = now
                logging.info("Client-server match handshake confirmed (E660/F088); SLIP classifier enabled.")
            return None
        if sig == b'\\x00\\x00' and inbound and len(payload) >= 6:
            self.p2p_counts[flow] = self.p2p_counts.get(flow, 0) + 1
            self.last_game[flow] = now
            if self.p2p_counts[flow] >= 100 and flow not in self.p2p_active:
                self.p2p_active.add(flow)
                logging.info("P2P match session confirmed after 100 game-data packets; SLIP classifier enabled.")
            return "p2p" if flow in self.p2p_active else None
        if sig == b'\\xf1\\x88' and inbound and len(payload) >= 11:
            if flow in self.cs_active:
                self.last_game[flow] = now
                return "client-server"
            return None
        return None

    def expire(self, now=None):
        now = time.monotonic() if now is None else now
        for flow, last in list(self.last_game.items()):
            if now - last > 3.0:
                self.p2p_active.discard(flow)
                self.cs_active.discard(flow)
                self.p2p_counts.pop(flow, None)
                self.last_game.pop(flow, None)
                logging.info("eFootball match data timeout; session/classifier state cleared.")

