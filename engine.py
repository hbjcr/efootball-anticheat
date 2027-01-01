"""The per-packet decision, shared by the live backends and the capture replay."""
from collections import deque
from dataclasses import dataclass
from typing import Optional

from anticheat import SlipClassifier, SlipResult, REORDER_WINDOW
from match_session import MatchSessionTracker

SLOT_MS = 1000.0 / 54.0   # one game-packet interval at 54/s


class JitterMonitor:
    """Detection only: counts the small inbound timing stalls the SLIP (>=40ms deviation)
    and HOLD (>70ms) thresholds miss — the 1.5x-slot-and-up gaps that, paired with a
    catch-up burst, are the signature of a held-and-released (buffered) inbound stream.
    Reports; blocks nothing and re-times nothing.
    """
    LOW = SLOT_MS * 1.5       # ~27.8 ms: a packet meaningfully later than the 18.5 ms cadence
    HIGH = 250.0              # above this it's a pause / match gap, not micro-jitter
    CATCHUP = SLOT_MS * 0.6   # a packet this soon after a stall = the held packets arriving bunched

    def __init__(self):
        self.last = None       # seconds
        self.stalls = 0        # gaps in [LOW, HIGH]
        self.catchups = 0      # stalls immediately followed by a catch-up (buffering signature)
        self.late = 0          # inbound game packets seen (denominator for a rate)
        self._await_catchup = False

    def observe(self, now):
        """Count one inbound game packet; True if it arrived as a micro-stall."""
        self.late += 1
        stalled = False
        if self.last is not None:
            gap = (now - self.last) * 1000.0
            if self.LOW < gap <= self.HIGH:
                self.stalls += 1
                stalled = self._await_catchup = True
            elif self._await_catchup and gap < self.CATCHUP:
                self.catchups += 1
                self._await_catchup = False
            else:
                self._await_catchup = False
        self.last = now
        return stalled


class StallCluster:
    """Notices micro-stalls that come close together, and how far the sender fell behind meanwhile.

    Detection only. A cluster starts at TRIGGER stalls within WITHIN seconds and ends after QUIET
    seconds without one. "Behind" compares the two send clocks over the cluster: packets we sent
    minus how far the sender's sequence advanced, as time. Lost packets don't count, since the
    sequence still advances, and a stall that is caught up afterwards brings it back to 0. The two
    clocks tick out of step, so each reading is averaged over half a second of packets.
    """
    TRIGGER, WITHIN, QUIET, AVERAGE = 5, 10.0, 10.0, 27

    def __init__(self):
        self.sent = 0           # our packets on this connection
        self.newest = None      # newest sequence received
        self.leads = deque(maxlen=self.AVERAGE)   # our sent count minus the newest sequence, per packet
        self.recent = []        # (time, average lead just before it) per recent stall
        self.start = None       # the cluster's first stall, same fields
        self.count = 0
        self.last = 0.0

    def received(self, now, seq, stalled):
        """Call per inbound game packet. True while a cluster is on (also on the call that ends it)."""
        restarted = self.newest is not None and seq < self.newest - 256
        if restarted:           # new half or match: the old reference no longer applies
            ended = self.start is not None
            self.newest, self.recent, self.start, self.count = seq, [], None, 0
            self.leads.clear()
            self.leads.append(self.sent - seq)
            return ended
        before = (now, self._lead())                  # as it was before this packet
        self.newest = seq if self.newest is None else max(self.newest, seq)
        self.leads.append(self.sent - self.newest)
        if self.start is not None and now - self.last > self.QUIET:
            self.recent, self.start, self.count = [], None, 0
        if stalled:
            self.last = now
            if self.start is not None: self.count += 1
            else:
                self.recent = [r for r in self.recent if now - r[0] <= self.WITHIN] + [before]
                if len(self.recent) >= self.TRIGGER: self.start, self.count = self.recent[0], len(self.recent)
        return self.start is not None

    def _lead(self):
        return sum(self.leads) / len(self.leads) if self.leads else 0.0

    def text(self, sender):
        behind = (self._lead() - self.start[1]) * SLOT_MS
        return (f"{self.count} micro-stalls in {max(1, round(self.last - self.start[0]))} s · "
                f"{sender} {max(0, behind):.0f} ms behind")


class SmoothBuffer:
    """EXPERIMENTAL playout (de-jitter) buffer. Releases inbound packets to the game on an even
    ~one-slot cadence, spreading a held-and-released catch-up burst back out instead of forwarding
    it bunched. Added latency is bounded by max_hold_ms: a packet that would wait longer is let
    through at once rather than held further, so the buffer can't run away. It delivers the real
    packets in the order given — invents nothing, drops nothing. Trade-off: it adds a little baseline
    latency to smooth the cadence, and cannot recover information the sender genuinely delayed.
    """

    def __init__(self, cadence_ms=SLOT_MS, max_hold_ms=2 * SLOT_MS):
        self.cadence = cadence_ms / 1000.0
        self.max_hold = max_hold_ms / 1000.0
        self.queue = deque()        # (release_at, enqueued_at, item), in release order
        self.next_release = None    # earliest time the next packet may go out
        self.paced = 0              # packets held back to even out the cadence
        self.passed = 0             # packets that needed no holding
        self.max_hold_ms = 0.0      # worst hold actually applied

    def offer(self, item, now):
        """Accept an in-order packet; return the items due to go to the game now, in order."""
        release_at = now if self.next_release is None or now >= self.next_release else self.next_release
        self.queue.append((release_at, now, item))
        if release_at - now > self.max_hold:
            # Pacing has fallen more than the depth cap behind. Give up pacing and flush the whole
            # backlog now, in order — never release this packet ahead of ones already queued.
            self.next_release = now + self.cadence
            return self._emit(now, flush=True)
        self.next_release = release_at + self.cadence
        return self._emit(now, flush=False)

    def due(self, now):
        """Return the items whose scheduled release time has arrived, in order."""
        return self._emit(now, flush=False)

    def _emit(self, now, flush):
        out = []
        while self.queue and (flush or self.queue[0][0] <= now):
            _, enq, item = self.queue.popleft()
            held = (now - enq) * 1000.0
            if held > 0.5:
                self.paced += 1
                self.max_hold_ms = max(self.max_hold_ms, held)
            else:
                self.passed += 1
            out.append(item)
        return out

    def drain(self):
        """Flush everything still queued, in order (call on shutdown)."""
        out = [item for _, _, item in self.queue]
        self.queue.clear()
        return out


class ReorderBuffer:
    """Deliver inbound game packets to the game in sequence order instead of dropping the
    out-of-order ones. A packet that arrives ahead of the next expected sequence is held
    until the gap in front of it fills (the reordered/late packet shows up) or a deadline
    passes; duplicates and sequences already delivered are dropped. A clean in-order stream
    passes straight through with no added delay — holding only happens around a real gap,
    and the added latency is bounded by `deadline_s`.

    Works on the unwrapped monotonic sequence from SlipClassifier (so 16-bit wraparound is
    already handled); a backward jump beyond REORDER_WINDOW is treated as a stream restart
    (reconnect) and re-anchors, matching the classifier and the replay audit.

    It carries payloads opaquely (the backend passes whatever it needs to re-inject), so it
    has no dependency on pydivert or NFQUEUE.
    """

    # EXPERIMENTAL fill: cap how many consecutive lost slots we synthesise a stand-in for.
    # Papering over more than a short burst of genuine loss with stale frames is pointless.
    FILL_MAX_RUN = 8

    def __init__(self, deadline_s: float = 0.05, max_held: int = 64, copy=None, fill=None):
        self.deadline = deadline_s
        self.max_held = max_held
        # A held packet must survive the capture layer reusing its receive buffer before we
        # re-inject it, so copy items when buffering them (identity copy if none is given).
        self._copy = copy if copy is not None else (lambda item: item)
        # EXPERIMENTAL. fill(template_item, unwrapped_seq) -> stand-in item (or None). When set,
        # a genuinely lost slot is filled with a synthesised stand-in instead of left as a gap.
        self._fill = fill
        self.next: Optional[int] = None          # next sequence to deliver to the game
        self.held: dict[int, tuple] = {}         # seq -> (item, arrival_time)
        self.repaired = 0                        # out-of-order packets re-sequenced and delivered
        self.lost = 0                            # sequence slots given up on at the deadline
        self.filled = 0                          # lost slots a stand-in was synthesised for (experimental)
        self.dup = 0                             # duplicates / already-delivered sequences dropped
        self._last = None                        # last item delivered to the game (fill template)
        self.max_hold_ms = 0.0                   # worst delay a held packet incurred
        self._hold_sum = 0.0
        self._hold_n = 0

    def _deliver_held(self, seq: int, now: float, out: list):
        item, t = self.held.pop(seq)
        held_ms = (now - t) * 1000.0
        self.max_hold_ms = max(self.max_hold_ms, held_ms)
        self._hold_sum += held_ms
        self._hold_n += 1
        self.repaired += 1
        out.append(item)
        self._last = item

    def _drain(self, now: float, out: list):
        while self.next in self.held:
            self._deliver_held(self.next, now, out)
            self.next += 1

    def offer(self, seq: int, item, now: float) -> list:
        """Register an arrived inbound game packet. Return the items to re-inject now, in order."""
        if self.next is None or seq < self.next - REORDER_WINDOW:
            self.held.clear()                    # first packet, or a restart/reconnect
            self.next = seq + 1
            self._last = item
            return [item]
        if seq < self.next or seq in self.held:
            self.dup += 1                        # already delivered, or a duplicate still waiting
            return []
        if seq == self.next:
            out = [item]
            self._last = item
            self.next += 1
            self._drain(now, out)
            return out
        self.held[seq] = (self._copy(item), now)  # ahead of the gap — hold a copy
        if len(self.held) > self.max_held:
            return self.expire(now, force=True)
        return []

    def expire(self, now: float, force: bool = False) -> list:
        """Give up on gaps whose oldest held packet has waited past the deadline (or when the
        buffer is over capacity). Skip the missing slots and deliver what we have, in order."""
        out: list = []
        while self.held:
            lo = min(self.held)
            _, t = self.held[lo]
            if not force and now - t < self.deadline and len(self.held) <= self.max_held:
                break
            gap = max(0, lo - self.next)
            self.lost += gap                     # the slots we never filled are true losses
            # EXPERIMENTAL: synthesise a stand-in for each lost slot (short runs only) so the
            # game still gets ~54/s, instead of a gap. Stale frames, and purely on our own
            # inbound stream — nothing is sent to anyone. Fills go before the packet after the gap.
            if self._fill is not None and self._last is not None and 0 < gap <= self.FILL_MAX_RUN:
                for missing in range(self.next, lo):
                    synth = self._fill(self._last, missing)
                    if synth is not None:
                        out.append(synth)
                        self.filled += 1
            self.next = lo
            self._deliver_held(lo, now, out)
            self.next += 1
            self._drain(now, out)
            force = False
        return out

    def drain(self) -> list:
        """Flush everything still held, in order (call on shutdown)."""
        out = [self.held[s][0] for s in sorted(self.held)]
        self.held.clear()
        return out

    @property
    def avg_hold_ms(self) -> float:
        return self._hold_sum / self._hold_n if self._hold_n else 0.0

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

GAME_RATE = 54  # nominal game packets each side sends per second
# Top of the normal per-second jitter band. The real rate wanders ~53–55/s (a packet near the
# one-second boundary lands in the next bucket), so clean counts and the outbound budget are allowed
# up to this ceiling — not clamped to 54 — so legit 55/56-packet seconds aren't treated as excess.
RATE_CEILING = GAME_RATE + 2  # 56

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
            # Clean is capped at the top of the jitter band (56), not a hard 54 — a legit second
            # often carries 55; only counts beyond the band are a measurement artifact (e.g. a
            # burst). Received is left uncapped on purpose: it legitimately exceeds this when
            # duplicates arrive.
            clean = min(self.bucket[1], RATE_CEILING)
            self.current = (self.bucket[0], clean)
            self.has_completed = True
            self.window_index += 1
            self.sums = [self.sums[0] + self.bucket[0], self.sums[1] + clean]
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
        """Outbound budget = last second's clean inbound rate, allowed up to the jitter ceiling (56)
        so legit 55/56-packet seconds aren't trimmed; it still tracks downward when inbound is
        manipulated (clean drops)."""
        if not self.rate.has_completed:
            return RATE_CEILING
        return min(self.rate.current[1], RATE_CEILING)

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
