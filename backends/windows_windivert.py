"""Windows WinDivert backend; capture UDP first, then match eFootball signatures in user space."""
import copy
import ctypes
import logging
import time
from collections import Counter, deque
from engine import GAME_RATE, Engine, JitterMonitor, ReorderBuffer, SmoothBuffer, StallCluster

DEFAULT_FILTER = "udp"
PRIORITY = 30000


def _arrival_clock():
    """Return a function giving a packet's arrival time in seconds."""
    ticks = 0
    try:
        kernel32 = getattr(ctypes.windll, "kernel32", None)
        if kernel32 is not None:
            freq = ctypes.c_int64()
            try:
                kernel32.QueryPerformanceFrequency(ctypes.byref(freq))
                ticks = freq.value
            except (ctypes.ArgumentError, TypeError):
                # Support test stubs that don't accept ctypes.byref
                class _Ref:
                    def __init__(self, obj):
                        self._obj = obj

                holder = types_ns = type("Holder", (), {"value": 0})()
                kernel32.QueryPerformanceFrequency(_Ref(holder))
                ticks = holder.value
    except (ImportError, AttributeError, OSError):
        ticks = 0

    def arrival(packet):
        stamp = getattr(packet, "timestamp", 0)
        return stamp / ticks if ticks and stamp else time.perf_counter()

    return arrival


def _block_label(anomaly_type):
    if anomaly_type in (None, "", "SLIP"):
        return "HOLD"
    return str(anomaly_type)


def run(args, classifier):
    from anticheat import __version__, CS_SERVER_MASK
    try:
        import pydivert
    except ImportError as e:
        raise SystemExit("Requires pydivert. Install with pip install pydivert") from e

    expression = args.filter or DEFAULT_FILTER
    engine = Engine(args.block_types, args.max_drop_run, getattr(args, "limit_outbound", False))
    arrival = _arrival_clock()
    processed = blocked = allowed = rate_limited = 0
    last_status_window = None
    last_summary_window = None   # for the periodic scroll summary while inspecting
    SUMMARY_EVERY = 60           # seconds between scroll summaries
    last_rate_limit_log_window = None
    outbound_dropped = {}   # window -> outbound game packets the limiter actually dropped
    detected = Counter()    # inbound anomalies seen, by type — independent of block/repair mode
    seen_types = set()      # anomaly types already announced live, so each is noted once
    thumbprint = 0          # C-S reorder-injection events (adjacent swap delivered together) — a cheat fingerprint
    thumbprint_seen = False  # announce the signature once, prominently
    in_spike = False        # currently inside a manipulation spike (inbound rate collapse)
    SPIKE_FLOOR = 40        # inbound game packets/s below this (but > 0) = a manipulation spike; normal is ~54
    repair = getattr(args, "repair_reorder", False) and not args.monitor_only
    deadline = getattr(args, "repair_deadline_ms", 50) / 1000.0
    fill_gaps = getattr(args, "fill_gaps", False) and repair   # EXPERIMENTAL
    smooth = getattr(args, "smooth", False) and repair         # EXPERIMENTAL playout buffer
    smooth_depth = getattr(args, "smooth_depth_ms", 37)
    want_dash = getattr(args, "dashboard", False)
    dash = None
    if want_dash:
        try:
            from dashboard import Dashboard
            dash = Dashboard()
        except Exception:
            logging.warning("the dashboard needs the 'rich' package (pip install rich); "
                            "falling back to the scrolling per-packet trace")
    trace = want_dash and dash is None   # plain scrolling trace only as a fallback when rich is absent

    def _seqof(payload):
        # Decode the game sequence for the trace panes (p2p plain, C-S obfuscated).
        try:
            if payload[:2] == b"\x00\x00" and len(payload) >= 4:
                return int.from_bytes(payload[2:4], "big")
            if payload[:2] == b"\xf1\x88" and len(payload) >= 11:
                return (0xFFFF - (int.from_bytes(payload[9:11], "big") ^ CS_SERVER_MASK)) & 0xFFFF
        except Exception:
            pass
        return None

    def _tr(left, middle, right):
        # One packet, three panes: what came in | what we made of it | what went to the game.
        logging.info("%-14s | %-22s | %s", left, middle, right)

    def _diag(decision):
        # Concise middle pane: action + elapsed only (seq is already in the left pane).
        r = decision.result
        if r is None or not r.types:
            return "clean"
        return f"{_block_label(getattr(r, 'anomaly_type', None))} ({r.elapsed_ms:.0f}ms)"

    def _alert(msg):
        # A notable event: onto the dashboard's alert pane, or the log when there's no dashboard.
        if dash:
            dash.alert(msg)
        else:
            logging.warning(msg)

    def _cluster(flow, cl, active, mode):
        # Micro-stalls close together: one alert, stamped with the time of the first stall and kept
        # up to date until they stop. Without the dashboard, one log line when it starts.
        if not active or cl.start is None:
            cluster_alerts.pop(flow, None)
            return
        msg = cl.text("server" if mode == "client-server" else "opponent")
        began = time.strftime("%H:%M:%S", time.localtime(cl.start[0] + to_wall))
        shown = cluster_alerts.get(flow)
        if dash:
            if shown is None or shown[0] != msg:
                cluster_alerts[flow] = dash.alert(msg, ctx=began, replace=shown)
        elif shown is None:
            cluster_alerts[flow] = (msg, began)
            logging.warning("%s [%s]", msg, began)

    def _cell(fate):
        # The packet's mark in the rx clock window: M when the packets pane says Micro-stall. Only
        # replaces a plain delivered mark, like the label; the packet is still delivered and clean.
        return "stall" if stalled and fate == "clean" else fate

    def _fate(decision, dropped=False):
        if dropped:
            return "drop"
        t = decision.result.types if decision.result is not None else None
        if not t:
            return "clean"
        return "reorder" if "REORDER" in t else "hold"

    def _decision(decision):
        # Short verb for the packets pane: "Clean" or the anomaly type (REORDER / HOLD / …).
        r = decision.result
        if r is None or not r.types:
            return "Clean"
        return _block_label(getattr(r, "anomaly_type", None))

    def _packet(seq, decision_label):
        # One inbound game packet → the packets pane (seq | delta | decision).
        # A packet no rule flagged but that arrived late (micro-stall band) says so. Label only: it
        # is still delivered and still counted as clean.
        if dash:
            if stalled and decision_label == "Clean":
                decision_label = "Micro-stall"
            dash.add_trace(seq if seq is not None else "-", decision_label, delta_ms, latency_ms)

    def _emit(sq, size, mid, right):
        # Scrolling three-pane fallback when there's no live dashboard (rich absent).
        if trace:
            _tr(f"seq={sq} {size}B" if sq is not None else f"{size}B", mid, right)

    def _seqlist(pkts):
        s = [_seqof(bytes(p.payload)) for p in pkts]
        return ",".join(str(x) for x in s if x is not None) or "-"
    buffers = {}            # inbound flow -> ReorderBuffer, when --repair is on
    smoothers = {}          # inbound flow -> SmoothBuffer, when --smooth is on
    jitter = {}             # inbound flow -> JitterMonitor (detection only, every mode)
    # Buffer-pane bookkeeping (dashboard only): where/when each inbound seq arrived, what the buffer
    # did with it, and the delivered tail with per-packet in-tool processing time.
    clusters = {}           # inbound flow -> StallCluster (micro-stalls close together)
    cluster_alerts = {}     # inbound flow -> its alert on the dashboard, updated while it lasts
    last_arrival = {}       # inbound flow -> arrival time of its previous game packet
    match_type = None       # "P2P" / "C-S" while a match is being inspected
    stalled = False         # this inbound packet's gap is in the micro-stall band
    delta_ms = None         # this inbound packet's arrival minus the previous one's
    latency_ms = None       # this packet: driver stamp -> received by the tool (None without a stamp)
    arr_coord = {}          # unwrapped seq -> (second, slot) it arrived in
    arr_time = {}           # unwrapped seq -> arrival time (to measure time spent in the tool)
    fate_of = {}            # unwrapped seq -> what the buffer did: clean/hold/reorder/fill/held/drop
    arr_state = {"win": None, "slot": 0}
    BUFFER_ROWS = 14                   # fill the pane to roughly match the packets pane
    delivered_tail = deque(maxlen=BUFFER_ROWS)  # recently delivered (seq, took_ms), in order

    def _mark_delivered(s, sent_at):
        # Called when seq s leaves the buffer. A packet that had been held is now re-sequenced
        # (a correction); one with no arrival record is a synthesised fill. Record how long it
        # spent in the tool: driver arrival stamp -> sent_at, the clock read right after sending.
        # Both are the same Windows performance counter, so sub-millisecond values are real.
        if arr_coord.get(s) is None:
            fate_of[s] = "fill"
        elif fate_of.get(s) == "held":
            fate_of[s] = "reorder"
        took = max(0.0, sent_at - arr_time[s]) * 1000.0 if s in arr_time else None
        delivered_tail.append((s, took))

    def _buffer_view(buf, deadline_ms, now):
        # Build the buffer pane: recently-delivered tail + the held array, each with its arrival
        # second/slot, the action taken (status), and time spent in the tool. Held is shown first
        # (it's the actionable part); the rest fills with delivered history so space isn't wasted.
        rows = []
        nxt = buf.next
        held = sorted(buf.held)
        held_rows = held[:BUFFER_ROWS]
        n_deliv = max(0, BUFFER_ROWS - len(held_rows))
        if nxt is not None:
            for s, took in list(delivered_tail)[-n_deliv:]:
                sec, slot = arr_coord.get(s, (None, None))
                status = fate_of.get(s, "sent")
                rows.append((s, sec, slot, "sent" if status == "clean" else status, took))
        for s in held_rows:
            sec, slot = arr_coord.get(s, (None, None))
            item, t = buf.held[s]
            rows.append((s, sec, slot, "held", (now - t) * 1000.0))   # time held so far
        note = ""
        if held and nxt is not None and held[0] > nxt:
            missing = held[0] - nxt
            note = (f"gap: {nxt}–{held[0] - 1} missing ({missing}) · "
                    f"deadline {deadline_ms:.0f}ms — held packets deliver or skip at the deadline")
        return nxt, rows, note

    def _deliver(flow, pkts, now):
        # Final hop to the game. With --smooth, pace the packets out on an even cadence;
        # otherwise send them straight through.
        if not smooth:
            for p in pkts:
                divert.send(p)
            return
        sb = smoothers.get(flow) or smoothers.setdefault(flow, SmoothBuffer(max_hold_ms=smooth_depth))
        for p in pkts:
            for q in sb.offer(p, now):
                divert.send(q)

    def _hold_copy(pkt):
        # Copy a held packet's bytes so pydivert reusing its receive buffer on the next recv
        # can't corrupt it before we re-inject it. Falls back to the object if copy isn't possible.
        try:
            return pydivert.Packet(bytes(pkt.raw), pkt.interface, pkt.direction)
        except Exception:
            return pkt

    def _fill_packet(template, seq):
        # EXPERIMENTAL. Synthesise a stand-in for a genuinely lost slot: copy the last delivered
        # packet and rewrite its sequence field to the missing slot so the game still gets ~54/s.
        # Stale data, fed only to our own game client — nothing is sent to the opponent or server.
        try:
            clone = _hold_copy(template)
            if clone is template:                 # couldn't make a pydivert copy (e.g. a test stub)
                clone = copy.copy(template)
            buf = bytearray(clone.payload)
            wire = seq & 0xFFFF
            if buf[:2] == b"\x00\x00" and len(buf) >= 4:          # p2p: plain seq at bytes 2-3
                buf[2:4] = wire.to_bytes(2, "big")
            elif buf[:2] == b"\xf1\x88" and len(buf) >= 11:       # C-S: obfuscated counter at 9-10
                buf[9:11] = (((0xFFFF - wire) & 0xFFFF) ^ CS_SERVER_MASK).to_bytes(2, "big")
            else:
                return None
            clone.payload = bytes(buf)
        except Exception:
            return None
        logging.debug("fill: synthesised stand-in for lost seq %d (copy of last delivered)", seq)
        return clone

    def totals():
        base = f"checked {processed} · blocked {blocked} · passed {allowed} · limiter-trimmed {rate_limited}"
        if repair and buffers:
            rep = sum(b.repaired for b in buffers.values())
            lost = sum(b.lost for b in buffers.values())
            dup = sum(b.dup for b in buffers.values())
            worst = max(b.max_hold_ms for b in buffers.values())
            base += f" · reorder: re-sequenced {rep} · gaps skipped {lost} · dups {dup} · worst delay {worst:.0f}ms"
            if fill_gaps:
                base += f" · gaps filled {sum(b.filled for b in buffers.values())} (experimental)"
        if smooth and smoothers:
            paced = sum(s.paced for s in smoothers.values())
            worst = max(s.max_hold_ms for s in smoothers.values())
            base += f" · smoothed: paced {paced} · worst pacing delay {worst:.0f}ms (experimental)"
        if detected:
            base += " · detected " + ", ".join(f"{k} {v}" for k, v in detected.most_common())
        if thumbprint:
            base += f" · CHEAT SIGNATURE: {thumbprint} C-S reorder-injections"
        stalls = sum(j.stalls for j in jitter.values())
        if stalls:
            seen = sum(j.late for j in jitter.values())
            catch = sum(j.catchups for j in jitter.values())
            pct = 100 * catch / stalls if stalls else 0
            base += f" · sync: {stalls} micro-stalls ({100*stalls/max(seen,1):.0f}% of inbound, {pct:.0f}% with catch-up)"
        return base

    blocking = "all types" if len(args.block_types) >= 7 else ", ".join(sorted(args.block_types))
    extras = ""
    if getattr(args, "limit_outbound", False): extras += " · limiter on"
    if args.monitor_only: extras += " · monitor-only (nothing dropped)"
    if repair: extras += " · repair on (anomalies delivered in order, not dropped)"
    if fill_gaps: extras += " · EXPERIMENTAL fill-gaps on (lost slots get a synthesised stand-in)"
    if smooth: extras += " · EXPERIMENTAL smooth on (catch-up bursts paced out to an even cadence)"
    # Packets are stamped by the performance counter; recordings and alerts need the time of day.
    to_wall = time.time() - time.perf_counter()
    recorder = None
    if getattr(args, "record", None):
        from recorder import Recorder
        recorder = Recorder(args.record)
        extras += f" · recording to {recorder.path.name}"
    logging.info("eFootball anti-cheat v%s · WinDivert · blocking %s%s · watching for matches",
                 __version__, blocking, extras)
    if repair:
        logging.info("key — rx/cln inbound recv/clean · tx outbound sent (each /54 a sec) · "
                     "chk checked · seq re-sequenced · skip gaps skipped · dly worst added delay ms")
    else:
        logging.info("key — rx/cln inbound recv/clean · tx outbound sent (each /54 a sec) · "
                     "chk/blk/psd checked/blocked/passed · rl limiter-trimmed · lim limiter")
    logging.debug("WinDivert capture filter %r, driver priority %d", expression, PRIORITY)
    _saved_handlers = None
    if dash:
        dash.version = f"v{__version__}"
        dash.flags = blocking + extras
        _root_logger = logging.getLogger()
        _saved_handlers = _root_logger.handlers[:]
        # The full-screen dashboard owns the terminal; silence console logging so it isn't corrupted
        # (keep file handlers). Notable events go to the dashboard's alert pane instead.
        _root_logger.handlers = [h for h in _saved_handlers
                                 if isinstance(h, logging.FileHandler) or not isinstance(h, logging.StreamHandler)]
        dash.start()
    try:
        with pydivert.WinDivert(expression, priority=PRIORITY) as divert:
            for packet in divert:
                reached_tool = time.perf_counter()
                timed = None            # (driver stamp, inbound, size) of a game packet, when recording
                try:
                    if packet.udp is None:
                        divert.send(packet)
                        continue
                    payload = bytes(packet.payload)
                    flow = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                    inbound = bool(packet.is_inbound)
                    now = arrival(packet)
                    latency_ms = max(0.0, reached_tool - now) * 1000.0 if getattr(packet, "timestamp", 0) else None
                    if recorder: recorder.add(now + to_wall, packet.raw, flow[2:])   # before we touch it
                    decision = engine.process(payload, inbound, flow, now)
                    if recorder and decision.mode and getattr(packet, "timestamp", 0):
                        timed = (now, inbound, len(payload))
                    if engine.sessions.match_type != match_type:
                        match_type = engine.sessions.match_type
                        if dash: dash.set_match_type(match_type)
                    win = engine.rate.window(now)
                    sq = _seqof(payload) if (dash or trace) else None
                    if repair:          # flush any gaps that have waited past the deadline
                        for flow_k, buf in buffers.items():
                            flushed = buf.expire(now)
                            if (dash or trace) and flushed:
                                _emit("↻", 0, "reorder gap past deadline", "release seq " + _seqlist(flushed))
                            _deliver(flow_k, flushed, now)
                    if smooth:           # release any packets whose paced slot has arrived
                        for flow_k, sb in smoothers.items():
                            due = sb.due(now)
                            if (dash or trace) and due:
                                _emit("↻", 0, "playout slot arrived", "release seq " + _seqlist(due))
                            for q in due:
                                divert.send(q)
                    status_window = win
                    if status_window is not None and status_window != last_status_window:
                        last_status_window = status_window
                        received, clean = engine.rate.current
                        # Flag the moment the opponent ramps up: inbound collapses well below the
                        # 54/s cadence while still flowing (0 = an ordinary pause, not a spike).
                        # Announce once on entry; clear when the rate recovers.
                        if 0 < received < SPIKE_FLOOR and not in_spike:
                            in_spike = True
                            _alert(f"manipulation spike: inbound dropped to {received}/s "
                                   f"(expected {GAME_RATE}) — opponent ramping up")
                        elif in_spike and received >= GAME_RATE - 4:
                            in_spike = False
                        outbound = engine.outbound_packets_per_second(now, completed=True)
                        # tx reports what actually left the wire: attempts in the
                        # completed window minus what the limiter dropped in it.
                        sent = max(0, outbound - outbound_dropped.get(status_window - 1, 0))
                        lim = "ON" if getattr(args, "limit_outbound", False) else "OFF"
                        if dash:
                            # The dashboard shows the rate on the completed clock row and the totals
                            # footer, live — no scrolling status line or heartbeat.
                            if engine.rate.has_completed:
                                dash.set_rate(status_window - 1, received)
                                dash.set_tx_rate(status_window - 1, sent)
                            dash.set_totals(totals())
                        elif repair:
                            rep = sum(b.repaired for b in buffers.values())
                            lost = sum(b.lost for b in buffers.values())
                            worst = max((b.max_hold_ms for b in buffers.values()), default=0.0)
                            logging.info(
                                "%s lim=%s | rx %d/%d cln %d/%d | tx %d/%d | chk %d seq %d skip %d dly %.0fms",
                                match_type or "--", lim, received, GAME_RATE, clean, GAME_RATE, sent, GAME_RATE,
                                processed, rep, lost, worst,
                                extra={"status": True},
                            )
                        else:
                            logging.info(
                                "%s%s lim=%s | rx %d/%d cln %d/%d | tx %d/%d | chk %d blk %d psd %d rl %d",
                                "[MON] " if args.monitor_only else "",
                                match_type or "--",
                                lim,
                                received,
                                GAME_RATE,
                                clean,
                                GAME_RATE,
                                sent,
                                GAME_RATE,
                                processed,
                                blocked,
                                allowed,
                                rate_limited,
                                extra={"status": True},
                            )
                        # A scrolling heartbeat so the log file (where the in-place
                        # status line does not persist) shows processing is ongoing.
                        if not dash and last_summary_window is None:
                            last_summary_window = status_window
                        elif not dash and status_window - last_summary_window >= SUMMARY_EVERY:
                            last_summary_window = status_window
                            logging.info("inspecting — %s", totals())
                    if decision.mode and not inbound:
                        back = (flow[1], flow[0], flow[3], flow[2])
                        if back in clusters: clusters[back].sent += 1
                    if decision.rate_limited:
                        budget = engine.outbound_budget()
                        window = engine.rate.window(now)
                        if args.monitor_only:
                            allowed += 1
                            if not trace and window != last_rate_limit_log_window:
                                last_rate_limit_log_window = window
                                logging.debug("limiter: outbound at budget %d/s (monitor-only, nothing dropped)", budget)
                            if dash: dash.record_tx(window, "clean", seq=sq)
                            _emit(sq, len(payload), f"limiter @{budget}/s (monitor)", "sent (not trimmed)")
                            divert.send(packet)
                        else:
                            rate_limited += 1
                            outbound_dropped[window] = outbound_dropped.get(window, 0) + 1
                            outbound_dropped = {w: c for w, c in outbound_dropped.items() if w >= window - 1}
                            if dash: dash.record_tx(window, "suppressed", seq=sq)
                            if not trace and window != last_rate_limit_log_window:
                                last_rate_limit_log_window = window
                                logging.debug("limiter: outbound trimmed to budget %d/s out of %d/s",
                                              budget, engine.outbound_packets_per_second(now))
                            _emit(sq, len(payload), f"limiter @{budget}/s", "DROPPED (limiter)")
                        continue
                    if decision.mode is None:
                        # Non-game UDP (the capture filter is broad so match detection can watch for
                        # the handshake). It's just passed through untouched and never traced — it would
                        # otherwise flood the view with packets that have nothing to do with the game.
                        divert.send(packet)
                        continue
                    if inbound:          # chk counts inbound game packets inspected, not outbound
                        processed += 1
                        jm = jitter.get(flow) or jitter.setdefault(flow, JitterMonitor())
                        stalled = jm.observe(now)   # detection only — counts micro-stalls SLIP/HOLD miss
                        if decision.result is not None:
                            cl = clusters.get(flow) or clusters.setdefault(flow, StallCluster())
                            _cluster(flow, cl, cl.received(now, decision.result.sequence, stalled), decision.mode)
                        prev_arrival = last_arrival.get(flow)
                        delta_ms = None if prev_arrival is None else (now - prev_arrival) * 1000.0
                        last_arrival[flow] = now
                    if inbound and decision.result is not None and decision.result.types:
                        # Count what's being manipulated, by type, whether we then block, repair or
                        # pass it. This is the "what got manipulated" view, shown live once per type.
                        label = _block_label(getattr(decision.result, "anomaly_type", None))
                        detected[label] += 1
                        if label not in seen_types:
                            seen_types.add(label)
                            if dash:
                                dash.alert(f"detecting inbound {label} anomalies")
                            else:
                                logging.info("detecting inbound %s anomalies", label)
                        # The cheat fingerprint: a client-server packet one sequence behind the
                        # last, arriving at essentially the same instant (an injected adjacent
                        # swap). Konami's relay forwards these unfixed; left alone they pile up on
                        # the client all game. Count them apart from ordinary late reorders.
                        r = decision.result
                        if (r.mode == "client-server" and "REORDER" in r.types
                                and r.sequence_delta == -1 and r.elapsed_ms < 5.0):
                            thumbprint += 1
                            if not thumbprint_seen:
                                thumbprint_seen = True
                                _alert("client-server reorder-injection detected — known cheat "
                                       "signature (sequence swapped, packets delivered together)")
                    if repair and inbound and decision.result is not None:
                        # Re-sequence instead of dropping: deliver inbound game packets to the
                        # game in order, holding out-of-order ones until the gap fills.
                        buf = buffers.get(flow)
                        if buf is None:
                            buf = buffers[flow] = ReorderBuffer(
                                deadline_s=deadline, copy=_hold_copy,
                                fill=_fill_packet if fill_gaps else None)
                            logging.debug("repair: buffer created for inbound flow, re-sequencing on")
                        useq = decision.result.sequence
                        if dash:                       # record where and when this seq arrived
                            if win != arr_state["win"]:
                                arr_state["win"], arr_state["slot"] = win, 0
                            arr_state["slot"] += 1
                            arr_coord[useq] = (win, arr_state["slot"])
                            arr_time[useq] = now
                            if len(arr_coord) > 400:
                                for s in sorted(arr_coord)[:-300]:
                                    arr_coord.pop(s, None); arr_time.pop(s, None); fate_of.pop(s, None)
                        prev_next = buf.next
                        prev_dup = buf.dup
                        ready = buf.offer(useq, packet, now)
                        _deliver(flow, ready, now)
                        sent_at = time.perf_counter()
                        if dash:
                            # Clock cell = what the buffer did with THIS packet. offer() returns an
                            # empty list for two different reasons: a duplicate it dropped, or a clean
                            # packet it held ahead of a gap. Distinguish them (a held clean packet is
                            # not a "reorder") so the cell matches the packets pane's decision.
                            if ready:
                                fate = _fate(decision)          # delivered now
                            elif buf.dup > prev_dup:
                                fate = "drop"                   # duplicate / too late
                            else:
                                fate = "hold"                   # held, waiting for an earlier seq
                            dash.record(win, _cell(fate), seq=useq)
                            _packet(useq, _decision(decision))
                            # Buffer disposition for THIS packet (⏳ "held" while still waiting).
                            fate_of[useq] = "held" if (fate == "hold" and not ready) else fate
                            # Record deliveries from this offer with their in-tool processing time;
                            # _mark_delivered upgrades any that had been held to "reorder" (corrected).
                            if prev_next is not None and buf.next > prev_next:
                                for s in range(max(prev_next, buf.next - BUFFER_ROWS), buf.next):
                                    _mark_delivered(s, sent_at)
                            elif prev_next is None and buf.next is not None:
                                _mark_delivered(buf.next - 1, sent_at)
                            nxt, rows, note = _buffer_view(buf, deadline * 1000.0, now)
                            dash.set_buffer(nxt, rows, note,
                                            f"repaired {buf.repaired} · lost {buf.lost} · "
                                            f"dup {buf.dup} · filled {buf.filled}",
                                            held=len(buf.held), cap=buf.max_held)
                        # Per-event detail (debug): log every flagged packet — so HOLD/SLIP/BURST,
                        # delivered in order, show up too, not just out-of-order reorders. Clean
                        # in-order packets stay silent to avoid a 54/s flood.
                        if not trace and not dash and decision.result.types:
                            logging.debug("repair %s: seq %d delivered %d held %d — %s",
                                          label, decision.result.sequence, len(ready), len(buf.held),
                                          decision.describe())
                        if dash or trace:
                            mid = _diag(decision)
                            if not ready:
                                right = f"held (reorder gap, {len(buf.held)} waiting)"
                            elif smooth:
                                right = "to playout buffer: seq " + _seqlist(ready)
                            else:
                                right = ("re-sequenced seq " if len(ready) > 1 else "delivered seq ") + _seqlist(ready)
                            _emit(sq, len(payload), mid, right)
                        continue
                    pseq = decision.result.sequence if (inbound and decision.result) else sq
                    if not decision.flagged:
                        if dash:
                            if inbound: dash.record(win, _cell("clean"), seq=pseq); _packet(pseq, "Clean")
                            else: dash.record_tx(win, "clean", seq=sq)
                        _emit(sq, len(payload), "clean", "sent unchanged")
                        divert.send(packet)
                    elif args.monitor_only:
                        allowed += 1
                        if dash:
                            if inbound: dash.record(win, _fate(decision), seq=pseq); _packet(pseq, _decision(decision))
                            else: dash.record_tx(win, _fate(decision), seq=sq)
                        if not trace and not dash:
                            logging.debug(
                                "Detected inbound anomaly (monitor-only, allowed through): %s",
                                decision.describe(),
                            )
                        _emit(sq, len(payload), _diag(decision), "sent (monitor-only, not dropped)")
                        divert.send(packet)
                    elif decision.drop:
                        blocked += 1
                        label = _block_label(getattr(decision.result, "anomaly_type", None))
                        if dash:
                            if inbound: dash.record(win, "drop", seq=pseq); _packet(pseq, _decision(decision))
                            else: dash.record_tx(win, "drop", seq=sq)
                        if not trace and not dash:
                            logging.debug("Blocked inbound %s anomaly: %s", label, decision.describe())
                        _emit(sq, len(payload), _diag(decision), f"DROPPED (blocked {label})")
                    else:
                        allowed += 1
                        if dash:
                            if inbound: dash.record(win, _fate(decision), seq=pseq); _packet(pseq, _decision(decision))
                            else: dash.record_tx(win, _fate(decision), seq=sq)
                        if not trace and not dash:
                            logging.debug("Allowed through (drop-limit reached — not dropping too many in a row): %s", decision.describe())
                        _emit(sq, len(payload), _diag(decision), "sent (drop-limit reached)")
                        divert.send(packet)
                except Exception:
                    logging.exception("Error while processing a packet; letting it through unchanged.")
                    divert.send(packet)
                finally:
                    if timed:
                        recorder.add_timing(timed[0] + to_wall, reached_tool + to_wall,
                                            time.perf_counter() + to_wall, *timed[1:])
    except Exception:
        logging.exception("Packet capture stopped because of an error.")
        raise
    finally:
        if dash:
            dash.stop()                                  # leave the alternate screen
            if _saved_handlers is not None:
                logging.getLogger().handlers = _saved_handlers   # restore console logging
        logging.info("", extra={"status": True})
        if recorder: recorder.close()
        logging.info("Session totals — %s", totals())
