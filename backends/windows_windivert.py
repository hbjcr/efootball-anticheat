"""Windows WinDivert backend; capture UDP first, then match eFootball signatures in user space."""
import ctypes
import logging
import time
from engine import GAME_RATE, Engine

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
    try:
        import pydivert
    except ImportError as e:
        raise SystemExit("Requires pydivert. Install with pip install pydivert") from e

    expression = args.filter or DEFAULT_FILTER
    engine = Engine(args.block_types, args.max_drop_run, getattr(args, "limit_outbound", False))
    arrival = _arrival_clock()
    processed = blocked = allowed = rate_limited = 0
    last_status_window = None
    last_rate_limit_log_window = None
    outbound_dropped = {}   # window -> outbound game packets the limiter actually dropped

    def totals():
        return (
            f"game packets checked={processed}, "
            f"anomalies blocked={blocked}, "
            f"flagged but passed={allowed}, "
            f"outbound rate-limited={rate_limited}"
        )

    logging.info("Starting WinDivert capture. Filter=%r priority=%d", expression, PRIORITY)
    logging.info(
        "Protocol signatures will be matched in Python; anomaly blocking=%s; outbound limit=%s; monitor-only=%s",
        sorted(args.block_types),
        "ENABLED" if getattr(args, "limit_outbound", False) else "DISABLED",
        args.monitor_only,
    )
    try:
        with pydivert.WinDivert(expression, priority=PRIORITY) as divert:
            logging.info("WinDivert handle opened; waiting for UDP packets.")
            for packet in divert:
                try:
                    if packet.udp is None:
                        divert.send(packet)
                        continue
                    payload = bytes(packet.payload)
                    flow = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                    inbound = bool(packet.is_inbound)
                    now = arrival(packet)
                    decision = engine.process(payload, inbound, flow, now)
                    status_window = engine.rate.window(now)
                    if status_window is not None and status_window != last_status_window:
                        last_status_window = status_window
                        received, clean = engine.rate.current
                        outbound = engine.outbound_packets_per_second(now, completed=True)
                        # tx reports what actually left the wire: attempts in the
                        # completed window minus what the limiter dropped in it.
                        sent = max(0, outbound - outbound_dropped.get(status_window - 1, 0))
                        logging.info(
                            "%slim=%s | rx %d/%d cln %d/%d | tx %d/%d | chk %d blk %d psd %d rl %d",
                            "[MON] " if args.monitor_only else "",
                            "ON" if getattr(args, "limit_outbound", False) else "OFF",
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
                    if decision.rate_limited:
                        outbound = engine.outbound_packets_per_second(now)
                        budget = engine.outbound_budget()
                        window = engine.rate.window(now)
                        if args.monitor_only:
                            allowed += 1
                            if window != last_rate_limit_log_window:
                                last_rate_limit_log_window = window
                                logging.warning(
                                    "RATE LIMIT (MONITOR ONLY; packets allowed): outbound=%d budget=%d",
                                    outbound,
                                    budget,
                                )
                            divert.send(packet)
                        else:
                            rate_limited += 1
                            outbound_dropped[window] = outbound_dropped.get(window, 0) + 1
                            outbound_dropped = {w: c for w, c in outbound_dropped.items() if w >= window - 1}
                            if window != last_rate_limit_log_window:
                                last_rate_limit_log_window = window
                                logging.warning(
                                    "BLOCKED OUTBOUND RATE-LIMIT PACKETS: outbound=%d budget=%d",
                                    outbound,
                                    budget,
                                )
                        continue
                    if decision.mode is None:
                        divert.send(packet)
                        continue
                    processed += 1
                    if not decision.flagged:
                        divert.send(packet)
                    elif args.monitor_only:
                        allowed += 1
                        logging.warning(
                            "DETECTED (MONITOR ONLY; packet allowed): %s",
                            decision.describe(),
                        )
                        divert.send(packet)
                    elif decision.drop:
                        blocked += 1
                        label = _block_label(getattr(decision.result, "anomaly_type", None))
                        logging.warning("BLOCKED %s PACKET: %s", label, decision.describe())
                    else:
                        allowed += 1
                        logging.warning("ALLOWED (DROP LIMIT): %s", decision.describe())
                        divert.send(packet)
                except Exception:
                    logging.exception("Packet processing error; reinjecting")
                    divert.send(packet)
    except Exception:
        logging.exception("WinDivert capture stopped due to error")
        raise
    finally:
        logging.info("", extra={"status": True})
        logging.info("Totals: %s", totals())
