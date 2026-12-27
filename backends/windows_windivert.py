"""Windows WinDivert backend; capture UDP first, then match eFootball signatures in user space."""
import ctypes
import logging
import time
from engine import GAME_RATE, Engine

DEFAULT_FILTER = "udp"
PRIORITY = 30000
STATUS_S = 1  # seconds between updates of the status line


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
    engine = Engine(args.block_types, args.max_drop_run)
    arrival = _arrival_clock()
    captured = processed = blocked = allowed = 0
    last_status = None

    def totals():
        return (
            f"UDP packets={captured}, "
            f"game packets checked={processed}, "
            f"anomalies blocked={blocked}"
        )

    logging.info("Starting WinDivert capture. Filter=%r priority=%d", expression, PRIORITY)
    logging.info(
        "Protocol signatures will be matched in Python; anomaly blocking=%s; monitor-only=%s",
        sorted(args.block_types),
        args.monitor_only,
    )
    try:
        with pydivert.WinDivert(expression, priority=PRIORITY) as divert:
            logging.info("WinDivert handle opened; waiting for UDP packets.")
            for packet in divert:
                captured += 1
                try:
                    if packet.udp is None:
                        divert.send(packet)
                        continue
                    payload = bytes(packet.payload)
                    flow = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                    inbound = bool(packet.is_inbound)
                    now = arrival(packet)
                    if last_status is None:
                        last_status = now
                    elif now - last_status >= STATUS_S:
                        last_status = now
                        received, clean = engine.rate.current
                        logging.info(
                            "Running%s: game packets/s received %d/%d clean %d/%d | %s",
                            " (MONITOR ONLY, NOT BLOCKING)" if args.monitor_only else "",
                            received,
                            GAME_RATE,
                            clean,
                            GAME_RATE,
                            totals(),
                            extra={"status": True},
                        )
                    decision = engine.process(payload, inbound, flow, now)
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
