"""Windows WinDivert backend; capture UDP first, then match eFootball signatures in user space."""
import logging, time
from engine import GAME_RATE, Engine

# Payload-index expressions in WinDivert filters can be brittle across driver/
# package versions. Capture UDP broadly and perform protocol matching against
# packet.payload in Python instead. Both directions are required: client-server
# activation needs the OUTBOUND E660 pairing request before the inbound F088.
DEFAULT_FILTER = "udp"

# WINDIVERT_PRIORITY_HIGHEST: see packets before any other WinDivert program.
# Order is undefined if another program also uses this value.
PRIORITY = 30000
STATUS_S = 1  # seconds between updates of the status line

def _arrival_clock():
    """Return a function giving a packet's arrival time in seconds.

    The driver stamps packets with QueryPerformanceCounter on arrival. Reading a clock
    here instead would add Python's own delays, and time.monotonic() can be as coarse as
    ~15.6 ms on older Windows Pythons. Falls back to perf_counter without a timestamp.
    """
    try:
        import ctypes
        freq = ctypes.c_int64()
        ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(freq))
        ticks = freq.value
    except (ImportError, AttributeError, OSError):
        ticks = 0
    def arrival(packet):
        stamp = getattr(packet, "timestamp", 0)
        return stamp / ticks if ticks and stamp else time.perf_counter()
    return arrival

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
        return f"UDP packets={captured}, game packets checked={processed}, anomalies blocked={blocked}, anomalies allowed={allowed}"
    logging.info("Starting WinDivert capture. Filter=%r priority=%d", expression, PRIORITY)
    logging.info("Protocol signatures will be matched in Python; anomaly blocking=%s; monitor-only=%s",
                 sorted(args.block_types), args.monitor_only)
    try:
        with pydivert.WinDivert(expression, priority=PRIORITY) as divert:
            logging.info("WinDivert handle opened; waiting for UDP packets.")
            for packet in divert:
                captured += 1
                try:
                    if packet.udp is None:
                        divert.send(packet); continue
                    payload = bytes(packet.payload)
                    flow = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                    inbound = bool(packet.is_inbound)
                    now = arrival(packet)
                    if last_status is None: last_status = now
                    elif now - last_status >= STATUS_S:
                        last_status = now
                        received, clean = engine.rate.current
                        logging.info("Running%s: game packets/s received %d/%d clean %d/%d outbound %d/s | %s", " (MONITOR ONLY, NOT BLOCKING)" if args.monitor_only else "",
                                     received, GAME_RATE, clean, GAME_RATE, engine.outbound_packets_per_second(now), totals(), extra={"status": True})
                        logging.info("Outbound game packets/s: %d", engine.outbound_packets_per_second(now))
                    decision = engine.process(payload, inbound, flow, now)
                    if decision.rate_limited and not args.monitor_only:
                        blocked += 1
                        logging.warning("BLOCKED OUTBOUND RATE-LIMIT PACKET: clean inbound budget=%d PPS", engine.rate.current[1])
                        continue
                    if decision.rate_limited and args.monitor_only:
                        allowed += 1
                        divert.send(packet); continue
                    if decision.mode is None:
                        divert.send(packet); continue
                    processed += 1
                    if not decision.flagged:
                        divert.send(packet)
                    elif args.monitor_only:
                        allowed += 1
                        logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", decision.describe()); divert.send(packet)
                    elif decision.drop:
                        blocked += 1
                        logging.warning("BLOCKED %s PACKET: %s", decision.result.anomaly_type, decision.describe())
                    else:
                        allowed += 1
                        logging.warning("ALLOWED (DROP LIMIT): %s", decision.describe()); divert.send(packet)
                except Exception:
                    logging.exception("Packet processing error; reinjecting"); divert.send(packet)
    except Exception:
        logging.exception("WinDivert capture stopped due to error")
        raise
    finally:
        logging.info("", extra={"status": True})
        logging.info("Totals: %s", totals())
