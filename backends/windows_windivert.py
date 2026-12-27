"""Windows WinDivert backend; capture UDP first, then match eFootball signatures in user space."""
import logging, time
from anticheat import SlipClassifier
from match_session import MatchSessionTracker

# Payload-index expressions in WinDivert filters can be brittle across driver/
# package versions. Capture UDP broadly and perform protocol matching against
# packet.payload in Python instead. Both directions are required: client-server
# activation needs the OUTBOUND E660 pairing request before the inbound F088.
DEFAULT_FILTER = "udp"

# WINDIVERT_PRIORITY_HIGHEST: see packets before any other WinDivert program.
# Order is undefined if another program also uses this value.
PRIORITY = 30000
STATUS_S = 15  # seconds between "Running" lines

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
    streams, sessions = {}, MatchSessionTracker()
    arrival = _arrival_clock()
    captured = processed = blocked = allowed = 0
    last_status = None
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
                        logging.info("Running%s: UDP packets=%d, match packets checked=%d, anomalies blocked=%d, anomalies allowed=%d",
                                     " (MONITOR ONLY, NOT BLOCKING)" if args.monitor_only else "", captured, processed, blocked, allowed)
                    mode = sessions.observe(payload, inbound, flow, now)
                    if mode is not None:
                        logging.debug("eFootball session data recognized: mode=%s flow=%s:%s -> %s:%s",
                                      mode, packet.src_addr, packet.src_port, packet.dst_addr, packet.dst_port)
                    elif inbound and payload[:2] in (b"\x00\x00", b"\xf1\x88", b"\xf0\x88", b"\xe6\x60", b"\x08\x0b", b"\x09\x0b"):
                        logging.debug("eFootball protocol signature seen: %s payload_len=%d flow=%s",
                                      payload[:2].hex(), len(payload), flow)
                    for expired in sessions.expire(now):
                        streams.pop(expired, None)
                    if mode is None:
                        divert.send(packet); continue
                    stream = streams.setdefault(flow, SlipClassifier())
                    result = stream.inspect(payload, now) if mode == "p2p" else stream.inspect_client_server(payload, now)
                    processed += 1
                    if result and result.slip and result.types & args.block_types:
                        msg = "%s %s seq=%d seq_delta=%+d timing_delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (mode, "+".join([result.anomaly_type] + sorted(result.types - {result.anomaly_type})), result.sequence, result.sequence_delta, result.jump_ms, result.elapsed_ms, result.expected_ms)
                        if args.monitor_only:
                            allowed += 1
                            logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", msg); divert.send(packet)
                        elif stream.should_drop(result, args.block_types, args.max_drop_run):
                            blocked += 1
                            logging.warning("BLOCKED %s PACKET: %s", result.anomaly_type, msg)
                        else:
                            allowed += 1
                            logging.warning("ALLOWED (DROP LIMIT): %s", msg); divert.send(packet)
                        continue
                    stream.should_drop(result, args.block_types)
                    divert.send(packet)
                except Exception:
                    logging.exception("Packet processing error; reinjecting"); divert.send(packet)
    except Exception:
        logging.exception("WinDivert capture stopped due to error")
        raise
