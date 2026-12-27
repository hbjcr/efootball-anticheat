"""Windows WinDivert backend with protocol match-state gating."""
import logging, time
from slip_blocker import SlipClassifier
from match_session import MatchSessionTracker

def run(args, classifier):
    try:
        import pydivert
    except ImportError as e:
        raise SystemExit("Requires pydivert. Install with pip install pydivert") from e

    sigs = "(udp.Payload[0] == 0 and udp.Payload[1] == 0) or (udp.Payload[0] == 241 and udp.Payload[1] == 136) or (udp.Payload[0] == 230 and udp.Payload[1] == 96) or (udp.Payload[0] == 240 and udp.Payload[1] == 136) or (udp.Payload[0] == 8 and udp.Payload[1] == 11) or (udp.Payload[0] == 9 and udp.Payload[1] == 11)"
    expression = args.filter or f"udp and udp.PayloadLength >= 2 and ({sigs})"
    streams, sessions = {}, MatchSessionTracker()
    logging.info("WinDivert filter: %s; blocking anomaly types=%s; monitor-only=%s", expression, sorted(args.block_types), args.monitor_only)
    with pydivert.WinDivert(expression) as divert:
        for packet in divert:
            try:
                if packet.udp is None:
                    divert.send(packet); continue
                payload = bytes(packet.payload)
                flow = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                mode = sessions.observe(payload, bool(packet.is_inbound), flow, time.monotonic())
                for expired in sessions.expire():
                    streams.pop(expired, None)
                if mode is None:
                    divert.send(packet); continue
                stream = streams.setdefault(flow, SlipClassifier())
                result = stream.inspect(payload, time.monotonic()) if mode == "p2p" else stream.inspect_client_server(payload, time.monotonic())
                if result and result.slip and result.anomaly_type in args.block_types:
                    msg = "%s %s seq=%d seq_delta=%+d timing_delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (mode, result.anomaly_type, result.sequence, result.sequence_delta, result.jump_ms, result.elapsed_ms, result.expected_ms)
                    if args.monitor_only:
                        logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", msg); divert.send(packet)
                    else:
                        logging.warning("BLOCKED %s PACKET: %s", msg)
                    continue
                divert.send(packet)
            except Exception:
                logging.exception("Packet processing error; reinjecting"); divert.send(packet)
