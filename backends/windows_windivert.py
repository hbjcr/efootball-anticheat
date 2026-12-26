"""Windows WinDivert backend."""
import logging, time
from slip_blocker import SlipClassifier

def run(args, classifier):
    try:
        import pydivert
    except ImportError as e:
        raise SystemExit("Requires pydivert. Install with pip install pydivert") from e

    expression = args.filter or "inbound and udp and udp.PayloadLength >= 6 and udp.Payload[0] == 0 and udp.Payload[1] == 0"
    streams = {}
    matched_payloads = 0
    logging.info("WinDivert filter (inbound UDP with SLIP-like 00 00 payload prefix): %s", expression)
    with pydivert.WinDivert(expression) as divert:
        for packet in divert:
            try:
                if not packet.is_inbound or packet.udp is None:
                    divert.send(packet)
                    continue
                payload = bytes(packet.payload)
                if len(payload) < 6 or payload[:2] != b"\x00\x00":
                    divert.send(packet)
                    continue
                if matched_payloads == 0:
                    logging.info("First SLIP-format UDP payload observed; classifier is active.")
                matched_payloads += 1
                key = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                stream = streams.setdefault(key, SlipClassifier())
                result = stream.inspect(payload, time.monotonic())
                if result and result.slip:
                    if args.monitor_only:
                        logging.warning("SLIP DETECTED (MONITOR ONLY; packet allowed) seq=%d delta=%+.1fms elapsed=%.1fms expected=%.1fms",
                            result.sequence, result.jump_ms, result.elapsed_ms, result.expected_ms)
                    else:
                        logging.warning("BLOCKED PACKET: SLIP candidate seq=%d delta=%+.1fms elapsed=%.1fms expected=%.1fms",
                            result.sequence, result.jump_ms, result.elapsed_ms, result.expected_ms)
                    if args.monitor_only:
                        divert.send(packet)
                    # Default action: drop; do not reinject.
                    continue
                divert.send(packet)
            except Exception:
                logging.exception("Packet processing error; reinjecting")
                divert.send(packet)
