"""Windows WinDivert backend; only eFootball protocol payloads reach detection."""
import logging, time
from slip_blocker import SlipClassifier

def run(args, classifier):
    try:
        import pydivert
    except ImportError as e:
        raise SystemExit("Requires pydivert. Install with pip install pydivert") from e

    signature_filter = "(udp.Payload[0] == 0 and udp.Payload[1] == 0) or (udp.Payload[0] == 241 and udp.Payload[1] == 136)"
    expression = args.filter or f"inbound and udp and udp.PayloadLength >= 11 and ({signature_filter})"
    streams = {}
    matched_payloads = 0
    logging.info("WinDivert eFootball protocol filter (P2P 0000 / client-server F188): %s", expression)
    with pydivert.WinDivert(expression) as divert:
        for packet in divert:
            try:
                if not packet.is_inbound or packet.udp is None:
                    divert.send(packet)
                    continue
                payload = bytes(packet.payload)
                key = (packet.src_addr, packet.dst_addr, packet.src_port, packet.dst_port)
                if payload[:2] == b"\\x00\\x00":
                    mode = "p2p"
                    result = classifier.inspect(payload, time.monotonic()) if key not in streams else streams[key].inspect(payload, time.monotonic())
                elif payload[:2] == b"\\xf1\\x88":
                    mode = "client-server"
                    stream = streams.setdefault(key, SlipClassifier())
                    result = stream.inspect_client_server(payload, time.monotonic())
                else:
                    divert.send(packet)
                    continue
                if mode == "p2p":
                    streams.setdefault(key, classifier if key not in streams else streams[key])
                if matched_payloads == 0:
                    logging.info("First eFootball game-data packet observed; %s classifier active.", mode)
                matched_payloads += 1
                if result and result.slip:
                    msg = "%s SLIP candidate seq=%d delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (mode, result.sequence, result.jump_ms, result.elapsed_ms, result.expected_ms)
                    if args.monitor_only:
                        logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", msg)
                        divert.send(packet)
                    else:
                        logging.warning("BLOCKED PACKET: %s", msg)
                    continue
                divert.send(packet)
            except Exception:
                logging.exception("Packet processing error; reinjecting")
                divert.send(packet)
