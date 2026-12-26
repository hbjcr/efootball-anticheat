"""Linux NFQUEUE backend. Firewall rules must be scoped and installed separately."""
import logging, time
from slip_blocker import SlipClassifier

def run(args, classifier):
    try:
        from netfilterqueue import NetfilterQueue
    except ImportError as e:
        raise SystemExit("Requires python-netfilterqueue and kernel NFQUEUE support; ASUSwrt compatibility must be checked.") from e
    try:
        from scapy.all import IP, IPv6, UDP
    except ImportError as e:
        raise SystemExit("Requires Scapy: pip install scapy") from e

    streams = {}
    q = NetfilterQueue()
    matched_payloads = 0
    def handle(packet):
        nonlocal matched_payloads
        try:
            raw = packet.get_payload()
            ip = IP(raw) if raw and raw[0] >> 4 == 4 else IPv6(raw)
            udp = ip.getlayer(UDP)
            if udp is None:
                packet.accept()
                return
            payload = bytes(udp.payload)
            key = (ip.src, ip.dst, int(udp.sport), int(udp.dport))
            if payload[:2] == b"\\x00\\x00":
                mode = "p2p"
                stream = streams.setdefault(key, SlipClassifier())
                result = stream.inspect(payload, time.monotonic())
            elif payload[:2] == b"\\xf1\\x88":
                mode = "client-server"
                stream = streams.setdefault(key, SlipClassifier())
                result = stream.inspect_client_server(payload, time.monotonic())
            else:
                packet.accept()
                return
            if matched_payloads == 0:
                logging.info("First eFootball game-data packet observed; %s classifier active.", mode)
            matched_payloads += 1
            if result and result.slip:
                msg = "%s SLIP candidate seq=%d delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (mode, result.sequence, result.jump_ms, result.elapsed_ms, result.expected_ms)
                if args.monitor_only:
                    logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", msg)
                    packet.accept()
                else:
                    logging.warning("BLOCKED PACKET: %s", msg)
                    packet.drop()
            else:
                packet.accept()
        except Exception:
            logging.exception("Packet processing error; accepting packet")
            packet.accept()

    logging.info("Binding NFQUEUE %d; monitor-only=%s (recognizes P2P 0000 and client-server F188)", args.queue_num, args.monitor_only)
    q.bind(args.queue_num, handle)
    try:
        q.run()
    finally:
        q.unbind()
