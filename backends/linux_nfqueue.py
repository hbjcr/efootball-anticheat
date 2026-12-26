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

    # Each UDP 5-tuple gets independent sequence/timing state.
    streams = {}
    q = NetfilterQueue()
    def handle(packet):
        try:
            raw = packet.get_payload()
            ip = IP(raw) if raw and raw[0] >> 4 == 4 else IPv6(raw)
            udp = ip.getlayer(UDP)
            if udp is None:
                packet.accept()
                return
            payload = bytes(udp.payload)
            if len(payload) < 6 or payload[:2] != b"\x00\x00":
                packet.accept()
                return
            nonlocal matched_payloads\n            if matched_payloads == 0:\n                logging.info("First SLIP-format UDP payload observed; classifier is active.")\n            matched_payloads += 1\n            key = (ip.src, ip.dst, int(udp.sport), int(udp.dport))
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
                    packet.accept()
                else:
                    packet.drop()
            else:
                packet.accept()
        except Exception:
            logging.exception("Packet processing error; accepting packet")
            packet.accept()

    logging.info("Binding NFQUEUE %d; monitor-only=%s", args.queue_num, args.monitor_only)
    q.bind(args.queue_num, handle)
    try:
        q.run()
    finally:
        q.unbind()
