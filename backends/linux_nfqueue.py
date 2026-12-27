"""Linux NFQUEUE backend with protocol match-state gating."""
import logging, time, ipaddress
from engine import Engine

def _is_local(addr):
    try:
        ip = ipaddress.ip_address(addr)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False

def run(args, classifier):
    try:
        from netfilterqueue import NetfilterQueue
    except ImportError as e:
        raise SystemExit("Requires python-netfilterqueue and kernel NFQUEUE support; ASUSWRT compatibility must be checked.") from e
    try:
        from scapy.all import IP, IPv6, UDP
    except ImportError as e:
        raise SystemExit("Requires Scapy: pip install scapy") from e

    engine = Engine(args.block_types, args.max_drop_run)
    q = NetfilterQueue()
    def handle(packet):
        try:
            raw = packet.get_payload()
            ip = IP(raw) if raw and raw[0] >> 4 == 4 else IPv6(raw)
            udp = ip.getlayer(UDP)
            if udp is None:
                packet.accept(); return
            payload = bytes(udp.payload)
            flow = (ip.src, ip.dst, int(udp.sport), int(udp.dport))
            inbound = not _is_local(ip.src)
            decision = engine.process(payload, inbound, flow, time.monotonic())
            if decision.rate_limited and not args.monitor_only:
                logging.warning("BLOCKED OUTBOUND RATE-LIMIT PACKET: clean inbound budget=%d PPS", engine.rate.current[1]); packet.drop(); return
            if decision.rate_limited and args.monitor_only:
                packet.accept(); return
            if not decision.flagged:
                packet.accept()
            elif args.monitor_only:
                logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", decision.describe()); packet.accept()
            elif decision.drop:
                logging.warning("BLOCKED %s PACKET: %s", decision.result.anomaly_type, decision.describe()); packet.drop()
            else:
                logging.warning("ALLOWED (DROP LIMIT): %s", decision.describe()); packet.accept()
        except Exception:
            logging.exception("Packet processing error; accepting packet"); packet.accept()

    logging.info("NFQUEUE %d; lifecycle gating enabled; blocking anomaly types=%s; monitor-only=%s", args.queue_num, sorted(args.block_types), args.monitor_only)
    q.bind(args.queue_num, handle)
    try: q.run()
    finally: q.unbind()
