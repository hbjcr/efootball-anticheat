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

    engine = Engine(args.block_types, args.max_drop_run, getattr(args, "limit_outbound", False))
    q = NetfilterQueue()
    last_rate_limit_log_window = None

    def handle(packet):
        nonlocal last_rate_limit_log_window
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
            if decision.rate_limited:
                outbound = engine.outbound_packets_per_second(time.monotonic())
                budget = engine.outbound_budget()
                window = engine.rate.window(time.monotonic())
                if args.monitor_only:
                    if window != last_rate_limit_log_window:
                        last_rate_limit_log_window = window
                        logging.warning(
                            "RATE LIMIT (MONITOR ONLY; packets allowed): outbound=%d budget=%d",
                            outbound,
                            budget,
                        )
                    packet.accept()
                else:
                    if window != last_rate_limit_log_window:
                        last_rate_limit_log_window = window
                        logging.warning(
                            "BLOCKED OUTBOUND RATE-LIMIT PACKETS: outbound=%d budget=%d",
                            outbound,
                            budget,
                        )
                    packet.drop()
                return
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

    logging.info(
        "NFQUEUE %d; lifecycle gating enabled; blocking anomaly types=%s; outbound limit=%s; monitor-only=%s",
        args.queue_num,
        sorted(args.block_types),
        "ENABLED" if getattr(args, "limit_outbound", False) else "DISABLED",
        args.monitor_only,
    )
    q.bind(args.queue_num, handle)
    try: q.run()
    finally: q.unbind()
