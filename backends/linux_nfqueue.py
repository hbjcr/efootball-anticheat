"""Linux NFQUEUE backend with protocol match-state gating."""
import logging, time, ipaddress
from anticheat import SlipClassifier
from match_session import MatchSessionTracker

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

    streams, sessions = {}, MatchSessionTracker()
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
            mode = sessions.observe(payload, inbound, flow, time.monotonic())
            for expired in sessions.expire():
                streams.pop(expired, None)
            if mode is None:
                packet.accept(); return
            stream = streams.setdefault(flow, SlipClassifier())
            result = stream.inspect(payload, time.monotonic()) if mode == "p2p" else stream.inspect_client_server(payload, time.monotonic())
            if result and result.slip and result.types & args.block_types:
                msg = "%s %s seq=%d seq_delta=%+d timing_delta=%+.1fms elapsed=%.1fms expected=%.1fms" % (mode, "+".join([result.anomaly_type] + sorted(result.types - {result.anomaly_type})), result.sequence, result.sequence_delta, result.jump_ms, result.elapsed_ms, result.expected_ms)
                if args.monitor_only:
                    logging.warning("DETECTED (MONITOR ONLY; packet allowed): %s", msg); packet.accept()
                elif stream.should_drop(result, args.block_types, args.max_drop_run):
                    logging.warning("BLOCKED %s PACKET: %s", result.anomaly_type, msg); packet.drop()
                else: packet.accept()
            else:
                stream.should_drop(result, args.block_types)
                packet.accept()
        except Exception:
            logging.exception("Packet processing error; accepting packet"); packet.accept()

    logging.info("NFQUEUE %d; lifecycle gating enabled; blocking anomaly types=%s; monitor-only=%s", args.queue_num, sorted(args.block_types), args.monitor_only)
    q.bind(args.queue_num, handle)
    try: q.run()
    finally: q.unbind()
