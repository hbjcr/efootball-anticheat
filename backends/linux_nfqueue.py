"""Linux NFQUEUE backend. Firewall rules must be scoped and installed separately."""
import logging, time

def run(args, classifier):
    try: from netfilterqueue import NetfilterQueue
    except ImportError as e: raise SystemExit('Requires python-netfilterqueue and kernel NFQUEUE support; ASUSwrt compatibility must be checked.') from e
    try: from scapy.all import IP, IPv6, UDP
    except ImportError as e: raise SystemExit('Requires Scapy: pip install scapy') from e
    q = NetfilterQueue()
    def handle(packet):
        try:
            raw = packet.get_payload()
            ip = IP(raw) if raw and raw[0] >> 4 == 4 else IPv6(raw)
            udp = ip.getlayer(UDP)
            if udp is None: packet.accept(); return
            result = classifier.inspect(bytes(udp.payload), time.monotonic())
            if result and result.slip:
                logging.warning('SLIP seq=%d delta=%+.1fms elapsed=%.1fms expected=%.1fms action=%s', result.sequence,result.jump_ms,result.elapsed_ms,result.expected_ms,'ALLOW' if args.monitor_only else 'DROP')
                packet.accept() if args.monitor_only else packet.drop()
            else: packet.accept()
        except Exception:
            logging.exception('Packet processing error; accepting packet')
            packet.accept()
    logging.info('Binding NFQUEUE %d; monitor-only=%s', args.queue_num,args.monitor_only)
    q.bind(args.queue_num,handle)
    try: q.run()
    finally: q.unbind()
