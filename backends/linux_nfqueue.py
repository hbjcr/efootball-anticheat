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
    from anticheat import __version__
    if getattr(args, "repair_reorder", False):
        # NFQUEUE requires a synchronous verdict per packet, so it can't hold and re-sequence
        # the way WinDivert can. Reorder repair is Windows-only for now.
        logging.warning("--repair is not supported on the Linux NFQUEUE backend yet; continuing without it (reordered packets are dropped as usual).")
        args.repair_reorder = False
    if getattr(args, "fill_gaps", False):
        logging.warning("--fill-gaps needs --repair, which the Linux NFQUEUE backend does not support yet; continuing without it.")
        args.fill_gaps = False
    if getattr(args, "smooth", False):
        logging.warning("--smooth needs --repair, which the Linux NFQUEUE backend does not support yet; continuing without it.")
        args.smooth = False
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

    recorder = None
    if getattr(args, "record", None):
        from recorder import Recorder
        recorder = Recorder(args.record)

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
            if recorder: recorder.add(time.time(), raw, flow[2:])
            decision = engine.process(payload, inbound, flow, time.monotonic())
            if decision.rate_limited:
                budget = engine.outbound_budget()
                window = engine.rate.window(time.monotonic())
                if args.monitor_only:
                    if window != last_rate_limit_log_window:
                        last_rate_limit_log_window = window
                        logging.warning(
                            "Outbound limiter (monitor-only, nothing dropped): this second your send rate reached the inbound budget of %d packets/s, where it would begin trimming.",
                            budget,
                        )
                    packet.accept()
                else:
                    if window != last_rate_limit_log_window:
                        last_rate_limit_log_window = window
                        logging.warning(
                            "Outbound limiter active: this second your send rate hit the inbound budget of %d packets/s, so extra outbound packets are being dropped.",
                            budget,
                        )
                    packet.drop()
                return
            if not decision.flagged:
                packet.accept()
            elif args.monitor_only:
                logging.warning("Detected inbound anomaly (monitor-only, allowed through): %s", decision.describe()); packet.accept()
            elif decision.drop:
                logging.warning("Blocked inbound %s anomaly: %s", decision.result.anomaly_type, decision.describe()); packet.drop()
            else:
                logging.warning("Allowed through (drop-limit reached — not dropping too many in a row): %s", decision.describe()); packet.accept()
        except Exception:
            logging.exception("Error while processing a packet; letting it through unchanged."); packet.accept()

    blocking = "all types" if len(args.block_types) >= 7 else ", ".join(sorted(args.block_types))
    extras = ""
    if getattr(args, "limit_outbound", False): extras += " · limiter on"
    if args.monitor_only: extras += " · monitor-only (nothing dropped)"
    if recorder: extras += f" · recording to {recorder.path.name}"
    logging.info("eFootball anti-cheat v%s · Linux NFQUEUE %d · blocking %s%s · watching for matches",
                 __version__, args.queue_num, blocking, extras)
    q.bind(args.queue_num, handle)
    try: q.run()
    finally:
        q.unbind()
        if recorder: recorder.close()
