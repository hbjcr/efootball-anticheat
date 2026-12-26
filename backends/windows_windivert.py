"""Windows WinDivert backend."""
import logging, time

def run(args, classifier):
    try: import pydivert
    except ImportError as e: raise SystemExit('Requires pydivert. Install with pip install pydivert') from e
    expression = args.filter or 'inbound and udp'
    logging.info('WinDivert filter: %s',expression)
    with pydivert.WinDivert(expression) as divert:
        for packet in divert:
            try:
                if not packet.is_inbound or packet.udp is None: divert.send(packet); continue
                result = classifier.inspect(bytes(packet.payload),time.monotonic())
                if result and result.slip:
                    logging.warning('SLIP seq=%d delta=%+.1fms elapsed=%.1fms expected=%.1fms action=%s',result.sequence,result.jump_ms,result.elapsed_ms,result.expected_ms,'ALLOW' if args.monitor_only else 'DROP')
                    if args.monitor_only: divert.send(packet)
                    continue
                divert.send(packet)
            except Exception:
                logging.exception('Packet processing error; reinjecting')
                divert.send(packet)
