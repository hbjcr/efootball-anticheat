# efootball-anticheat

Standalone experimental eFootball SLIP detector and packet blocker. Separate from efootball-monitor.

## Status

Early prototype. Classifier ports the Rust monitor's inbound P2P SLIP logic. Linux uses Netfilter NFQUEUE; Windows uses WinDivert with Python pydivert. Router compatibility and interception rules require validation before live use.

## Detection

For inbound UDP payloads beginning 00 00 with a 16-bit big-endian sequence at bytes 2–3: unwrap sequence rollover; compare elapsed arrival time to expected frame time (1000/54 ms per sequence step); flag if absolute deviation is at least 40 ms; gaps over 250 ms re-anchor and are not flagged. The packet completing the anomalous interval is classified.

## Run

    python slip_blocker.py --help

Defaults to dropping detected packets. Use --monitor-only to log but pass them. Linux firewall queue rules are intentionally not installed automatically; scope them to the gaming device and game UDP traffic. Confirm kernel NFQUEUE support and Python package compatibility on ASUSwrt-Merlin before deployment.

Warning: packet drops can disrupt or disconnect a match. Keep LAN/SSH management access and a tested command to remove queue rules. This is a network anomaly detector, not proof of cheating.
