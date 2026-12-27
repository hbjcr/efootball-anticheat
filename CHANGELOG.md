# Changelog

## 0.1.0-beta.1 — 2026-12-27

First release of efootball-anticheat: a protocol-aware eFootball UDP timing-anomaly
classifier and packet blocker.

* **Blocks manipulated inbound game packets** in both peer-to-peer and client-server
  matches, matching the eFootball protocol signatures in user space and dropping packets
  that carry a timing anomaly: `SLIP`, `HOLD`, `BURST`, `STALL`, `REORDER`, `TIMING`,
  `DUPLICATE` (all enabled by default; choose a subset with `--block-anomalies`).
* **Windows backend (WinDivert)** captures at the highest WFP priority so the blocker
  sees and drops packets before the game does; **Linux backend (NFQUEUE)** for router-side
  use.
* **`--replay FILE`** checks a `.pcap`/`.pcapng` capture offline and reports what is blocked,
  by type, and what gets past — no driver or administrator rights needed. `--csv` writes
  every blocked or missed packet.
* **Game packets per second** indicator: how many of the 54 expected arrived in the last
  second, and how many of those were clean. Taken before anything is dropped, so it matches
  efootball-monitor.
* **`--monitor-only`** observes and reports without dropping anything.
* **`--limit-outbound`** (opt-in, off by default) caps outbound game packets to the clean
  inbound budget.
* **`--version`** reports the tool version.
