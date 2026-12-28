# Changelog

## 0.1.0-beta.3 — 2026-12-27

* **Clearer console output.** All log and status lines reworded in plain, consistent terms
  (inbound/outbound, checked/blocked/trimmed), with a one-time "Live status key" line that
  explains the compact status fields (rx/cln/tx/chk/blk/psd/rl/lim). The outbound-limiter log
  now states plainly that it engaged and is trimming to the inbound budget, dropping the
  misleading `outbound=budget+1` snapshot that made it look like a steady overage.
* **Fixed: `chk` ("inbound game packets checked") was double-counting.** It was also counting
  outbound game packets, roughly doubling the figure and contradicting its label; it now counts
  inbound only. Display only — detection and the outbound limiter are unchanged.

## 0.1.0-beta.2 — 2026-12-27

* **`tx` now reflects what actually leaves the wire.** The outbound-per-second figure
  previously counted every outbound game packet inspected, including ones the limiter then
  dropped, so with the limiter on it overstated the real send rate. It now reports packets
  actually sent (attempts minus limiter drops). With the limiter off or in monitor-only
  mode nothing is dropped, so the number is unchanged there.
* **`tx` is shown out of the expected 54/s**, matching the `rx` and `cln` readouts, instead
  of the moving outbound budget.
* **Release workflow** publishes each platform's binary independently, so the Windows build
  is no longer held back by the slower Linux (scapy) compile, with ccache added to speed up
  repeat Linux builds.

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
