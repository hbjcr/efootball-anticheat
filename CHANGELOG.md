# Changelog

## 0.1.0-beta.31 — 2027-01-01

* **New `driver latency` column in the packets pane**: for every packet, the ms from the driver seeing it on
  the PC to the tool receiving it. Display only.
* **The tx rows show `tx 0` once your game stops sending**, instead of staying frozen on the last seconds.

## 0.1.0-beta.30 — 2027-01-01

* **`--record` also saves when the tool got each game packet.** Next to `session.pcap` you get
  `session.timing.csv`: the driver's time, the time the tool received the packet and the time it was done with
  it, for both directions. The typical and slowest delay are printed when you stop the tool.

## 0.1.0-beta.29 — 2027-01-01

* **Micro-stalls show as `M` in the rx clock windows**, in the slot where the late packet arrived, instead of
  `✓`. Same packets as the `Micro-stall` label in the packets pane, but they stay visible for about 6 seconds.
  Display only.

## 0.1.0-beta.28 — 2027-01-01

* **New alert when micro-stalls come close together** (5 or more within 10 seconds), e.g. `20 micro-stalls in
  15 s · server 222 ms behind [10:38:43]`. It is stamped with the time of the first one and updates in place
  until they stop. In P2P it says `opponent` instead of `server`. Alert only: nothing is blocked differently.

## 0.1.0-beta.27 — 2027-01-01

* **The rx and tx clock window titles show the actual rate**, e.g. `rx clock windows (46/s)`, updated every
  second from the last full second, instead of a fixed `~54/s`.
* **New `--record FILE`: save the session to a `.pcap`**, like `efootball-monitor --record`. It holds the
  packets as they arrived, before anything is blocked, repaired or limited, and opens in `--replay`, the
  monitor and Wireshark. An existing file is never overwritten.

## 0.1.0-beta.26 — 2026-12-31

* **The dashboard now draws in its own process**, so redraws no longer compete with the packet loop. In a
  real-time test at 54 packets/s each way, packets over 1 ms went from 1.1-1.6% to 0.3%. If the drawing
  process dies, packets keep flowing.

## 0.1.0-beta.25 — 2026-12-31

* **Fixed: `--dashboard` delayed some packets by 10 ms or more on their way to the game.** While the
  screen was being redrawn, the packet loop could wait up to 5 ms for its turn, several times per packet.
  It now gets its turn back after 0.1 ms. In a real-time test at 54 packets/s each way, packets over
  10 ms went from 4-6% to 0%, and the slowest 1% from about 11 ms to 1 ms.

## 0.1.0-beta.24 — 2026-12-31

* **New `delta` column in the packets pane**: milliseconds between this packet's arrival and the
  previous one's, to 2 decimals (~18.52 ms is the normal pace). It uses the driver's arrival time,
  before any blocking or repair.
* **The match type is shown again: `P2P` or `C-S`.** It's in the dashboard header (`waiting for a match`
  between matches) and at the start of the status line (`--` between matches). The dashboard silences
  the console log, which was the only place the type appeared.
* **Packets that arrive as a micro-stall now read `Micro-stall` instead of `Clean`** in the packets
  pane (27.8–250 ms after the previous packet, the same rule as the `sync:` total). Packets already
  flagged HOLD, SLIP and so on keep that label. Label only: what gets blocked, and the clean count, are
  unchanged.
* **`took` in the buffer pane now has 2 decimals and measures the real time.** It compared a packet's
  arrival time with itself when it was passed straight through, so it always read 0. It now runs from
  the driver's arrival stamp to just after the packet is sent on. Synthesised fills show `-`.

## 0.1.0-beta.23 — 2026-12-31

Built on beta.21; the beta.22 changes are not included.

* **Packets and buffer panes now list newest first.** Packets: latest arrival on top (still arrival
  order, so out-of-order packets stay visible). Buffer: highest sequence on top, so held packets come
  first, then delivered ones. Display only.
* **Outbound packets are tracked in the tx clock windows in every case**, including flagged and dropped
  ones, which used to land in the rx and packets panes.
* **The Windows download now includes `rich`**, so `--dashboard` works in the `.exe` without falling back
  to the scrolling trace.

## 0.1.0-beta.21 — 2026-12-30

* **Buffer header now shows how many packets are waiting** — `next → N    holding M/64 packets`
  (yellow when any are held, grey at zero). M is the live count of packets the reorder buffer is
  holding, 64 the capacity, so you can see the backlog even when it exceeds the 14 rows the pane draws.

## 0.1.0-beta.20 — 2026-12-30

* **Buffer status now shows the action taken on each packet.** Previously everything delivered read
  `✓ sent`, whether it was passed through untouched or corrected. Now the status distinguishes:
  `✓ sent` (untouched), `H held-late` (a late/HOLD packet delivered in order), `R re-seq` (held out of
  order then re-sequenced — a correction), `F filled` (synthesised stand-in), `⏳ holding` (still
  waiting), `✗ dropped`. So a corrected packet no longer looks like an untouched one.
* **New `took` column in the buffer** — how long each packet spent inside the tool, from first received
  to delivered. ~0 ms for a straight passthrough, the hold duration for a re-sequenced or still-held
  packet, `-` for a synthesised fill. Backend tracks each seq's arrival time and records the
  processing time at delivery.

## 0.1.0-beta.19 — 2026-12-30

* **Fixed: held clean packets were mislabelled `R` (reorder) in the rx clock windows.** `buf.offer()`
  returns an empty list in two different cases — a packet held ahead of a gap, and a duplicate it
  dropped — and both were being stamped `reorder`. A clean packet held waiting for an earlier sequence
  now shows `H` (held) and a dropped duplicate shows `✗`, so the clock cell matches the packets pane's
  decision (a clean-but-held packet no longer reads as a contradictory `Clean`/`R`). `R` is now used
  only when the engine actually classifies the delivered packet as a REORDER anomaly.

## 0.1.0-beta.18 — 2026-12-30

* **Alerts are now timestamped with the live inbound position.** Each alert is stamped with the
  second and sequence number current when it fired (`detecting inbound HOLD anomalies [sec 35 · seq
  34655]`), so a spike or cheat-signature can be placed in time and cross-referenced against the
  packets pane and the clock-window seq ranges. (Alerts before the first packet simply carry no stamp.)
* **Buffer pane fills the available height.** It was showing ~5 lines next to the packets pane's 14.
  It now targets 14 rows — held packets first (the actionable part), then recent delivered history to
  fill the rest — so the vertical space in the two-column layout isn't wasted.

## 0.1.0-beta.17 — 2026-12-29

* **`--limit-outbound` budget ceiling raised from 54 to 56** to match the real jitter band. The
  budget still tracks the previous second's clean inbound rate (dynamic — it drops when the cheat
  manipulates inbound), but it's now allowed up to 56 instead of clamped to 54, so a legit 55/56-packet
  second no longer has one of your own outbound packets trimmed. Implemented with a new
  `RATE_CEILING = 56` in `engine.py`, applied to both the clean-count cap in `PacketRate.tick` (so a
  legit 55-clean second is recorded as 55, feeding the next second's budget) and `outbound_budget()`.

## 0.1.0-beta.16 — 2026-12-29

* **Clock windows now show the first–last sequence number each second covered** (`seq 34580–34632`),
  on both the rx and tx panes. Lets you read the sequence span per second and spot a gap between
  consecutive windows at a glance. The backend passes each packet's sequence into the clock record
  (rx uses the unwrapped sequence, matching the packets/buffer panes; tx uses the outbound wire seq).

## 0.1.0-beta.15 — 2026-12-29

* **Clock windows now reflect the real ~53–55/s jitter instead of forcing 54.** Inbound/outbound run
  at a nominal 54/s but individual seconds legitimately land on 53, 54 or 55 (a packet within ~1ms of
  the one-second boundary is counted in the next bucket; a capture confirmed mean 53.85 with 53- and
  55-seconds pairing up). The dashboard did three things that misrepresented this, now fixed:
  - a completed 53-second no longer pads with a `·` that read as a dropped packet — the shortfall to
    nominal is blank; `·` appears only in the still-filling current window (slots not yet arrived);
  - a 55-/56-second is shown in full (lane widened to 56) instead of being clipped to 54 cells;
  - the per-second label dropped the `/54` "target" and now reads just the count (`rx 53`), coloured
    white in the normal band (≥50), yellow on a mild dip (40–49), red on a real collapse (<40).
  Panel titles now read `(~54/s)` to mark 54 as nominal. No detection-threshold change — the spike
  detector already keyed on <40, well below the jitter band.

## 0.1.0-beta.14 — 2026-12-29

* **Two-column dashboard layout.** Packets and buffer now sit side by side, and the rx and tx clock
  windows sit side by side below them, instead of stacked in one column — so the full terminal width
  is used instead of leaving the right half blank. Alerts and totals stay full width. Needs a wide
  terminal (~140+ columns) for the two 54-cell clock panes to sit side by side without wrapping.

## 0.1.0-beta.13 — 2026-12-29

* **Non-game UDP is no longer traced.** The capture filter is `udp` (broad, so match detection can
  watch for the handshake and relay IPs), which means all unrelated UDP on the machine was being
  labelled "not in a match / non-game" and flooding the scrolling trace. Those packets are now passed
  through silently — they never reach the packets pane or the fallback trace. (The rich dashboard panes
  already excluded them as of beta.12; this also clears the scrolling fallback and any debug trace.)

## 0.1.0-beta.12 — 2026-12-29

* **Buffer pane rebuilt into a full multi-row array**, per the wireframe. It now shows the reorder
  buffer's live contents — `next →` pointer, the recently-delivered tail and every currently-held
  packet — each as `seq | second | pkt(slot) | status` (`✓` sent, `⏳ Nms` held, `F` fill, `✗` drop),
  with a **gap/deadline note** underneath (e.g. `gap: 31207–31233 missing (27) · deadline 50ms`).
  This replaces the single-line `next + short held list` and makes the reconstruction — and where it
  breaks — visible. Backend tracks each inbound seq's arrival second+slot and the delivered tail.
* **Packets pane simplified to `seq | decision`** (Clean / REORDER / HOLD / …), the raw arrival
  stream. Non-game/outbound/timer lines no longer clutter it; it's inbound game packets only.
* **Header now carries a live clock** (and keeps version + flags), so screen recordings are
  self-timestamping.
* No change to the reorder *behaviour* — the 50ms deadline vs. the cheat's ~29-ahead interleave is a
  known suspect, left for a data-driven tuning decision now that the buffer is observable.

## 0.1.0-beta.11 — 2026-12-29

* **Split the clock windows into two panes, one per direction.**
  - **rx clock windows** — each 54-cell second is the fate of the *inbound* packets (`✓` delivered,
    `R` re-sequenced, `H` held/late, `F` filled, `✗` dropped, `·` not yet) + the `rx N/54` rate.
  - **tx clock windows** — each 54-cell second is the fate of the *outbound* stream to the opponent
    (`✓` delivered, `S` suppressed — a slot the limiter trimmed or the stalled client never produced,
    `·` not yet) + the `tx N/54` rate.
  Each is recorded from the real per-packet fate in its own direction (no fabricated link), so when
  the cheat starves your inbound and the rx row collapses, the stalled client's outbound collapses in
  the tx row a beat later on its own. Replaces the single combined `rx … tx …` row from beta.10.

## 0.1.0-beta.10 — 2026-12-29

* **Dashboard clock windows now show `tx` next to `rx`.** Each one-second row already showed the
  inbound receive rate (`rx N/54`); it now also shows the outbound send rate (`tx M/54`, your own
  game stream to the opponent after any limiter trim) right beside it, each turning red below 40/s.
  This matches the `rx … tx …` pairing from the scrolling status line. The redundant `cln` number was
  dropped from the clock row — the clean count is already visible as the green `✓` cells.

## 0.1.0-beta.9 — 2026-12-29

* **`--dashboard` (alias `--trace`): live terminal dashboard (needs `rich`).** Replaces the scrolling
  per-packet trace with a redrawing full-screen view of four regions:
  - **packets** — recent packets as `seq | action (elapsed) | sent to game` (trimmed per feedback:
    seq lives only in the left pane, no match-type/redundant-seq in the middle);
  - **reorder buffer** — the next expected sequence and the sorted held queue (`seq → waited ms`), so
    reorders slotting into place, HOLD/SLIP holds and synthesised fills are visible live;
  - **clock windows** — the last few one-second windows as 54 cells, each a packet's fate
    (`✓` delivered, `R` re-sequenced, `H` held/late, `F` filled, `✗` dropped, `·` not yet), with the
    per-second `rx/cln` rate (red when it collapses);
  - **alerts** — spike / cheat-signature / anomaly-type notices — and a totals footer.
  Rendering runs on a background thread off the packet hot path; console logging is silenced while the
  dashboard owns the terminal. If `rich` isn't installed it falls back to the scrolling three-pane trace.

## 0.1.0-beta.8 — 2026-12-29

* **Kick-off / half-time mitigation: fast re-arm on a continuing sequence.** A match that pauses for
  a recess (half-time) used to fully "end" after 3 s of silence and then re-warm over 100 packets at
  the second-half kickoff — a ~2 s blind window exactly where cheaters ramp up hardest. Now a flow
  that was a confirmed match and resumes within `RESUME_GRACE` (120 s) with its game **sequence
  continuing** re-arms after `REACTIVATE_COUNT` (10) packets instead of 100, so the second half is
  inspected from the first packet. Sequence continuation is the gate: a genuinely new match resets
  the sequence and warms up normally, so the long window can cover a recess without ever fast-tracking
  a fresh match. Replaces the old time-only 10 s reconnect grace (which couldn't tell a half-time
  resume from a new match); now applies to client-server too, not just p2p.
* **New `--trace`: per-packet three-pane view.** One line per packet — `[received] | [diagnosis +
  decision] | [sent to the game]` — so you can see exactly what happens to every packet (held,
  re-sequenced, delivered, dropped, paced, filled). Very verbose (~100 lines/s; redirect to a file).
  Replaces the per-event debug lines while on.

## 0.1.0-beta.7 — 2026-12-28

* **New: client-server reorder-injection detection (cheat fingerprint).** A C-S packet one sequence
  behind the last, arriving at essentially the same instant (`sequence_delta == -1`, `elapsed < 5ms`),
  is the injected-adjacent-swap signature seen consistently across cheater matches. It is now counted
  apart from ordinary late reorders, announced once (`client-server reorder-injection detected — known
  cheat signature`), and reported in the totals as `CHEAT SIGNATURE: N C-S reorder-injections`. Detection
  only; `--repair` still re-sequences these so they don't accumulate on the client.
* **New: manipulation-spike detection.** When inbound collapses well below the 54/s cadence while still
  flowing (0 < rate < 40/s), the tool logs `manipulation spike: inbound dropped to N/s — opponent ramping
  up` once on entry and clears when the rate recovers — flagging the moment an opponent dials the cheat up
  mid-match.

## 0.1.0-beta.6 — 2026-12-28

* **New: sync-disruption (micro-stall) detection.** The per-packet SLIP (≥40 ms deviation) and HOLD
  (>70 ms) rules miss the most common timing manipulation — a stream held and released in small
  bursts, whose gaps mostly sit in the 28–58 ms band under both thresholds. A new `JitterMonitor`
  counts these and how many are followed by a catch-up burst (the buffered-stream signature), and
  reports it in the totals/heartbeat: `sync: 11273 micro-stalls (20% of inbound, 58% with
  catch-up)`. Detection only; runs in every mode. On session_3 this surfaced 20% of inbound delayed
  where the old output showed only `detected HOLD 26`.
* **New `--smooth` (EXPERIMENTAL, needs `--repair`): playout / de-jitter buffer.** Releases inbound
  packets to the game on an even ~18.5 ms cadence, spreading catch-up bursts out instead of
  forwarding them bunched. Real packets, in order, nothing invented or dropped; added latency bounded
  by `--smooth-depth-ms` (default 37). On a real manipulated capture it took 16%-bunched/20%-late
  gaps down to 0.5%/0.8% — but held ~96% of packets up to the 37 ms cap, i.e. a lot of standing
  latency. Off by default and flagged experimental: it may trade stutter for felt input lag or fight
  the game's own netcode. Totals report `smoothed: paced N · worst pacing delay Xms`.

## 0.1.0-beta.5 — 2026-12-28

* **`--repair-reorder` renamed to `--repair`.** The old spelling is removed (it undersold what the
  mode does — it repairs hold/slip/burst/stall, not only reorders).
* **New `--fill-gaps` (EXPERIMENTAL, needs `--repair`).** When a packet is genuinely lost, synthesise
  a stand-in from the last delivered packet (a copy with its sequence rewritten to the missing slot)
  so the game still gets ~54/s, instead of leaving the gap. Only short loss runs (≤8 slots) are
  filled; bigger gaps are left alone. Touches only your own inbound stream to your own client —
  nothing is sent to anyone, and it cannot be an advantage (stale frames). Off by default and
  flagged experimental because it is probably counterproductive versus the game's own extrapolation;
  it exists so the behaviour can be observed. Lost slots are still counted as `gaps skipped` on top
  of `gaps filled`, and `--log-level debug` logs each synthesised stand-in.
* **Per-event detail restored behind `--log-level debug`.** The concise live summary stays the
  default; debug now shows each flagged packet again — `Blocked inbound … : …` in block mode and
  `repair …: seq … delivered … held … — …` in repair mode (every flagged type, not only reorders).
* **Less debug noise.** Removed the per-flow "Unconfirmed flow idle" line that flooded debug output
  with ordinary background-UDP churn.
* **New scrolling `inspecting — …` heartbeat** (about once a minute) and a per-anomaly-type detection
  breakdown (`detecting inbound REORDER anomalies` live; `detected REORDER n, …` in totals), so the
  log shows ongoing processing and what is being manipulated — in both block and repair mode.

## 0.1.0-beta.4 — 2026-12-27

* **Fixed: a sequence restart was miscounted as hundreds of duplicates in the replay audit.** The
  audit only recognized a 16-bit counter wraparound (a jump over 30000) as a restart, so when a
  peer's sequence reset to a low number — a reconnect, or a new match reusing the same port — every
  replayed number collided with one already seen and was tagged DUPLICATE, inflating "anomalies that
  got past" by hundreds of phantom entries. The audit now treats a backward jump beyond the reorder
  window (256) as a new sequence epoch and re-anchors, the way the live engine already does. On a
  sample capture containing one reset, "got past" dropped from 524 to 4 (all benign pre-activation
  warmup). Reporting only — detection is unchanged, and the audit still catches a broken classifier.
* **Faster re-inspection after a brief drop.** A flow that went quiet for over 3 s lost its session
  and had to re-earn the full 100-packet activation warmup before blocking could resume, leaving a
  window after a reconnect/void with no inspection. A flow that was active within the last 10 s now
  resumes after 10 packets instead of 100 (a short settle so the reconnection's own startup jitter
  isn't mistaken for a hold); a longer gap is treated as a new match and warms up normally.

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
