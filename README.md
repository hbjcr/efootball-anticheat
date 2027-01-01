# efootball-anticheat

Standalone experimental tool that detects and blocks eFootball packets with timing anomalies, in P2P and client-server matches. It can also check a recorded match offline. This is a separate project from **efootball-monitor**; it intercepts packets directly through OS packet-filter drivers and does not need the monitor running.

> **Experimental / use at your own risk.** This tool is designed to block candidate packets by default; it is not merely a monitor. Packet drops can cause lag, match disruption, or disconnection, and a SLIP-like timing anomaly is not proof of cheating. Keep local/router management access available and know how to stop the process/remove the queue rule to restore normal traffic. Monitor-only mode is optional for troubleshooting, not the normal operating mode.

## What it can and cannot do

- It drops packets that arrive off schedule, repeated or out of order, before the game sees them.
- It cannot give lost time back. When a late packet arrives, the delay has already happened, and dropping it can add to the wait.
- It cannot stop an opponent whose stream simply runs slow (for example 50 packets a second instead of about 54). Each packet looks normal and the missing ones were never sent. In two real P2P matches, 86% and 97.5% of the time the opponent's stream fell behind came from packets like these.

## Detection logic

The blocker recognizes eFootball protocol signatures described in the companion `efootball-monitor` project and only runs sequence timing detection on matching game-data packets:

- **P2P:** inbound UDP payload `00 00`, sequence at bytes 2–3 (16-bit big-endian).
- **Client-server:** inbound relay payload `F1 88`, reverse-engineered server counter at bytes 9–10 decoded with mask `0x113F` as documented in `efootball-monitor/docs/PROTOCOL.md`.

**Match activation:** P2P game-data packets are counted per UDP flow and SLIP inspection starts after 100 inbound `00 00` packets, matching the monitor's session threshold. Client-server detection requires an outbound `E660` relay pairing followed by the matching inbound `F088` reply; only subsequent inbound `F188` data on that relay flow is analyzed. A 3-second game-data idle timeout resets active flow state. Handshake/menu packets are passed through without SLIP logs or drops. This is a lightweight lifecycle gate, not a complete port of the monitor's matchmaking/keep-alive state machine.

Both counters are unwrapped across 16-bit rollover. Expected timing is 54 packets/sec (about 18.52 ms per sequence step); an absolute timing deviation of at least 40 ms is flagged. A gap over 250 ms re-anchors the timing; the packet that ends it is a HOLD unless the gap is over 3 seconds, which is treated as an idle stream. The packet arriving at the end of the anomalous interval is the candidate; the tool cannot retroactively drop an earlier packet. Client-server counter offsets/masks are reverse-engineered and may become invalid after game updates.

**Named anomaly classifications** (logged on each candidate). Timing is measured from the newest sequence seen on the stream:

- **SLIP:** arrival time and sequence disagree by at least 40 ms in either direction. This is the monitor's SLIP rule. It overlaps BURST, STALL and most HOLDs, so a packet can be logged as `HOLD+SLIP`. It is not applied across a gap over 250 ms.
- **HOLD:** a new sequence arrives at least 40 ms later than expected, or any packet follows an arrival gap over 70 ms (the monitor's HOLD rule), up to 3 seconds.
- **BURST:** the sequence runs ahead of the clock by at least 40 ms. The normally numbered catch-up packets released right after a HOLD do not match; they are allowed.
- **STALL:** the newest sequence repeats after more than one slot plus 40 ms (also a DUPLICATE).
- **REORDER:** a sequence not seen before arrives after a newer one.
- **DUPLICATE:** a sequence that already arrived arrives again.
- **TIMING:** reserved for deviations that fit none of the above. The current rules cover every case, so it does not fire.

A sequence more than 256 behind the newest, or 10 consecutive steps counting up from behind it, is treated as a restarted counter: the classifier re-anchors instead of dropping the whole stream.

**Drop limit (off by default):** every flagged packet is dropped. If the stream slows to about 13 packets a second or less, that means every packet, and the match can freeze. `--max-drop-run 2` caps it: after 2 new-data packets dropped in a row, packets pass until one arrives on time. Duplicates are always dropped.

**Repair mode (off by default, Windows only):** `--repair` stops *dropping* anomalies and instead delivers the real packets to the game, repaired. A reordered packet is held briefly and released *in order* once the gap in front of it fills; a late (HOLD), mistimed (SLIP) or bunched (BURST) packet is delivered in order too — those carry valid data, so delivering them keeps the frame instead of throwing it away. Only true **duplicates** are dropped (the game would dedupe them anyway), and a **genuinely lost** packet (one that never arrives) is left as a gap after the deadline — the game's own extrapolation handles that better than any fabricated fill. This is a defensive repair of your own received stream; it invents nothing and does nothing to the opponent. A clean in-order stream flows through with no added delay; holding only happens around a real reorder gap, bounded by `--repair-deadline-ms` (default 50). Mutually exclusive with `--monitor-only`. The status line shows `seq / skip / dly` (re-sequenced / gaps skipped / worst added delay) and the totals summarise it, so you can A/B against the default drop behaviour. Not yet supported on the Linux NFQUEUE backend (which cannot defer a packet verdict); ignored there with a warning.

**Gap fill (`--fill-gaps`, EXPERIMENTAL, needs `--repair`):** when a packet is *genuinely lost* (never arrives before the deadline), instead of leaving the gap, synthesise a stand-in from the last delivered packet — a copy with its sequence field rewritten to the missing slot — so the game still receives ~54 packets/s. Only short loss runs are filled (up to 8 consecutive slots); a bigger gap is real loss too large to paper over and is left alone. This only ever touches *your own* inbound stream to *your own* client — nothing is sent to the opponent or the server, and it cannot be a competitive advantage (stale frames are, if anything, worse for you than the game's native extrapolation). It is off by default and labelled experimental because it is **probably counterproductive**: it is there so you can observe the behaviour and decide. Lost slots are still counted as losses (`gaps skipped`) in addition to `gaps filled`, so the real loss rate stays visible. Run with `--log-level debug` to see each `fill: synthesised stand-in for lost seq N` as it happens.

**Playout buffer (`--smooth`, EXPERIMENTAL, needs `--repair`):** a de-jitter buffer that releases inbound packets to the game on an even ~18.5 ms cadence, spreading a held-and-released *catch-up burst* back out instead of forwarding it bunched. It delivers the real packets in order — invents nothing, drops nothing — and added latency is bounded by `--smooth-depth-ms` (default 37 ms ≈ 2 slots): a packet that would wait longer is let through unpaced, and the whole backlog is flushed in order rather than reordered. On a real manipulated capture it turned a stream with 16% bunched / 20% late gaps into 0.5% / 0.8% — a near-perfect cadence — but at a cost: it held ~96% of packets, up to the full 37 ms cap. **That is a lot of standing latency for a reaction game**, so this may trade stutter for felt input lag and could even fight eFootball's own netcode. It is off by default and experimental for exactly that reason — A/B it against plain `--repair`, and turn `--smooth-depth-ms` down (e.g. 18) to add less latency at the cost of less smoothing. The totals report `smoothed: paced N · worst pacing delay Xms`.

**What's being manipulated:** in any mode the tool announces each anomaly type the first time it sees it (`detecting inbound REORDER anomalies`) and lists the per-type counts in the session totals (`detected REORDER 260, HOLD 6`). The live status line updates in place and does not persist to a redirected log, so a scrolling `inspecting — checked N · …` heartbeat is printed about once a minute while a match is being inspected — that line is your durable evidence in the log that packets are flowing, since `chk` (checked) is the real processed count, not the per-second `rx`. Note that *missing* packets — when the inbound rate (`rx`) runs below 54 — are a genuine loss, not a packet that can be flagged or detailed: there is no manipulated packet to show, only the absent one, and the `rx`/`cln` gap is the signal. Distinguishing network loss from a deliberate drop/clock-steer is the monitor's job (clock-regulation and rate analysis), not the blocker's.

**Cheat fingerprint (client-server reorder-injection):** a C-S packet one sequence behind the last, arriving at essentially the same instant, is an injected adjacent swap — a signature that shows up consistently in cheater matches (the relay forwards these unfixed, so left alone they pile up on the client all game). The tool counts these apart from ordinary late reorders, raises a one-time `client-server reorder-injection detected — known cheat signature` alert, and reports `CHEAT SIGNATURE: N C-S reorder-injections` in the totals. It's a per-game cheat verdict; `--repair` already re-sequences them so they don't accumulate. (If you ever see this fire on a known-clean opponent, the threshold needs tightening — report it.)

**Kick-off / half-time (fast re-arm):** inspection used to drop at any 3 s silence and re-warm over 100 packets, so the start of a match and the second-half kickoff — where cheaters manipulate hardest — passed through a ~2 s blind window. A flow that was a confirmed match and resumes within 120 s with its game sequence *continuing* now re-arms after 10 packets instead of 100, so the second half is inspected from the first packet. A genuinely new match resets its sequence and still warms up normally (that's the gate that keeps the long window safe). Applies to both p2p and client-server.

**Live dashboard (`--dashboard`, needs `rich`):** a redrawing full-screen view of what the tool is doing. The header shows the match type, `P2P` or `C-S` (client-server), or `waiting for a match`. Below it:
- **packets** — the raw inbound arrival stream as `seq | delta | driver latency | decision` (Clean / Micro-stall / REORDER / HOLD / …), newest arrival on top. `Micro-stall` is a packet no blocking rule flagged that arrived 27.8–250 ms after the previous one; it is delivered normally. `delta` is the time in ms since the previous inbound game packet arrived (~18.52 ms at the normal pace); `driver latency` is the time from the driver seeing the packet on your PC to the tool receiving it (how far behind the tool is, normally well under 1 ms);
- **buffer** — the reorder buffer's live array: the `next →` expected sequence, a `holding M/64 packets` count of how many are waiting (and the capacity), the recently-delivered tail, and every currently-held packet, each as `seq | second | pkt(slot) | status | took`, in descending order (held packets on top, then delivered, newest to oldest). `status` shows the action taken (`✓ sent` untouched, `H held-late` a late packet delivered in order, `R re-seq` held out of order then corrected, `F filled` synthesised, `⏳ holding` still waiting, `✗ dropped`), and `took` is how long the packet spent in the tool, in ms (driver arrival stamp → just after it is sent on; with `--smooth`, until it is handed to the playout buffer). A gap/deadline note underneath shows where the reconstruction breaks;
- **rx clock windows** — the last few one-second windows, each inbound packet shown as its fate (`✓` delivered, `M` delivered but late enough to be a micro-stall, `R` re-sequenced, `H` held/late, `F` filled, `✗` dropped), with the per-second `rx` count. The title shows the actual rate over the last full second, e.g. `(46/s)`. The nominal rate is ~54/s but real traffic jitters 53–55 (a packet near the one-second boundary lands in the next bucket), so a completed second shows exactly the packets it had — no padding dot that would look like a loss — and the count reads white in the normal band, yellow on a mild dip (<50), red on a real collapse (<40). Only the still-filling current window shows `·` for slots not yet arrived. Each row also shows the first–last sequence number that second covered (`seq 34580–34632`), so you can read the span per second and spot a gap between consecutive windows;
- **tx clock windows** — the same for the outbound stream to the opponent: each cell a sent packet (`✓` delivered, `S` suppressed — a packet the `--limit-outbound` limiter actively trimmed; `·` = no packet in that slot, from ordinary ±1 per-second jitter or a slot your client simply didn't produce), with the per-second `tx` count and the first–last outbound seq for that second. A genuine outbound collapse shows as the count turning red, not as per-slot `S`;
- **alerts** (spike / cheat-signature / anomaly notices), each stamped with the second and sequence it fired at (`[sec 35 · seq 34655]`) so you can place it in time, and a totals footer. Micro-stalls that come close together (5 or more within 10 s) raise `N micro-stalls in M s · server X ms behind [time]`, updated until they stop; `X` is how far the sender's clock fell behind yours meanwhile. Loading before kickoff can raise it too.

The dashboard draws in its own process, so redraws don't delay packets on their way to the game (you'll see a second Python process, or a second `anticheat.exe`, while it runs). Install `rich` (`pip install rich`); if it's missing, `--dashboard` falls back to a scrolling three-pane trace (`seq=101 16B | HOLD (300ms) | delivered seq 101`).

**Manipulation spikes:** when inbound collapses well below 54/s while still flowing (0 < rate < 40/s), the tool logs `manipulation spike: inbound dropped to N/s — opponent ramping up` once on entry and clears on recovery — flagging the exact moment an opponent dials the cheat up mid-match (the "my players suddenly seize up" moment).

**Sync disruption (micro-stalls):** the per-packet SLIP (needs a ≥40 ms deviation) and HOLD (>70 ms) rules miss the most common timing manipulation — a stream held and released in small bursts, where most gaps sit in the 28–58 ms band under both thresholds. A separate detector counts these and reports them in the totals, e.g. `sync: 11273 micro-stalls (20% of inbound, 58% with catch-up)`. A high "with catch-up" share is the signature of a buffered (held-and-released) stream rather than ordinary loss. This is detection only — it is in-band jitter the blocker cannot drop or re-sequence; use `--smooth` to try to absorb it, or the monitor's clock analysis to judge whether it is deliberate.

REORDER also happens on ordinary connections: 151 of 22,678 packets in a real client-server match. In one real P2P match it was 532 of 54,362, each packet less than 1 ms behind its neighbour, which is too little to affect timing. To leave it out: `--block-anomalies SLIP,HOLD,BURST,STALL,TIMING,DUPLICATE`.

These are packet-timing pattern labels, not proof that a specific cheat or manipulation tool was used. Normal jitter, reordering, congestion, and game behavior can produce candidates. The backend logs the label, sequence delta, elapsed time, expected time, and timing delta.

## Repository layout

Run commands from the **root of this repository**, where `anticheat.py` and the `backends/` directory are both present:

- `anticheat.py` — shared classifier and command-line entry point
- `match_session.py` — recognizes when a match starts and ends
- `backends/windows_windivert.py` — Windows packet interception
- `backends/linux_nfqueue.py` — Linux Netfilter NFQUEUE interception
- `engine.py` — per-packet decision, shared by live blocking and `--replay`
- `replay.py` — capture reader, audit and report for `--replay`
- `recorder.py` — writes the `--record` file
- `tests/` — tests

If Python says `ModuleNotFoundError: No module named 'backends'`, you are likely running the script from the old `efootball-monitor` checkout or copied only the main script. Clone/open this repository instead; do not copy this file into the Rust monitor folder.

## Windows 10/11 installation and use

### 1. Requirements

- 64-bit Python 3.10+ installed from [python.org](https://www.python.org/downloads/). During setup, enable **Add Python to PATH**.
- Run the terminal as **Administrator** for packet interception.
- WinDivert/pydivert requires its packet-capture driver/components. Install the Python dependency below; if the package reports a missing WinDivert DLL/driver, follow the pydivert/WinDivert installation notes for the version installed. Do not download driver DLLs from unofficial sites.

### 2. Download the correct repository

In PowerShell or Command Prompt:

```powershell
cd $HOME\Downloads
git clone https://github.com/hbjcr/efootball-anticheat.git
cd efootball-anticheat
```

Or use GitHub **Code → Download ZIP**, extract it, and open a terminal in the extracted `efootball-anticheat` folder. Verify that `backends\windows_windivert.py` exists.

### 3. Install dependencies

You can install packages without activating the venv, which avoids PowerShell's script-execution-policy error:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Run the blocker (normal operation)

Open **PowerShell as Administrator**, change to the repository root, then launch:

```powershell
.\.venv\Scripts\python.exe anticheat.py --backend windows --log-level info
```

All classified anomaly types (SLIP, HOLD, BURST, STALL, REORDER, TIMING, DUPLICATE) are blocked by default; use `--block-anomalies HOLD,BURST` to select a subset or `--block-anomalies none` to allow all. `--monitor-only` overrides blocking and allows every packet while logging candidates. The default WinDivert filter captures UDP broadly in both directions (client-server activation needs the outbound E660), then checks eFootball signatures in Python; this avoids depending on payload-index filter syntax that may not work consistently across WinDivert versions. The console reports startup, then a `Running` line at the bottom of the window that updates in place while UDP traffic is flowing. `game packets/s received N/54 clean N/54 outbound M/54` shows the inbound game-data rate and clean count from the last completed second, plus the current per-second count of outbound packets observed on the confirmed game flow and its current budget. The outbound count includes packets the rate limiter may subsequently drop. Only eFootball match data is counted. A second can read 53 or 55 on a normal connection, and duplicates can push `received` over 54. Packets are counted as they arrive, before blocking, the same way efootball-monitor does. The latest completed second's clean inbound count is used as the outbound game-packet budget, allowed up to 56 (the top of the normal jitter band) so a legitimate 55/56-packet second isn't trimmed: once the gaming PC has sent budget-many UDP packets on the confirmed game flow in the current second, further outbound packets are dropped until the next second. Before a clean-count sample exists, the budget is 56 and rate limiting is effectively unrestricted. `--monitor-only` reports the would-be rate limit but passes the packet. A `Totals` line is printed when you stop it. Run with `--log-level debug` to see signature matches before the match gate activates. Captured packets are reinjected unless the anomaly blocker explicitly drops one. Use `--filter` to override the capture filter. The blocker opens at WinDivert's highest priority (30000), so it sees packets before other WinDivert programs; avoid running another one at the same priority, because the order is then undefined. Network adapter filter drivers such as Npcap still see incoming packets first. Keep the console open while playing. Stop the blocker with **Ctrl+C** to stop interception and return to normal packet handling. If the game disconnects or networking becomes unstable, stop it immediately.

### 5. Optional diagnostic monitor mode

Monitor-only is for troubleshooting; it does not drop detected candidates. Run from an Administrator terminal:

```powershell
.\.venv\Scripts\python.exe anticheat.py --backend windows --monitor-only --log-level info
```

### 6. Troubleshooting

- `ModuleNotFoundError: No module named 'backends'`: run from the standalone repository root; ensure the `backends` folder is alongside `anticheat.py`.
- `pydivert` import error: activate the virtual environment and reinstall with `python -m pip install -r requirements.txt`.
- Driver/access errors: run the terminal as Administrator and check the WinDivert/pydivert install notes for your Python and Windows version.
- Reading the log: `BLOCKED` was dropped, `DETECTED (MONITOR ONLY...)` was let through because of `--monitor-only`, and `ALLOWED (DROP LIMIT)` was let through because of `--max-drop-run`. The `Running` line shows the totals.
- efootball-monitor still shows anomalies: expected. It captures below WinDivert, so on the same PC it sees packets before the blocker drops them.
- The match freezes: stop the blocker with **Ctrl+C**, then try `--max-drop-run 2`.
- No detections: the game may not be using the protocol/flow the prototype expects, or the client-server counter format may have changed. No detections does not prove the feature is working or that no anomalies exist.

## Linux installation and use (Ubuntu/Debian host)

These instructions are for a normal Linux PC/server. The router notes below are separate.

### 1. Requirements

- Python 3 and venv/pip
- Linux kernel Netfilter NFQUEUE support and permission to install queue rules (root/sudo)
- `iptables` (or compatible iptables frontend) to direct selected UDP packets to NFQUEUE

Install OS packages:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git iptables
```

### 2. Clone and install

```bash
git clone https://github.com/hbjcr/efootball-anticheat.git
cd efootball-anticheat
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 3. Add a narrowly scoped NFQUEUE rule

First identify the gaming PC's stable LAN IP and the actual eFootball UDP port(s) in use. Do **not** queue all forwarded UDP traffic. Replace `PC_IP`, `WAN_IF`, `LAN_IF`, and `GAME_UDP_PORT` below with your real values. `GAME_UDP_PORT` is the port on the PC. Both directions are needed: client-server detection only starts after it sees the PC's outbound `E660` request.

```bash
sudo iptables -I FORWARD 1 -i WAN_IF -o LAN_IF -p udp -d PC_IP --dport GAME_UDP_PORT -j NFQUEUE --queue-num 230 --queue-bypass
sudo iptables -I FORWARD 1 -i LAN_IF -o WAN_IF -p udp -s PC_IP --sport GAME_UDP_PORT -j NFQUEUE --queue-num 230 --queue-bypass
```

Example interface names vary (e.g. `eth0`, `wan0`, `br0`); confirm them before adding the rule. `--queue-bypass` allows traffic to continue if the userspace queue listener is absent. The rules only cover that one port; actual game traffic may use dynamic ports, so verify the traffic before expanding the rule.

### 4. Run the blocker (normal operation)

With the scoped NFQUEUE rule installed, start the listener as root from the repository directory:

```bash
sudo .venv/bin/python anticheat.py --backend linux --queue-num 230 --log-level info
```

All classified anomaly types (SLIP, HOLD, BURST, STALL, REORDER, TIMING, DUPLICATE) are blocked by default; use `--block-anomalies HOLD,BURST` to select a subset or `--block-anomalies none` to allow all. `--monitor-only` overrides blocking and allows every packet while logging candidates. The outbound budget uses the clean inbound game-packet count from the latest completed second, allowed up to 56 (the top of the normal jitter band) so a legitimate 55/56-packet second isn't trimmed. Before a clean-count sample exists, the budget is 56 and rate limiting is effectively unrestricted. Keep the listener running while the game is active. Stop it with **Ctrl+C**; because the rule uses `--queue-bypass`, traffic should continue normally when the listener is not running. Verify this behavior on your system before relying on it. Stop immediately if the game or network becomes unstable.

### 5. Optional diagnostic monitor mode

Monitor-only is for troubleshooting; it allows detected candidates instead of dropping them:

```bash
sudo .venv/bin/python anticheat.py --backend linux --queue-num 230 --monitor-only --log-level info
```

### 6. Remove the firewall rule

Remove the same rules you added (substitute the same interface/IP/port values):

```bash
sudo iptables -D FORWARD -i WAN_IF -o LAN_IF -p udp -d PC_IP --dport GAME_UDP_PORT -j NFQUEUE --queue-num 230 --queue-bypass
sudo iptables -D FORWARD -i LAN_IF -o WAN_IF -p udp -s PC_IP --sport GAME_UDP_PORT -j NFQUEUE --queue-num 230 --queue-bypass
```

Confirm it is gone with `sudo iptables -S FORWARD`. If you use another firewall manager or nftables directly, adapt the rule there; do not mix untracked rules into a managed firewall configuration.

## ASUSwrt-Merlin router notes (including GT-BE98_PRO)

The Linux backend is intended to run on Linux, but **ASUSwrt-Merlin compatibility is not established**. Before trying it on the router, verify all of the following for your exact firmware/build:

1. Python 3 and pip/venv (or a workable package installation method) are available.
2. The kernel has NFQUEUE support and the `xt_NFQUEUE`/iptables NFQUEUE target is present.
3. `python-netfilterqueue` can be installed or built for the router's architecture and Python ABI; Scapy dependencies fit the router.
4. The router has enough CPU/RAM to process queued packets at game traffic rates.
5. You have working SSH/LAN management and a recovery path.

Do not assume Ubuntu package commands work on Asuswrt-Merlin. Do not add queue rules until the backend starts successfully and you have confirmed the exact game host, interfaces, and UDP ports. Router firewall rules may be recreated on reboot; this README does not install persistent rules or provide a firmware-specific startup script.

## Record a session (`--record`)

Add `--record FILE` to any live run to save the traffic to a `.pcap`:

```powershell
.\.venv\Scripts\python.exe anticheat.py --backend windows --repair --dashboard --record session.pcap
```

It records from the moment the tool starts until you stop it with Ctrl+C, so one file can hold several matches. The packets are saved as they arrived, before the tool blocks, repairs or limits anything, so the file shows what the connection did, not what the game received. It's the same UDP traffic `efootball-monitor --record` saves (everything except DNS, NTP and similar), so other programs' UDP is included.

Next to it, `session.timing.csv` shows how long the tool itself took with each game packet: `driver_time` (when it reached the PC), `tool_received`, `tool_finished` (sent on, or held or dropped), and the two delays in ms. The typical and slowest delay are also printed when you stop.

An existing file is never overwritten: the next recording becomes `session-2.pcap`. Open recordings with `--replay` below, `efootball-monitor replay` or Wireshark. They contain your and your opponents' IP addresses: run `efootball-monitor anonymize` before sharing one.

## Check a capture (`--replay`)

Runs a recorded match through the same decision code as the live blocker and reports what gets blocked. It works on any OS, with no driver and no administrator rights:

```powershell
.\.venv\Scripts\python.exe anticheat.py --replay session.pcap --csv results.csv
```

It reads `.pcap` and `.pcapng` from `--record`, `efootball-monitor --record`, Wireshark or tcpdump. The capture needs both directions and, for client-server matches, the start of the match.

A separate audit then applies efootball-monitor's own per-packet rules (SLIP, HOLD, duplicate, reorder) and lists every anomaly that got past the blocker, with the reason. The last line is the result, and the exit code is 0 if nothing got past, 1 if something did and 2 if no match was found. Blocked packets are counted once, under their most specific type; `of which SLIP` says how many were also SLIPs. `--csv` lists each packet with its number in the capture, so you can find it in Wireshark. `--block-anomalies` and `--max-drop-run` apply as in live use. Add `--local-ip` if the gaming PC has a public or VPN address in the capture.

A replay shows which packets the blocker would drop. It cannot show how the game would have reacted, and it does not prove what a live session dropped: a capture on the same PC sees packets before the blocker does.

## Command-line options

```text
python anticheat.py --help
--backend linux|windows     Select packet backend (auto-selected by OS if omitted)
--monitor-only              Log detected candidates but allow them
--limit-outbound            Limit outbound game packets to the clean inbound budget (disabled by default)
--block-anomalies all|none|TYPES  Select anomaly classes to drop (default all; TYPES is comma-separated)
--max-drop-run N            Cap on new-data packets dropped in a row (default 0 = no limit)
--record FILE               Also save the live traffic to a .pcap file
--replay FILE               Check a .pcap/.pcapng capture instead of live traffic
--csv FILE                  With --replay: write every blocked or missed packet
--local-ip IP               With --replay: gaming PC address, if not a private one
--log-level debug|info|warning|error
--queue-num 230             Linux NFQUEUE number
--filter FILTER             Backend-specific filter override (Windows WinDivert filter)
```

## Captures and privacy

Do not commit captures or `--csv` output, or attach them to public issues: they contain other players' IP addresses. `.gitignore` excludes them and the automated tests fail if a capture is committed.

## Tests

```text
python -m unittest discover -s tests -v
```

No driver, administrator rights or capture is needed; the tests generate their own traffic. The real-driver test runs only on Windows as Administrator with `ANTICHEAT_DRIVER_TEST=1`. GitHub runs everything on Ubuntu and Windows with Python 3.10 and 3.13.

## Limitations

- Prototype. On Windows, the automated tests confirm with the real driver that blocked packets never reach the receiving program, using made-up match traffic. The Linux backend is tested only with stand-ins for NFQUEUE and Scapy.
- The first 100 or so packets of a P2P match are not checked.
- Whether eFootball's anti-cheat objects to WinDivert is unknown.
- Per-flow state is maintained in process memory.
- A timing anomaly can have benign causes (network jitter, routing, congestion, game pauses).
- Dropping the packet that completes a detected interval may not prevent the underlying network event.
- This tool is not proof of cheating and is not guaranteed to improve gameplay.
