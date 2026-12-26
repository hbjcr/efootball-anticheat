# efootball-anticheat

Standalone experimental eFootball SLIP detector and packet blocker. This is a separate project from **efootball-monitor**; it intercepts packets directly through OS packet-filter drivers and does not need the Rust monitor to feed it traffic.

> **Experimental / use at your own risk.** Dropping packets can cause lag, match disruption, or disconnection. A detected SLIP-like timing anomaly is not proof that an opponent is cheating. Start in monitor-only mode, keep local/router management access available, and know how to disable interception before testing.

## Detection logic

The classifier examines inbound UDP payloads that start with two zero bytes and have a 16-bit big-endian sequence number in bytes 2–3. It unwraps sequence rollover, estimates expected timing at 54 frames/sec (about 18.52 ms per sequence step), and flags an absolute timing deviation of at least 40 ms. Intervals over 250 ms are treated as pauses/re-anchors, not flags. The packet arriving at the end of the anomalous interval is the candidate packet; the tool cannot retroactively drop an earlier packet.

## Repository layout

Run commands from the **root of this repository**, where `slip_blocker.py` and the `backends/` directory are both present:

- `slip_blocker.py` — shared classifier and command-line entry point
- `backends/windows_windivert.py` — Windows packet interception
- `backends/linux_nfqueue.py` — Linux Netfilter NFQUEUE interception
- `tests/` — classifier tests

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

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, either run `Set-ExecutionPolicy -Scope Process Bypass` in that terminal and activate again, or use Command Prompt and run `.venv\Scripts\activate.bat`.

### 4. Start in monitor-only mode first

From the repository root, in an **Administrator** terminal:

```powershell
python slip_blocker.py --backend windows --monitor-only --log-level info
```

The current Windows filter is `inbound and udp`, so it intercepts inbound UDP broadly while running. This may add overhead; close other network-heavy applications and test carefully. The tool only attempts SLIP classification for payloads with the expected prefix.

Watch the console for `SLIP` log lines. Stop with **Ctrl+C**. No packets should be intentionally dropped in monitor-only mode.

### 5. Enable blocking

After monitor-only behavior is understood, run:

```powershell
python slip_blocker.py --backend windows --log-level info
```

Detected candidate packets are dropped by default. Stop immediately with **Ctrl+C** if the game disconnects or network behavior becomes unstable. To return to monitoring, add `--monitor-only`.

### 6. Troubleshooting

- `ModuleNotFoundError: No module named 'backends'`: run from the standalone repository root; ensure the `backends` folder is alongside `slip_blocker.py`.
- `pydivert` import error: activate the virtual environment and reinstall with `python -m pip install -r requirements.txt`.
- Driver/access errors: run the terminal as Administrator and check the WinDivert/pydivert install notes for your Python and Windows version.
- No detections: the game may not be using the traffic/flow the prototype expects. No detections does not prove the feature is working or that no anomalies exist.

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

First identify the gaming PC's stable LAN IP and the actual eFootball UDP port(s) in use. Do **not** queue all forwarded UDP traffic. Replace `PC_IP`, `WAN_IF`, `LAN_IF`, and `GAME_UDP_PORT` below with your real values. This example queues inbound forwarded UDP traffic destined for that PC and port:

```bash
sudo iptables -I FORWARD 1 -i WAN_IF -o LAN_IF -p udp -d PC_IP --dport GAME_UDP_PORT -j NFQUEUE --queue-num 230 --queue-bypass
```

Example interface names vary (e.g. `eth0`, `wan0`, `br0`); confirm them before adding the rule. `--queue-bypass` allows traffic to continue if the userspace queue listener is absent. The rule only covers the specified destination port; actual game traffic may use dynamic ports or additional directions, so verify the traffic before expanding the rule.

### 4. Start in monitor-only mode

In a second terminal, from the repository root:

```bash
sudo .venv/bin/python slip_blocker.py --backend linux --queue-num 230 --monitor-only --log-level info
```

Keep the queue listener running while the firewall rule is active. Inspect logs during a test session. Stop the listener with **Ctrl+C**.

### 5. Enable blocking

Stop monitor-only mode and start the listener without that flag:

```bash
sudo .venv/bin/python slip_blocker.py --backend linux --queue-num 230 --log-level info
```

The backend drops packets classified as SLIP by default. Stop with **Ctrl+C** if the game or network becomes unstable.

### 6. Remove the firewall rule

Remove the same rule you added (substitute the same interface/IP/port values):

```bash
sudo iptables -D FORWARD -i WAN_IF -o LAN_IF -p udp -d PC_IP --dport GAME_UDP_PORT -j NFQUEUE --queue-num 230 --queue-bypass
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

## Command-line options

```text
python slip_blocker.py --help
--backend linux|windows     Select packet backend (auto-selected by OS if omitted)
--monitor-only              Log detected candidates but allow them
--log-level debug|info|warning|error
--queue-num 230             Linux NFQUEUE number
--filter FILTER             Backend-specific filter override (Windows WinDivert filter)
```

## Limitations

- Prototype; not yet validated against live eFootball sessions or every platform/driver version.
- Per-flow state is maintained in process memory.
- A timing anomaly can have benign causes (network jitter, routing, congestion, game pauses).
- Dropping the packet that completes a detected interval may not prevent the underlying network event.
- This tool is not proof of cheating and is not guaranteed to improve gameplay.
