"""Saves the traffic the tool sees to a .pcap file (--record), like efootball-monitor --record.

Packets are written exactly as they arrived, before any blocking, repair or limiting. The packet
loop only puts them in a queue; a separate thread does the writing, so a slow disk can't delay them.
"""
import logging, pathlib, queue, struct, threading

LINKTYPE_RAW = 101      # each record starts at the IP header
FLUSH_EVERY = 0.5       # seconds; closing the window loses at most this much
# The same UDP noise efootball-monitor leaves out of its recordings: DNS, NTP, mDNS, NetBIOS...
SKIP_PORTS = frozenset((53, 123, 137, 5353, 8000, 12345, 12346))


def free_path(path):
    """path, or "name-2.pcap", "name-3.pcap"... so that a new recording never replaces an old one."""
    path = candidate = pathlib.Path(path)
    n = 2
    while candidate.exists():
        candidate = path.with_name(f"{path.stem}-{n}{path.suffix}")
        n += 1
    return candidate


class Recorder:
    def __init__(self, path):
        self.path = free_path(path)
        try: self._file = open(self.path, "xb")
        except OSError as e: raise SystemExit(f"Cannot record to {self.path}: {e.strerror}")
        self.packets = 0
        self.failed = False
        self._file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_RAW))
        self._queue = queue.SimpleQueue()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._write, name="recorder", daemon=True)
        self._thread.start()

    def add(self, seconds, raw, ports=()):
        """Queue one IP packet. seconds: wall-clock arrival time."""
        if self.failed or not SKIP_PORTS.isdisjoint(ports): return
        self._queue.put((seconds, bytes(raw)))

    def _drain(self):
        out = []
        while True:
            try: seconds, raw = self._queue.get_nowait()
            except queue.Empty: break
            micros = round(seconds * 1e6)
            out.append(struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000, len(raw), len(raw)) + raw)
        if out:
            self._file.write(b"".join(out))
            self._file.flush()
            self.packets += len(out)

    def _write(self):
        try:
            while not self._stop.wait(FLUSH_EVERY): self._drain()
            self._drain()
        except (OSError, ValueError, struct.error) as e:
            self.failed = True      # e.g. disk full: stop recording, keep the match running
            logging.warning("recording stopped after %d packets: %s", self.packets, e)

    def close(self):
        self._stop.set()
        self._thread.join(timeout=5)
        try: self._file.close()
        except OSError: pass
        if not self.packets and not self.failed:
            self.path.unlink(missing_ok=True)       # e.g. the driver did not open: leave no empty file
            logging.info("Nothing was recorded.")
            return
        logging.info("Recording %s: %s (%d packets)", "incomplete" if self.failed else "saved",
                     self.path.resolve(), self.packets)
