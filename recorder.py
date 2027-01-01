"""Saves the traffic the tool sees to a .pcap file (--record), like efootball-monitor --record.

Packets are written exactly as they arrived, before any blocking, repair or limiting. The packet
loop only puts them in a queue; a separate thread does the writing, so a slow disk can't delay them.
"""
import logging, pathlib, queue, statistics, struct, threading, time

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
        self._timings = queue.SimpleQueue()     # see add_timing
        self._timing_file = None
        self._waits, self._totals = [], []       # ms per game packet: driver -> tool, driver -> finished
        self._slowest = (0.0, 0.0)               # (ms, time) of the longest wait for the tool
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._write, name="recorder", daemon=True)
        self._thread.start()

    def add(self, seconds, raw, ports=()):
        """Queue one IP packet. seconds: wall-clock arrival time."""
        if self.failed or not SKIP_PORTS.isdisjoint(ports): return
        self._queue.put((seconds, bytes(raw)))

    def add_timing(self, driver, received, finished, inbound, size):
        """One game packet's times (time of day): stamped by the driver, received by the tool, and
        finished with (sent on, or held or dropped). Saved as a .timing.csv next to the recording."""
        if not self.failed: self._timings.put((driver, received, finished, inbound, size))

    def _drain_timings(self):
        rows = []
        while True:
            try: driver, received, finished, inbound, size = self._timings.get_nowait()
            except queue.Empty: break
            wait, total = (received - driver) * 1000, (finished - driver) * 1000
            self._waits.append(wait); self._totals.append(total)
            if wait > self._slowest[0]: self._slowest = (wait, driver)
            rows.append(f"{self._clock(driver)},{self._clock(received)},{self._clock(finished)},"
                        f"{wait:.3f},{total:.3f},{'in' if inbound else 'out'},{size}\n")
        if rows:
            if self._timing_file is None:
                self._timing_file = open(self.path.with_suffix(".timing.csv"), "w", encoding="ascii")
                self._timing_file.write("driver_time,tool_received,tool_finished,wait_ms,total_ms,direction,bytes\n")
            self._timing_file.write("".join(rows))
            self._timing_file.flush()

    @staticmethod
    def _clock(seconds):
        micros = round(seconds * 1e6)
        return time.strftime("%H:%M:%S", time.localtime(micros // 1_000_000)) + f".{micros % 1_000_000:06d}"

    def _drain(self):
        self._drain_timings()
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
        if self._timing_file:
            self._timing_file.close()
            logging.info("Driver to tool: typical %.2f ms, slowest %.2f ms at %s · driver to finished: typical "
                         "%.2f ms, slowest %.2f ms (%s)", statistics.median(self._waits), self._slowest[0],
                         self._clock(self._slowest[1])[:8], statistics.median(self._totals), max(self._totals),
                         self.path.with_suffix(".timing.csv").name)
