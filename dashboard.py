"""Live terminal dashboard for the eFootball anti-cheat (rich-based).

Three live regions that redraw in place (no scrolling):
  - Packet trace  : the most recent packets as  seq | action (elapsed) | sent-to-game
  - Reorder buffer: the next expected sequence + the sorted held queue (seq -> waited ms),
                    so reorders slotting into place, HOLD/SLIP holds and synthesised fills are visible live
  - rx clock windows: the last few one-second windows as 54 cells, each an inbound packet's fate
                    (delivered / re-sequenced / held / filled / dropped), with the per-second rx rate
  - tx clock windows: the same, for the outbound stream to the opponent — each cell a sent packet
                    (delivered / suppressed), with the per-second tx rate. A stalled client (its
                    inbound starved a beat earlier) shows here as suppressed/▯ outbound slots

Rendering runs on a background thread; the packet loop only does cheap state updates, so the
hot path stays off the renderer. State updates are lock-guarded and never raise into the loop.
If rich is not installed the backend keeps the plain scrolling trace instead.
"""
import collections
import threading

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

GAME_RATE = 54

# fate key -> (symbol, rich style)
FATES = {
    "clean":      ("✓", "green"),
    "reorder":    ("R", "yellow"),
    "hold":       ("H", "cyan"),
    "fill":       ("F", "magenta"),
    "drop":       ("✗", "red"),
    "suppressed": ("S", "red"),     # tx only: an outbound slot the tool/client did not send
    "pending":    ("·", "grey37"),
}

RX_LEGEND = "  ✓ delivered   R re-sequenced   H held/late   F filled   ✗ dropped   · not yet"
TX_LEGEND = "  ✓ delivered   S suppressed   · not yet"


class Dashboard:
    def __init__(self, version="", flags="", trace_rows=14, clock_rows=6):
        self.version, self.flags = version, flags
        self.trace = collections.deque(maxlen=trace_rows)      # (seq, action, sent)
        self.alerts = collections.deque(maxlen=6)              # recent warnings / match events
        self.buffer_next = None
        self.buffer_held = []                                  # [(seq, waited_ms)]
        self.buffer_stats = ""
        # Two independent per-second tracks: inbound (rx) packet fates and outbound (tx) packet fates.
        self.rx_clocks = collections.deque(maxlen=clock_rows)   # [[window, [fate,...], count]]
        self.tx_clocks = collections.deque(maxlen=clock_rows)
        self.totals = ""
        self._lock = threading.Lock()
        self._live = None
        self._thread = None
        self._stop = threading.Event()

    # ---- cheap, lock-guarded state updates (called from the packet loop) ----
    def add_trace(self, seq, action, sent):
        with self._lock:
            self.trace.append((seq, action, sent))

    def set_buffer(self, next_seq, held, stats=""):
        with self._lock:
            self.buffer_next, self.buffer_held, self.buffer_stats = next_seq, list(held), stats

    def alert(self, text):
        with self._lock:
            self.alerts.append(text)

    @staticmethod
    def _rec(clocks, window, fate, count):
        if not clocks or clocks[-1][0] != window:
            clocks.append([window, [], count])
        row = clocks[-1]
        row[1].append(fate)
        if count is not None:
            row[2] = count

    @staticmethod
    def _set(clocks, window, count):
        for row in clocks:
            if row[0] == window:
                row[2] = count
                break

    def record(self, window, fate, count=None):            # inbound (rx) packet fate
        with self._lock:
            self._rec(self.rx_clocks, window, fate, count)

    def record_tx(self, window, fate, count=None):          # outbound (tx) packet fate
        with self._lock:
            self._rec(self.tx_clocks, window, fate, count)

    def set_rate(self, window, rx, cln=None, tx=None):      # final inbound count for a window
        with self._lock:
            self._set(self.rx_clocks, window, rx)

    def set_tx_rate(self, window, tx):                      # final outbound count for a window
        with self._lock:
            self._set(self.tx_clocks, window, tx)

    def set_totals(self, text):
        with self._lock:
            self.totals = text

    # ---- rendering ----
    def _clock_row(self, window, fates, count, label):
        line = Text(f"{int(window):>5}s ", style="bold")
        for f in fates[:GAME_RATE]:
            sym, style = FATES.get(f, ("?", "white"))
            line.append(sym, style=style)
        for _ in range(GAME_RATE - len(fates)):
            sym, style = FATES["pending"]
            line.append(sym, style=style)
        got = count if count is not None else len(fates)
        line.append(f"  {label} {got}/{GAME_RATE}", style=("red" if got < 40 else "white"))
        return line

    def _clock_panel(self, clocks, label, legend, title):
        rows = Group(*[self._clock_row(w, f, c, label) for w, f, c in clocks]) if clocks \
            else Text("(waiting for a match)", style="grey37")
        return Panel(Group(rows, Text(legend, style="grey37")), title=title, title_align="left")

    def render(self):
        with self._lock:
            tt = Table(expand=True, show_edge=False, pad_edge=False, box=None)
            tt.add_column("seq", justify="right", no_wrap=True)
            tt.add_column("diagnosis", no_wrap=True)
            tt.add_column("→ sent to game")
            for seq, action, sent in self.trace:
                style = "red" if "DROP" in sent else ("yellow" if action not in ("clean", "") else "white")
                tt.add_row(str(seq), Text(action, style=style), sent)

            bt = Table.grid(padding=(0, 2))
            bt.add_column(justify="right"); bt.add_column()
            nxt = "-" if self.buffer_next is None else str(self.buffer_next)
            bt.add_row(Text("next", style="bold"), Text(nxt, style="bold green"))
            if self.buffer_held:
                for seq, waited in self.buffer_held:
                    bt.add_row(str(seq), Text(f"held {waited:.0f}ms", style="cyan"))
            else:
                bt.add_row("", Text("(queue empty — in order)", style="grey37"))
            if self.buffer_stats:
                bt.add_row(Text("", style=""), Text(self.buffer_stats, style="grey37"))

            rx_panel = self._clock_panel(self.rx_clocks, "rx", RX_LEGEND, "rx clock windows (54/s)")
            tx_panel = self._clock_panel(self.tx_clocks, "tx", TX_LEGEND, "tx clock windows (54/s)")

            alerts = Group(*[Text(a, style="bold yellow") for a in self.alerts]) if self.alerts \
                else Text("(none)", style="grey37")

            header = Text(f"eFootball anti-cheat {self.version}   {self.flags}", style="bold white")
            return Group(
                header,
                Panel(tt, title="packets", title_align="left", height=min(len(self.trace) + 4, 18)),
                Panel(bt, title="reorder buffer", title_align="left"),
                rx_panel,
                tx_panel,
                Panel(alerts, title="alerts", title_align="left"),
                Text(self.totals, style="grey58"),
            )

    def render_str(self, width=100):
        """Render once to a plain string (for tests / non-terminal use)."""
        con = Console(width=width, file=__import__("io").StringIO(), force_terminal=False)
        con.print(self.render())
        return con.file.getvalue()

    # ---- live loop (background thread; no-op when not a real terminal) ----
    def start(self):
        if not Console().is_terminal:
            return self                       # headless (piped/redirected/tests): keep state only
        self._live = Live(self.render(), refresh_per_second=8, screen=True, transient=False)
        self._live.start()
        self._thread = threading.Thread(target=self._loop, name="dashboard", daemon=True)
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.wait(1 / 8):
            try:
                self._live.update(self.render())
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
        if self._live:
            try:
                self._live.stop()
            except Exception:
                pass
