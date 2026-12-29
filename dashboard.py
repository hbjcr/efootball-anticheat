"""Live terminal dashboard for the eFootball anti-cheat (rich-based).

Three live regions that redraw in place (no scrolling):
  - Packet trace  : the most recent packets as  seq | action (elapsed) | sent-to-game
  - Reorder buffer: the next expected sequence + the sorted held queue (seq -> waited ms),
                    so reorders slotting into place, HOLD/SLIP holds and synthesised fills are visible live
  - Clock windows : the last few one-second windows as 54 cells, each cell one inbound packet's
                    fate, with the per-second rx (inbound recv) and tx (outbound sent) rates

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
    "clean":   ("✓", "green"),
    "reorder": ("R", "yellow"),
    "hold":    ("H", "cyan"),
    "fill":    ("F", "magenta"),
    "drop":    ("✗", "red"),
    "pending": ("·", "grey37"),
}


class Dashboard:
    def __init__(self, version="", flags="", trace_rows=14, clock_rows=6):
        self.version, self.flags = version, flags
        self.trace = collections.deque(maxlen=trace_rows)      # (seq, action, sent)
        self.alerts = collections.deque(maxlen=6)              # recent warnings / match events
        self.buffer_next = None
        self.buffer_held = []                                  # [(seq, waited_ms)]
        self.buffer_stats = ""
        self.clocks = collections.deque(maxlen=clock_rows)     # [[window, [fate,...], rx, cln, tx]]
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

    def record(self, window, fate, rx=None, cln=None, tx=None):
        with self._lock:
            if not self.clocks or self.clocks[-1][0] != window:
                self.clocks.append([window, [], rx, cln, tx])
            row = self.clocks[-1]
            row[1].append(fate)
            if rx is not None:
                row[2], row[3] = rx, cln
            if tx is not None:
                row[4] = tx

    def set_rate(self, window, rx, cln, tx=None):
        with self._lock:
            for row in self.clocks:
                if row[0] == window:
                    row[2], row[3] = rx, cln
                    if tx is not None:
                        row[4] = tx
                    break

    def set_totals(self, text):
        with self._lock:
            self.totals = text

    # ---- rendering ----
    def _clock_row(self, window, fates, rx, cln, tx=None):
        line = Text(f"{int(window):>5}s ", style="bold")
        for f in fates[:GAME_RATE]:
            sym, style = FATES.get(f, ("?", "white"))
            line.append(sym, style=style)
        for _ in range(GAME_RATE - len(fates)):
            sym, style = FATES["pending"]
            line.append(sym, style=style)
        got = rx if rx is not None else len(fates)
        line.append(f"  rx {got}/{GAME_RATE}", style=("red" if got < 40 else "white"))
        if tx is not None:
            line.append(f"  tx {tx}/{GAME_RATE}", style=("red" if tx < 40 else "white"))
        return line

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

            clock = Group(*[self._clock_row(*row) for row in self.clocks]) if self.clocks \
                else Text("(waiting for a match)", style="grey37")

            alerts = Group(*[Text(a, style="bold yellow") for a in self.alerts]) if self.alerts \
                else Text("(none)", style="grey37")

            header = Text(f"eFootball anti-cheat {self.version}   {self.flags}", style="bold white")
            legend = Text("  ✓ delivered   R re-sequenced   H held/late   F filled   ✗ dropped   · not yet",
                          style="grey37")
            return Group(
                header,
                Panel(tt, title="packets", title_align="left", height=min(len(self.trace) + 4, 18)),
                Panel(bt, title="reorder buffer", title_align="left"),
                Panel(Group(clock, legend), title="clock windows (54/s)", title_align="left"),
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
