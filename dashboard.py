"""Live terminal dashboard for the eFootball anti-cheat (rich-based).

Live regions that redraw in place (no scrolling):
  - Packets       : the raw arrival stream as  seq | delta | driver latency | decision, newest
                    arrival on top; delta = ms since the previous packet arrived; driver latency =
                    ms from the driver seeing the packet to the tool receiving it
  - Buffer        : the reorder buffer's live array — next expected seq, then each entry we have
                    (recently sent + currently held) as  seq | second | pkt(slot) | status,
                    with a gap/deadline note, so the reconstruction (and its mistakes) are visible.
                    Highest seq on top: held packets first, then delivered, newest to oldest
  - rx clock windows: the last few one-second windows as 54 cells, each an inbound packet's fate
                    (delivered / re-sequenced / held / filled / dropped), with the per-second rx rate
  - tx clock windows: the same, for the outbound stream to the opponent — each cell a sent packet
                    (delivered / suppressed), with the per-second tx rate. S = a packet the
                    --limit-outbound limiter trimmed; an absent slot (jitter, or the client didn't
                    produce one) is a plain '·'. A real outbound collapse shows as the tx count red.

Drawing runs in its own process, because a redraw takes ~10 ms or more of Python time and threads of one
process take turns: drawn from a thread, it delayed packets on their way to the game. The packet
loop only does cheap state updates; a small thread sends a copy of the state 8 times a second.
If rich is not installed the backend keeps the plain scrolling trace instead.
"""
import collections
import multiprocessing
import signal
import sys
import threading

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

REDRAWS = 8             # per second
# Python runs one thread at a time, and the packet loop can wait up to 5 ms (the default) for the thread
# that sends the state. Asking for the turn back after 0.1 ms keeps that wait short.
SWITCH_INTERVAL = 0.0001

GAME_RATE = 54          # nominal rate; real traffic jitters ~53–55/s around it (not a hard target)
NORMAL_FLOOR = 50       # at/above this a second is healthy jitter; below starts to look like a dip
COLLAPSE = 40           # below this the second has genuinely collapsed (manipulation/loss)
LANE = 56               # display lane width — leaves room for a legit 55/56-packet second

# fate key -> (symbol, rich style)
FATES = {
    "clean":      ("✓", "green"),
    "stall":      ("M", "bold yellow"),   # rx only: delivered, but late enough to be a micro-stall
    "reorder":    ("R", "yellow"),
    "hold":       ("H", "cyan"),
    "fill":       ("F", "magenta"),
    "drop":       ("✗", "red"),
    "suppressed": ("S", "red"),     # tx only: an outbound slot the tool/client did not send
    "pending":    ("·", "grey37"),
}

RX_LEGEND = "  ✓ delivered   M micro-stall   R re-sequenced   H held/late   F filled   ✗ dropped   · not yet"
TX_LEGEND = "  ✓ delivered   S suppressed   · not yet"


class Dashboard:
    def __init__(self, version="", flags="", trace_rows=14, clock_rows=6):
        self.version, self.flags = version, flags
        self.trace = collections.deque(maxlen=trace_rows)      # (seq, decision, delta_ms, latency_ms)
        self.alerts = collections.deque(maxlen=8)              # (text, context) recent warnings/events
        self.ctx_window = None                                 # latest rx second + seq, to stamp alerts
        self.ctx_seq = None
        self.buffer_next = None
        self.buffer_rows = []                                  # [(seq, second, slot, status, took_ms)]
        self.buffer_note = ""                                  # gap / deadline note under the array
        self.buffer_stats = ""
        self.buffer_held = 0                                   # packets currently waiting in the buffer
        self.buffer_cap = 0                                    # buffer capacity (max held)
        # Two independent per-second tracks: inbound (rx) packet fates and outbound (tx) packet fates.
        self.rx_clocks = collections.deque(maxlen=clock_rows)   # [[window, [fate,...], count]]
        self.tx_clocks = collections.deque(maxlen=clock_rows)
        self.rx_rate = self.tx_rate = None                     # packets in the last full second
        self.totals = ""
        self.match_type = None                                 # "P2P" / "C-S", None between matches
        self._lock = threading.Lock()
        self._process = None
        self._pipe = None
        self._thread = None
        self._stop = threading.Event()

    # ---- cheap, lock-guarded state updates (called from the packet loop) ----
    def add_trace(self, seq, decision, delta_ms=None, latency_ms=None):
        # delta_ms: arrival time minus the previous packet's (None for the first one)
        # latency_ms: from the driver stamping the packet to the tool receiving it
        with self._lock:
            self.trace.append((seq, decision, delta_ms, latency_ms))

    def set_buffer(self, next_seq, rows, note="", stats="", held=0, cap=0):
        # rows: [(seq, second, slot, status, took_ms)], newest/held last (render()
        # draws them in reverse, newest on top). note: a gap/deadline line
        # shown under the array. held/cap: how many packets are waiting now, and the capacity.
        with self._lock:
            self.buffer_next = next_seq
            self.buffer_rows = list(rows)
            self.buffer_note = note
            self.buffer_stats = stats
            self.buffer_held = held
            self.buffer_cap = cap

    def alert(self, text, ctx=None, replace=None):
        # Stamp with the live inbound position so the alert can be placed in time, unless ctx says
        # otherwise. replace: an alert returned earlier, to update where it stands. Returns the alert.
        with self._lock:
            if ctx is None:
                ctx = ""
            if not ctx and self.ctx_window is not None:
                ctx = f"sec {self.ctx_window}"
                if self.ctx_seq is not None:
                    ctx += f" · seq {self.ctx_seq}"
            entry = (text, ctx)
            for i, old in enumerate(self.alerts):
                if old is replace:
                    self.alerts[i] = entry
                    return entry
            if replace is None:                       # one that has scrolled off is not brought back
                self.alerts.append(entry)
            return entry

    @staticmethod
    def _rec(clocks, window, fate, count, seq):
        if not clocks or clocks[-1][0] != window:
            clocks.append([window, [], count, None, None])   # [window, fates, count, first, last]
        row = clocks[-1]
        row[1].append(fate)
        if count is not None:
            row[2] = count
        if seq is not None:
            if row[3] is None:
                row[3] = seq
            row[4] = seq

    @staticmethod
    def _set(clocks, window, count):
        for row in clocks:
            if row[0] == window:
                row[2] = count
                break

    def record(self, window, fate, count=None, seq=None):   # inbound (rx) packet fate
        with self._lock:
            self._rec(self.rx_clocks, window, fate, count, seq)
            self.ctx_window = window                          # context for stamping alerts
            if seq is not None:
                self.ctx_seq = seq

    def record_tx(self, window, fate, count=None, seq=None): # outbound (tx) packet fate
        with self._lock:
            self._rec(self.tx_clocks, window, fate, count, seq)

    def set_rate(self, window, rx, cln=None, tx=None):      # final inbound count for a window
        with self._lock:
            self.rx_rate = rx
            self._set(self.rx_clocks, window, rx)

    def set_tx_rate(self, window, tx):                      # final outbound count for a window
        with self._lock:
            self.tx_rate = tx
            if not tx and self.tx_clocks and self.tx_clocks[-1][0] < window:
                # Nothing sent that second (e.g. the game was closed): show it, or the old rows
                # would stay as if we were still sending.
                self.tx_clocks.append([window, [], 0, None, None])
            self._set(self.tx_clocks, window, tx)

    def set_match_type(self, match_type):
        with self._lock:
            self.match_type = match_type

    def set_totals(self, text):
        with self._lock:
            self.totals = text

    # ---- rendering ----
    def _clock_row(self, window, fates, count, first, last, label):
        # A completed window (count set) shows exactly the packets that arrived — 53/54/55 are all
        # normal jitter, so the shortfall-to-nominal is blank, never a "·" that reads as a dropped
        # packet. Only the still-filling window (count is None) shows "·" for slots not yet arrived.
        completed = count is not None
        line = Text(f"{int(window):>5}s ", style="bold")
        shown = fates[:LANE]
        for f in shown:
            sym, style = FATES.get(f, ("?", "white"))
            line.append(sym, style=style)
        pad = LANE - len(shown)
        if pad > 0:
            if completed:
                line.append(" " * pad)                       # just shy of nominal — not a miss
            else:
                dots = min(pad, max(0, GAME_RATE - len(shown)))
                line.append("·" * dots, style="grey37")      # still filling
                line.append(" " * (pad - dots))
        got = count if count is not None else len(fates)
        line.append(f"  {label} {got:>2}", style=self._rate_style(got))
        if first is not None and last is not None:           # first/last sequence this second covered
            line.append(f"  seq {first}–{last}", style="grey58")
        return line

    @staticmethod
    def _rate_style(rate):
        return "red" if rate < COLLAPSE else ("yellow" if rate < NORMAL_FLOOR else "white")

    def _clock_panel(self, clocks, label, legend, rate):
        # The title shows the last full second's rate; 0 when a stream stops, though no row is added.
        title = Text(f"{label} clock windows (")
        title.append("-/s" if rate is None else f"{rate}/s", style="" if rate is None else self._rate_style(rate))
        title.append(")")
        rows = Group(*[self._clock_row(w, f, c, fst, lst, label) for w, f, c, fst, lst in clocks]) \
            if clocks else Text("(waiting for a match)", style="grey37")
        return Panel(Group(rows, Text(legend, style="grey37")), title=title, title_align="left")

    # buffer-row status -> (symbol, style). "sent" = passed through untouched; the rest mark an
    # action the tool took on the packet.
    _BUF = {
        "sent":    ("✓ sent",       "green"),
        "hold":    ("H held-late",  "cyan"),      # a late (HOLD) packet delivered in order
        "reorder": ("R re-seq",     "yellow"),    # was held out of order, re-sequenced (corrected)
        "held":    ("⏳ holding",    "cyan"),      # still waiting for an earlier seq
        "fill":    ("F filled",     "magenta"),   # synthesised stand-in
        "drop":    ("✗ dropped",    "red"),
    }

    def render(self):
        with self._lock:
            # packets: raw arrival stream, seq + the engine's decision
            tt = Table(expand=False, show_edge=False, pad_edge=False, box=None, padding=(0, 2))
            tt.add_column("seq", justify="right", no_wrap=True)
            tt.add_column("delta", justify="right", no_wrap=True)
            tt.add_column("driver latency", justify="right", no_wrap=True)
            tt.add_column("decision", no_wrap=True)
            # Newest arrival first. Reversed, not sorted by seq: sorting would hide packets that
            # arrived out of order, and would pin old rows on top when the game's counter restarts.
            for seq, decision, delta, latency in reversed(self.trace):
                style = "white" if decision.lower().startswith("clean") else "yellow"
                tt.add_row(str(seq), "-" if delta is None else f"{delta:.2f}ms",
                           "-" if latency is None else f"{latency:.2f}ms", Text(decision, style=style))

            # reorder buffer: the live array we are ordering, with each entry's second + slot
            bt = Table(expand=False, show_edge=False, pad_edge=False, box=None, padding=(0, 2))
            bt.add_column("seq", justify="right", no_wrap=True)
            bt.add_column("second", justify="right", no_wrap=True)
            bt.add_column("pkt", justify="right", no_wrap=True)
            bt.add_column("status", no_wrap=True)
            bt.add_column("took", justify="right", no_wrap=True)
            if self.buffer_rows:
                for seq, second, slot, status, took in reversed(self.buffer_rows):   # highest seq first
                    sym, style = self._BUF.get(status, ("·", "grey37"))
                    took_s = "-" if took is None else f"{took:.2f}ms"
                    bt.add_row(str(seq),
                               "-" if second is None else str(second),
                               "-" if slot is None else str(slot),
                               Text(sym, style=style),
                               Text(took_s, style="grey58"))
            else:
                bt.add_row("-", "-", "-", Text("(empty — in order)", style="grey37"), "-")
            nxt = "-" if self.buffer_next is None else str(self.buffer_next)
            buf_head = Text("next → ", style="bold").append(nxt, style="bold green")
            size = f"{self.buffer_held}/{self.buffer_cap}" if self.buffer_cap else str(self.buffer_held)
            buf_head.append("      holding ", style="grey58").append(
                size, style=("bold yellow" if self.buffer_held else "grey58")).append(
                " packets", style="grey58")
            buf_body = [buf_head, bt]
            if self.buffer_note:
                buf_body.append(Text(self.buffer_note, style="bold red"))
            if self.buffer_stats:
                buf_body.append(Text(self.buffer_stats, style="grey37"))

            pkt_panel = Panel(tt, title="packets", title_align="left")
            buf_panel = Panel(Group(*buf_body), title="buffer", title_align="left")
            rx_panel = self._clock_panel(self.rx_clocks, "rx", RX_LEGEND, self.rx_rate)
            tx_panel = self._clock_panel(self.tx_clocks, "tx", TX_LEGEND, self.tx_rate)

            def _alert_line(entry):
                text, ctx = entry if isinstance(entry, tuple) else (entry, "")
                line = Text(text, style="bold yellow")
                if ctx:
                    line.append(f"   [{ctx}]", style="grey58")
                return line
            alerts = Group(*[_alert_line(a) for a in self.alerts]) if self.alerts \
                else Text("(none)", style="grey37")

            stamp = __import__("time").strftime("%H:%M:%S")
            header = Text(f"{stamp}  ", style="grey58")
            header.append(f"eFootball anti-cheat {self.version}  ", style="bold white")
            if self.match_type:
                header.append(self.match_type, style="bold green")
            else:
                header.append("waiting for a match", style="grey58")
            header.append(f"  {self.flags}", style="grey58")
            return Group(
                header,
                self._two_up(pkt_panel, buf_panel),     # packets | buffer, side by side
                self._two_up(rx_panel, tx_panel),       # rx | tx clock windows, side by side
                Panel(alerts, title="alerts", title_align="left"),
                Text(self.totals, style="grey58"),
            )

    @staticmethod
    def _two_up(left, right):
        """Place two renderables side by side, each taking half the width."""
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(ratio=1)
        grid.add_column(ratio=1)
        grid.add_row(left, right)
        return grid

    def render_str(self, width=100):
        """Render once to a plain string (for tests / non-terminal use)."""
        con = Console(width=width, file=__import__("io").StringIO(), force_terminal=False)
        con.print(self.render())
        return con.file.getvalue()

    # ---- live drawing (a separate process; no-op when not a real terminal) ----
    # The fields a redraw needs. The packet process sends them; the drawing process fills them in.
    _VIEW = ("trace", "alerts", "buffer_next", "buffer_rows", "buffer_note", "buffer_stats", "buffer_held",
             "buffer_cap", "rx_clocks", "tx_clocks", "rx_rate", "tx_rate", "totals", "match_type", "version", "flags")

    def snapshot(self):
        with self._lock:
            view = {name: getattr(self, name) for name in self._VIEW}
            for name in ("trace", "alerts", "buffer_rows"):
                view[name] = list(view[name])
            for name in ("rx_clocks", "tx_clocks"):         # rows are edited in place: copy them too
                view[name] = [[row[0], list(row[1]), *row[2:]] for row in view[name]]
        return view

    def start(self):
        if not Console().is_terminal:
            return self                       # headless (piped/redirected/tests): keep state only
        self._old_switch = sys.getswitchinterval()
        sys.setswitchinterval(SWITCH_INTERVAL)
        ctx = multiprocessing.get_context("spawn")
        receiver, self._pipe = ctx.Pipe(duplex=False)
        self._process = ctx.Process(target=_draw, args=(receiver,), name="dashboard", daemon=True)
        self._process.start()
        receiver.close()                      # only the drawing process reads; lets us notice if it dies
        self._thread = threading.Thread(target=self._publish, name="dashboard", daemon=True)
        self._thread.start()
        return self

    def _publish(self):
        try:
            while not self._stop.wait(1 / REDRAWS):
                # Windows doesn't report a broken pipe if the process died before it opened its end.
                if not self._process.is_alive():
                    return
                self._pipe.send(self.snapshot())
            self._pipe.send(None)             # tells it to leave the full-screen view
        except (OSError, ValueError):
            pass                              # the drawing process is gone; packets keep flowing

    def stop(self):
        self._stop.set()
        if self._process is None:
            return
        self._thread.join(timeout=1)
        self._process.join(timeout=2)
        if self._process.is_alive():
            self._process.terminate()
        if not self._thread.is_alive():       # never close it under a send in progress
            self._pipe.close()
        sys.setswitchinterval(self._old_switch)


def _draw(pipe):
    """The drawing process: show the newest snapshot until told to stop or the tool goes away."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)            # Ctrl+C is the packet process's to handle
    view = Dashboard()
    with Live(view.render(), auto_refresh=False, screen=True) as live:
        while True:
            try:
                state = pipe.recv()
                while state is not None and pipe.poll():    # fell behind: skip to the newest
                    state = pipe.recv()
            except (EOFError, OSError):
                return
            if state is None:
                return
            view.__dict__.update(state)
            try:
                live.update(view.render(), refresh=True)
            except Exception:
                pass                                        # e.g. mid-resize; the next one redraws
