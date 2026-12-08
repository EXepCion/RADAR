"""Outlook-style "Reminders" window listing all active security alerts.

One row is one decision (see radar.ui.story): an alert stands for its earlier steps and its earlier alerts of the same
rule that are still open, with up to two lines under its title - what it follows on from, and how often the same came
before. Dismiss, Snooze and the details' buttons act on everything a row stands for."""
from __future__ import annotations

import logging
import time
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk
from typing import TYPE_CHECKING, Any

from PIL import ImageTk

from .. import timefmt
from ..alerts import ACTIVE, Alert
from ..plugin_api import Severity
from . import icons, story, theme
from .details import DetailsWindow
from .cardtable import CardTable
from .parts import Hint
from .theme import px

if TYPE_CHECKING:  # pragma: no cover
    from ..app import App

log = logging.getLogger(__name__)

SNOOZE_CHOICES: list[tuple[str, int]] = [
    ("5 minutes", 5), ("10 minutes", 10), ("15 minutes", 15), ("30 minutes", 30), ("1 hour", 60),
    ("2 hours", 120), ("4 hours", 240), ("8 hours", 480), ("1 day", 1440), ("2 days", 2880), ("1 week", 10080),
]


SUMMARY_LINES = 2  # (the rest is one click away: Open item)
NEW_ROW_BG = theme.LIGHT["new_row"]  # unseen reminders: bold on light blue (like unread mail)
ATTENTION_BG = theme.LIGHT["attention"]  # header blink colour while waiting for the user (light palette)
FOCUS_GRACE_SECONDS = 1.5  # focus gained right after showing is not a user interaction
ELLIPSIS = "…"
ROW_HEIGHTS = (36, 54, 74)  # px (before scaling) of a row with no, one, two lines under its title


def fit_lines(text: str, font: tkfont.Font, width: int, max_lines: int) -> str:
    """Word-wrap ``text`` to ``width`` pixels and cut it to ``max_lines`` lines, ending with '…' if shortened."""
    lines: list[str] = []
    words = (text or "").split()
    current = ""
    i = 0
    while i < len(words):
        word = words[i]
        candidate = f"{current} {word}" if current else word
        if font.measure(candidate) <= width:
            current, i = candidate, i + 1
            continue
        if not current:  # a single word wider than the line (IPv6, URL ...): hard-break it
            cut = len(word)
            while cut > 1 and font.measure(word[:cut]) > width:
                cut -= 1
            lines.append(word[:cut])
            words[i] = word[cut:]
        else:
            lines.append(current)
            current = ""
        if len(lines) == max_lines:
            break
    if current and len(lines) < max_lines:
        lines.append(current)
        current = ""
    truncated = i < len(words) or bool(current)
    if truncated and lines:
        last = lines[-1]
        while last and font.measure(last + ELLIPSIS) > width:
            last = last[:-1]
        lines[-1] = timefmt.keep_whole(last.rstrip(" ,.;:") + ELLIPSIS)  # (never a time without its zone)
    return "\n".join(lines[:max_lines])


class ReminderWindow:
    def __init__(self, root: tk.Tk, app: "App"):
        self.root = root
        self.app = app
        self._images: dict[str, ImageTk.PhotoImage] = {}
        self._alerts: dict[str, Alert] = {}
        self._details: dict[int, DetailsWindow] = {}
        self._members: dict[str, list[Alert]] = {}   # row -> the open alerts it stands for (its own first)
        self._when: dict[str, Any] = {}              # row -> the time it shows
        self._notes: dict[str, str] = {}             # row -> the lines under its title
        self._placed = False
        self._tick_job: str | None = None
        self._attention = False
        self._attention_since = 0.0
        self._blink_job: str | None = None

        top = self.top = tk.Toplevel(root, background=theme.color("window"))
        top.withdraw()
        top.title("Reminders")
        top.geometry(f"{px(680)}x{px(520)}")
        top.minsize(px(520), px(400))
        theme.on_rescale(self._rescaled)
        top.iconphoto(False, self._img("bell32", icons.bell(32)), self._img("bell16", icons.bell(16)))
        top.protocol("WM_DELETE_WINDOW", self.hide)
        top.bind("<Delete>", lambda _e: self.dismiss_selected())
        top.bind("<Return>", lambda _e: self.open_selected())
        top.bind("<Escape>", lambda _e: self.hide())
        theme.keep_clear_of(lambda: self.top)  # windows opened while this one shows go beside it or above it
        # any click / key / activation by the user ends the "attention" state (flashing, blinking header)
        top.bind("<ButtonPress>", lambda _e: self.stop_attention(), add="+")
        top.bind("<KeyPress>", lambda _e: self.stop_attention(), add="+")
        top.bind("<FocusIn>", lambda _e: self.stop_attention(from_focus=True), add="+")
        self._build()

    # --------------------------------------------------------------- build
    def _img(self, name: str, pil_image) -> ImageTk.PhotoImage:
        if name not in self._images:
            self._images[name] = ImageTk.PhotoImage(pil_image, master=self.root)
        return self._images[name]

    def _build(self) -> None:
        top = self.top
        # the named fonts themselves: a copy (Font(font=...)) gets its size in whole points - at some scalings a few
        # per cent off what everything else is drawn in (see theme.underlined)
        self._f_title = tkfont.nametofont(theme.FONT_BOLD, root=self.root)
        self._f_body = tkfont.nametofont(theme.FONT, root=self.root)
        self._f_caption = tkfont.nametofont(theme.FONT_CAPTION, root=self.root)
        title_h, body_h = self._f_title.metrics("linespace"), self._f_body.metrics("linespace")
        caption_h = self._f_caption.metrics("linespace")
        # Fixed height: 1 title line + 1 info line + SUMMARY_LINES summary lines (the list must not jump).
        height = px(16) + title_h + px(2) + caption_h + px(10) + SUMMARY_LINES * body_h + px(18)
        holder = ttk.Frame(top, padding=(px(12), px(12), px(12), 0))
        holder.pack(fill="x")
        card_bg = theme.color("card")
        header = self.header = tk.Frame(holder, background=card_bg, height=height, highlightthickness=0,
                                        highlightbackground=theme.color("border"), highlightcolor=theme.color("border"))
        header.pack(fill="x")
        header.grid_propagate(False)
        # created with its image so width/height are pixels (Tk uses characters for text-only labels)
        self.h_icon = tk.Label(header, background=card_bg, image=self._img("badge", icons.badge(Severity.INFO, px(36))),
                               width=px(36), height=px(36))
        self.h_icon.grid(row=0, column=0, rowspan=3, sticky="n", padx=(px(16), px(14)), pady=px(16))
        flat = dict(bd=0, padx=0, pady=0, highlightthickness=0, background=card_bg)  # measured text == drawn text
        self.h_title = tk.Label(header, font=self._f_title, foreground=theme.color("text"), anchor="w",
                                justify="left", **flat)
        self.h_title.grid(row=0, column=1, sticky="ew", pady=(px(16), px(2)), padx=(0, px(16)))
        self.h_when = tk.Label(header, foreground=theme.color("muted"), font=self._f_caption, anchor="w", **flat)
        self.h_when.grid(row=1, column=1, sticky="ew", padx=(0, px(16)))
        self.h_summary = tk.Label(header, font=self._f_body, foreground=theme.color("text"), anchor="nw",
                                  justify="left", **flat)
        self.h_summary.grid(row=2, column=1, sticky="new", pady=(px(10), 0), padx=(0, px(16)))
        # (each of the three has its fixed room: what is cut off there can be read by pointing at it)
        for part, label in enumerate((self.h_title, self.h_when, self.h_summary)):
            Hint((label,), lambda part=part, label=label: self._header_whole(part, label), wrap=px(520))
        header.columnconfigure(1, weight=1)
        self._text_width = px(520)
        self._header_text = ("", "", "")
        header.bind("<Configure>", self._on_header_resize)

        bottom = ttk.Frame(top, padding=(px(12), px(10), px(12), px(12)))
        bottom.pack(side="bottom", fill="x")
        row1 = ttk.Frame(bottom)
        row1.pack(fill="x")
        ttk.Button(row1, text="Dismiss all", command=self.dismiss_all).pack(side="left")
        ttk.Button(row1, text="Dismiss", style="Accent.TButton", command=self.dismiss_selected).pack(side="right")
        ttk.Button(row1, text="Open item", command=self.open_selected).pack(side="right", padx=(0, px(6)))
        row2 = ttk.Frame(bottom)
        row2.pack(fill="x", pady=(px(10), 0))
        ttk.Label(row2, text="Remind me again in", style="Muted.TLabel").pack(side="left", padx=(0, px(8)))
        default = str(self.app.cfg.get("general", "default_snooze", default="15 minutes"))
        labels = [c[0] for c in SNOOZE_CHOICES]
        self.snooze_var = tk.StringVar(value=default if default in labels else "15 minutes")
        ttk.Combobox(row2, textvariable=self.snooze_var, values=labels, state="readonly").pack(
            side="left", fill="x", expand=True)
        ttk.Button(row2, text="Snooze", command=self.snooze_selected).pack(side="right", padx=(px(8), 0))

        body = ttk.Frame(top, padding=(px(12), px(10), px(12), 0))
        body.pack(fill="both", expand=True)
        self._dots: dict[str, ImageTk.PhotoImage] = {}  # row -> the dot in the colour of its severity
        self.tree = CardTable(body, ["subject", "severity", "occurred"], selectmode="extended")
        self.tree.heading("subject", text="Subject", anchor="w")
        self.tree.heading("severity", text="Severity", anchor="w")
        self.tree.heading("occurred", text="Occurred", anchor="w")
        self.tree.column("subject", width=px(360), stretch=True)
        self.tree.column("severity", width=px(120), stretch=False)
        self.tree.column("occurred", width=px(140), stretch=False)
        self.tree.image_of("subject", self._dots.get)
        self.tree.note_of("subject", lambda iid: self._notes.get(iid, ""), span=True)
        self.tree.pack(fill="both", expand=True)
        self._f_bold = theme.FONT_TABLE_BOLD
        self.tree.tag_configure("new", font=self._f_bold, background=theme.color("new_row"))
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._update_header())
        self.tree.bind("<Double-1>", lambda _e: self.open_selected())
        # only real user navigation marks a reminder as seen (programmatic selection on refresh does not)
        self.tree.bind("<ButtonRelease-1>", lambda _e: self.mark_selected_seen())
        for key in ("Up", "Down", "Prior", "Next", "Home", "End"):
            self.tree.bind(f"<KeyRelease-{key}>", lambda _e: self.mark_selected_seen())

    # -------------------------------------------------------------- state
    def _selected(self) -> list[Alert]:
        """The open alerts of the selected rows (a row stands for its alert and what that alert stands for)."""
        found: dict[int, Alert] = {}
        for i in self.tree.selection():
            for a in self._members.get(i, ()):
                found.setdefault(a.id, a)
        return list(found.values())

    def _selected_rows(self) -> list[str]:
        return [i for i in self.tree.selection() if i in self._members]

    def _update_header(self) -> None:
        rows = self._selected_rows()
        alert = self._alerts.get(rows[0]) if rows else None
        if alert is None:
            self.h_icon.configure(image=self._img("badge", icons.badge(Severity.INFO, px(36))))
            self._set_header_text("No reminders", "", "")
            return
        # The header says what the selected row does not: the whole title, the exact time, what happened. How bad
        # it is and what it follows on from stand in the row (and in the icon's colour) - not here again.
        sev = alert.severity
        self.h_icon.configure(image=self._img(f"badge-{sev.name}", icons.badge(sev, px(36))))
        when = theme.local_time(alert.occurred_at or alert.first_seen, "%a %d.%m. %H:%M")
        summary = alert.summary
        if len(rows) > 1:
            summary = f"{len(rows)} rows selected. " + summary
        self._set_header_text(alert.title, when, summary)

    def _header_whole(self, part: int, label: tk.Label) -> str:
        """The whole of a header text that is shown shortened ('' where all of it is shown)."""
        whole = self._header_text[part] if part < len(self._header_text) else ""
        return whole if str(label.cget("text")).endswith(ELLIPSIS) and not whole.endswith(ELLIPSIS) else ""

    def _set_header_text(self, title: str, when: str, summary: str) -> None:
        """Fit the texts into the fixed header: one line each for title/info, SUMMARY_LINES for the summary."""
        self._header_text = (title, when, summary)
        width = self._text_width
        self.h_title.configure(text=fit_lines(title, self._f_title, width, 1))
        self.h_when.configure(text=fit_lines(when, self._f_caption, width, 1))
        self.h_summary.configure(text=fit_lines(summary, self._f_body, width, SUMMARY_LINES))

    def _on_header_resize(self, event: tk.Event) -> None:
        width = max(px(150), event.width - px(16 + 14 + 36 + 16 + 8))  # icon column, paddings, safety margin
        if width != self._text_width:
            self._text_width = width
            self._set_header_text(*self._header_text)

    def _rows(self, alerts: list[Alert]) -> list[story.Row]:
        """What the list shows: one row per decision, most urgent first (see radar.ui.story.rows)."""
        try:
            return story.rows(self.app.alerts, alerts)
        except Exception:  # noqa: BLE001 - the reminders must come up whatever happens to reading the stories
            log.exception("What the reminders stand for could not be worked out")
            return sorted((story.Row(a, [a]) for a in alerts),
                          key=lambda r: (-int(r.severity), -r.score, -r.when.timestamp()))

    def refresh(self) -> None:
        alerts = self.app.alerts.active()
        previous = set(self.tree.selection())
        self.tree.delete(*self.tree.get_children())
        self._alerts, self._members, self._when, self._notes = {}, {}, {}, {}
        self._dots.clear()
        rows = self._rows(alerts)
        self.tree.set_row_height(ROW_HEIGHTS[min(2, max((len(r.notes) for r in rows), default=0))])
        for row in rows:
            iid = str(row.lead.id)
            sev, score = row.severity, row.score
            self._alerts[iid] = row.lead  # (the alert a row is shown by: the latest step)
            self._members[iid] = row.members
            self._when[iid] = row.when
            self._notes[iid] = "\n".join(row.notes)
            self._dots[iid] = self._img(f"dot-{sev.name}", icons.severity_dot(sev, px(16)))
            self.tree.insert("", "end", iid=iid,
                             values=(row.lead.title, f"{sev.label} · {score}" if score else sev.label,
                                     theme.humanize(self._when[iid])),
                             tags=("new",) if row.unseen else ())
        first = self.tree.get_children()
        keep = [i for i in previous if i in self._alerts] or (list(first[:1]) if first else [])
        if keep:
            self.tree.selection_set(keep)
            self.tree.focus(keep[0])
            self.tree.see(keep[0])
        self._update_title()
        self._update_header()
        if not alerts:
            self.hide()

    def _update_title(self) -> None:
        n = len(self._members)  # decisions to take: a row counts once, whatever it stands for
        unseen = sum(1 for members in self._members.values() if not all(a.seen for a in members))
        self.top.title(f"{n} Reminder{'s' if n != 1 else ''}" + (f" ({unseen} new)" if unseen else ""))

    def mark_selected_seen(self) -> None:
        self.mark_seen(self._selected())

    def mark_seen(self, alerts: list[Alert]) -> None:
        unseen = {a.id for a in alerts if not a.seen}
        if not unseen:
            return
        self.app.alerts.mark_seen(sorted(unseen))
        for row, members in self._members.items():   # (an earlier step can stand in two rows)
            for m in members:
                if m.id in unseen:
                    m.seen = True
            if self.tree.exists(row) and all(m.seen for m in members):
                self.tree.item(row, tags=())
        self._update_title()
        self.app.on_alerts_changed()

    def _rescaled(self) -> None:
        """The scale changed (the next window opens on a screen with another scaling) while this window is hidden:
        it was built in advance, so it is built again."""
        try:
            if self.top.winfo_viewable():
                return
            for child in self.top.winfo_children():
                child.destroy()
            self._placed = False
            self.top.minsize(px(520), px(400))
            self.top.geometry(f"{px(680)}x{px(520)}")
            self._build()
        except tk.TclError:
            log.debug("reminder window not rebuilt", exc_info=True)

    def show(self, attention: bool = False) -> bool:
        if not self.top.winfo_viewable():
            theme.adapt_to_monitor(self.root)  # sharp on the screen it comes up on
        self.refresh()
        if not self._alerts:
            return False
        appearing = not self.top.winfo_viewable()
        if appearing:
            # It comes up on the screen the mouse is on. The first time in the upper middle; later it keeps the place
            # the user gave it - unless that is on another screen than the one they are looking at now.
            if not theme.to_pointer_screen(self.top, vertical=0.33, only_if_elsewhere=self._placed) and not self._placed:
                self.top.update_idletasks()
                w, h = self.top.winfo_width(), self.top.winfo_height()
                x = (self.top.winfo_screenwidth() - w) // 2
                y = (self.top.winfo_screenheight() - h) // 3
                self.top.geometry(f"+{max(0, x)}+{max(0, y)}")
            self._placed = True
        if appearing and theme.animations():
            self.top.attributes("-alpha", 0.0)  # appears only through the slide-in, not once before it
        self.top.deiconify()
        if appearing:
            theme.title_bar(self.top)
            theme.slide_in(self.top)  # glides up and fades in (instant with animations off)
        self.top.attributes("-topmost", True)
        self.top.lift()
        if attention:
            # put the (highest ranked) new reminder into the header; selecting it this way does not mark it seen
            first_new = next((iid for iid in self.tree.get_children()
                              if not all(a.seen for a in self._members.get(iid, ()))), None)
            if first_new:
                self.tree.selection_set(first_new)
                self.tree.focus(first_new)
                self.tree.see(first_new)
                self._update_header()
            # do not steal keyboard focus from what the user is typing; flash until they interact instead
            self.start_attention()
            self.app.play_reminder_sound()
        else:
            try:
                self.top.focus_force()
            except tk.TclError:
                pass
        self._schedule_tick()
        return True

    # ---------------------------------------------------------- attention
    def start_attention(self) -> None:
        self._attention = True
        self._attention_since = time.monotonic()
        if self.app.cfg.get("general", "flash_window", default=True):
            theme.flash(self.top)  # title bar + taskbar button, continuously
        if self._blink_job is None:
            self._blink(0)

    def stop_attention(self, from_focus: bool = False) -> None:
        if not self._attention:
            return
        if from_focus and time.monotonic() - self._attention_since < FOCUS_GRACE_SECONDS:
            return  # Windows may activate the window itself right after it was shown
        self._attention = False
        theme.flash(self.top, stop=True)
        if self._blink_job:
            self.top.after_cancel(self._blink_job)
            self._blink_job = None
        self._paint_header(theme.color("card"))

    @property
    def attention(self) -> bool:
        return self._attention

    def _blink(self, step: int) -> None:
        """Header pulses while waiting: on at once, then fades back out (a hard blink with animations off)."""
        card, glow = theme.color("card"), theme.color("attention")
        if not self._attention:
            self._blink_job = None
            self._paint_header(card)
            return
        if step % 2 == 0:
            self._paint_header(glow)
        elif theme.animations():
            theme.animate(self.header, 560, lambda t: self._attention and self._paint_header(theme.mix(glow, card, t)))
        else:
            self._paint_header(card)
        self._blink_job = self.top.after(700, lambda: self._blink(step + 1))

    def _paint_header(self, color: str) -> None:
        for w in (self.header, self.h_icon, self.h_title, self.h_when, self.h_summary):
            w.configure(background=color)

    def hide(self) -> None:
        self.stop_attention()
        self.top.withdraw()
        theme.release_raised()  # windows that were raised above this one are ordinary windows again
        if self._tick_job:
            self.top.after_cancel(self._tick_job)
            self._tick_job = None

    @property
    def visible(self) -> bool:
        return self.top.winfo_viewable()

    def _schedule_tick(self) -> None:
        if self._tick_job:
            self.top.after_cancel(self._tick_job)
        self._tick_job = self.top.after(60_000, self._tick)

    def _tick(self) -> None:
        self._tick_job = None
        for iid, when in self._when.items():
            if self.tree.exists(iid):
                self.tree.set(iid, "occurred", theme.humanize(when))
        if self.visible:
            self._schedule_tick()

    # ------------------------------------------------------------ actions
    def _after_change(self) -> None:
        self.refresh()
        self.app.on_alerts_changed()

    def dismiss_selected(self) -> None:
        self.stop_attention()
        sel = self._selected()
        if sel:
            self.app.dismiss_alerts(sel, self.top)  # (as shown: one a scan made worse meanwhile stays and pops up)
            self._after_change()

    def dismiss_all(self) -> None:
        """Dismisses what the list shows, as it shows it - not an alert a scan stores or makes worse at this moment
        (it pops up)."""
        self.stop_attention()
        shown = {a.id: a for members in self._members.values() for a in members if a.status == ACTIVE}
        if shown:
            self.app.alerts.dismiss_shown(shown.values())
        self._after_change()

    def snooze_selected(self) -> None:
        self.stop_attention()
        sel = self._selected()
        minutes = dict(SNOOZE_CHOICES).get(self.snooze_var.get(), 15)
        if sel:
            self.app.alerts.snooze((a.id for a in sel), minutes)
            self._after_change()

    def open_selected(self) -> None:
        """The details of the selected rows' alerts."""
        self.stop_attention()
        rows = self._selected_rows()[:5]
        self.mark_seen([a for row in rows for a in self._members[row]])
        for row in rows:
            self.open_details(self._alerts[row])

    def _with_what_it_stands_for(self, alert: Alert) -> list[int]:
        """The alert and the open alerts a decision on it also decides (as the store has them now)."""
        try:
            return [alert.id] + [a.id for a in story.covered(self.app.alerts, alert)]
        except Exception:  # noqa: BLE001 - the decision on the alert itself is taken whatever happens
            log.exception("What an alert stands for could not be worked out")
            return [alert.id]

    def open_details(self, alert: Alert) -> None:
        win = self._details.get(alert.id)
        if win and win.exists():
            win.focus()
            return
        self._details[alert.id] = DetailsWindow(
            self.root, self.app, alert,
            on_dismiss=lambda a: (self.app.dismiss_alerts([a, *self._with_what_it_stands_for(a)[1:]], self.top),
                                  self._after_change()),
            on_snooze=lambda a: (self.app.alerts.snooze(self._with_what_it_stands_for(a), self._snooze_minutes()),
                                 self._after_change()),
            snooze_label=self.snooze_var.get())

    def refresh_details(self) -> int:
        """Bring every open alert details window up to date with the stored alert (after a scan, a dismissal ...).
        Returns how many were redrawn; a window whose alert did not change is not touched."""
        redrawn = 0
        for alert_id, win in list(self._details.items()):
            if not win.exists():
                del self._details[alert_id]
                continue
            fresh = self.app.alerts.get(alert_id)
            if fresh is not None and win.update_alert(fresh):
                redrawn += 1
        return redrawn

    def _snooze_minutes(self) -> int:
        return dict(SNOOZE_CHOICES).get(self.snooze_var.get(), 15)
