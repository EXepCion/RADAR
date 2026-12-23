"""Application wiring: Tk main thread + tray thread + scheduler thread."""
from __future__ import annotations

from . import timefmt
import logging
import os
import queue
import subprocess
import threading
import time
import tkinter as tk
import webbrowser
from dataclasses import dataclass
from urllib.parse import quote
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

from . import APP_DISPLAY_NAME, __version__, audio, correlation, disk, paths, stacks, startup, updater
from . import quiet as quiet_rules
from .alerts import ACTIVE, DISMISSED, SYSTEM_PLUGIN, Alert, AlertCenter
from . import tenant
from .auth import AuthManager, AuthRequiredError, TenantChangedError
from .config import ConfigManager
from .graph import PACE, GraphClient, GraphError, Pace
from .plugin_api import Finding, OperationCancelled, Severity
from .plugin_manager import PluginManager, PluginRuntime
from .scheduler import Scheduler
from .store import Store
from .updates import UpdateChecker

log = logging.getLogger(__name__)
SIGN_IN_LINK = "radar://sign-in"
IDENTITY_LINK = "radar://identity"
FRESH_START_LINK = "radar://start-fresh"
SETTINGS_FILE_LINK = "radar://settings-file"    # open the settings file (Notepad)
SETTINGS_ASIDE_LINK = "radar://settings-aside"  # keep a settings file that cannot be read aside, go on without it
SETTINGS_KEY = "settings-file"                  # the notice that the settings file cannot be read


def _what(items: list[str]) -> list[str]:
    """What a list of a scan's problems is about, without the reasons - they change from scan to scan ("the check 'X'
    (did not finish within 60 s on 50,000 sign-ins)" -> "the check 'X'"): the same checks are the same problem. An
    item said in other words (without a reason in brackets) is its own."""
    return sorted({str(x).split(" (")[0].strip() or str(x) for x in items})


def _said(items: list[str]) -> list[str]:
    """A scan's problems as they go into a sentence: without the full stop a reason ends with where more follows
    ("... unavailable.: accounts ..." -> "... unavailable: accounts ...") or where the sentence ends."""
    import re

    return [re.sub(r"\.+(?=[:;)]|$)", "", str(x).strip()) for x in items]


def _no_connection(exc: BaseException | None) -> bool:
    """Is this failure "Microsoft could not be reached" (no network, no name resolution, a timeout) - whatever it
    was wrapped in on its way up?"""
    import socket

    import requests

    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        if isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.Timeout, socket.gaierror,
                            TimeoutError, ConnectionError)):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


@dataclass
class ScanRun:
    """A plugin's run while it lasts, for the watchdog (App.check_stalled): when it began - by the clock, for the user,
    and by time.monotonic(), for how long it runs - and the thread it runs in."""

    started: datetime
    since: float
    thread: int
    told: bool = False  # the watchdog said it runs long (once per run)


def _length(seconds: float) -> str:
    """How long something has run: '34 minutes', '2 hours 5 minutes'."""
    minutes = int(seconds // 60)
    if minutes < 120:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} hours" + (f" {minutes} minute{'s' if minutes != 1 else ''}" if minutes else "")


def _differ(before: Any, after: Any) -> bool:
    """Did a new assessment change what the alert shows (AlertCenter.replace_assessment's before and after)?"""
    shows = lambda a: a is not None and (int(a.severity), a.score, a.status, a.title, a.summary, a.fields,  # noqa: E731
                                         [tuple(x) for x in a.factors], len(a.evidence))
    return shows(before) != shows(after)


def _counted(n: int, word: str) -> str:
    """'1 alert', '3 alerts': a count with its word, as one says it."""
    return f"{n} {word}{'' if n == 1 else 's'}"


class App:
    WATCH_SECONDS = 30      # how often the watchdog looks at the scans that are running
    SINCE_SECONDS = 120     # a scan that runs longer than this: the tray says since when

    def __init__(self, demo: bool = False):
        self.demo = demo
        self.stop_event = threading.Event()
        self._unfinished: dict[str, int] = {}  # plugin id -> scans in a row that ended with an error
        self.cfg = ConfigManager(paths.config_path())
        self.store = Store(paths.db_path())
        try:  # the tenant the stored data belongs to is kept in radar.db too: a settings file started over keeps it
            tenant.keep(self.cfg, self.store)
        except Exception:
            log.warning("The tenant of the stored data could not be kept in radar.db", exc_info=True)
        self.auth = AuthManager(self.cfg, paths.token_cache_path(),
                                tenant_guard=lambda tenant_id: tenant.allows(self.cfg, tenant_id, self.store))
        self._next_purge = 0.0  # old alerts are removed at the first tick and then every few hours
        self.restart_requested = False  # set by a fresh start: the caller of run() starts RADAR again
        self.alerts = AlertCenter(self.store)
        self._settled_at_start = False  # (_settle_at_start)
        self._shown_at_start = False    # the reminders shown with attention since start (_show_at_start)
        try:  # alerts from before responses were linked (and whatever a crash left unlinked)
            self.alerts.relink_responses()
        except Exception:
            log.warning("Responses could not be linked to the stored alerts", exc_info=True)
        try:  # what an earlier version stored differently: the report was a reminder, signals kept partners that
            #   no longer count
            if not self.cfg.get("general", "times_zoned", default=False):  # once: times written without their zone
                zoned = self.alerts.name_zones()
                self.cfg.set("general", "times_zoned", value=True)
                if zoned:
                    log.info("%s: time zone added to their times", _counted(zoned, "stored alert"))
            # (not on the defaults of a settings file that cannot be read: once it is read - _settings_checked)
            if not self.cfg.defaults_only:
                self._settle_at_start()
            # RADAR raises no attack-chain alerts any more (radar.ties): those still open are closed once - one the user
            # brings back afterwards stays (the mark is radar.db's: it goes with the alerts it is about)
            if not self.store.kv_get("radar", "chains_retired", False):
                retired = self.alerts.retire_chains()
                self.store.kv_set("radar", "chains_retired", True)
                if retired:
                    log.info("%s dismissed: what follows on from what is shown on the alert "
                             "itself now", _counted(retired, "open attack-chain alert"))
        except Exception:
            log.warning("Stored alerts could not be brought in line with the current rules", exc_info=True)
        # the pace of the requests to Microsoft's sign-in and audit logs: one for RADAR, kept to by every client it makes
        # (new_graph) - what one scan asked still counts when the next one asks
        self.pace = Pace(lambda: self.log_pace)
        self.plugins = PluginManager(self.cfg, self.store, self.new_graph, paths.user_plugin_dir(), self.stop_event)
        self.plugins.discover()
        self.updates = UpdateChecker(
            # (not on the defaults of a settings file that cannot be read: it may have been switched off there)
            enabled=lambda: not self.demo and not self.cfg.defaults_only
            and bool(self.cfg.get("general", "check_for_updates", default=True)),
            notified=lambda: str(self.cfg.get("general", "update_notified", default="") or ""),
            remember=lambda version: self.cfg.set("general", "update_notified", value=version))
        self._update_lock = threading.Lock()
        self._updating = False        # Update now is downloading / handing over: not a second time
        self._asking_update = False   # its question is open
        self.update_status = ""       # what Settings > New versions shows meanwhile ("" = nothing going on)
        self.pending_install: tuple[Any, str] | None = None  # (checked installer, version): started once run() is over
        self.disk = disk.Watch(
            read=self.disk_status, enabled=lambda: not self.demo and not self.cfg.defaults_only and self.remind_disk,
            since=lambda: str(self.store.kv_get("radar", "disk_suspended_since", "") or ""),
            remember=lambda value: self.store.kv_set("radar", "disk_suspended_since", value))
        self.scheduler = Scheduler(self)
        self._ui_queue: queue.Queue = queue.Queue()
        self._running: set[str] = set()
        # plugin id -> its run while it lasts (the watchdog reads it from its own thread: under the lock)
        self._scans: dict[str, ScanRun] = {}
        self._scans_lock = threading.RLock()
        # the reminders' rows for the tray: counted in the background after a change (reminder_counts)
        self._counted: tuple[int, int] | None = None
        self._counted_at = -1  # Store.changes() when they were counted
        self._counting = False
        self._count_lock = threading.Lock()
        self.last_scan: datetime | None = None
        self.last_error: str | None = None
        self.offline = False  # the last scan found no connection to Microsoft (it is tried again, nothing is wrong)
        self._auth_failures = 0
        self.root: tk.Tk | None = None
        self.reminders = None
        self.tray = None
        self._settings_said: tuple[str | None, bool] | None = None  # (error, on the defaults) the notice last said
        self._settings_lock = threading.RLock()  # (_settings_checked: one thread at a time - a tick, a click's helper)
        self._settings_checked()

    # ================================================================ run
    def run(self, on_ready: Callable[["App"], None] | None = None) -> None:
        from .tray import Tray
        from .ui import theme
        from .ui.reminder import ReminderWindow

        theme.set_dpi_awareness()
        theme.keep_ui_responsive()  # before the scheduler starts working
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.report_callback_exception = lambda *exc: log.error("UI error", exc_info=exc)
        theme.init(self.root, dark=self.dark_mode, animations=self.animations)
        self.reminders = ReminderWindow(self.root, self)
        self.tray = Tray(self)
        self.tray.start()
        if not self.demo:
            self.tell_update_outcome()  # (an update started by Update now: did it go through?)
            if not self.cfg.defaults_only:  # (not with the default settings: once the settings file is read)
                self._background(self.settle_after_update, name="settle")  # (reads the local history only)
            self._background(self.sign_in_quietly, name="sign-in")
            self.scheduler.start()
            self.start_watchdog()
        self.root.after(150, self._pump)
        self.root.after(3000, self._show_at_start)
        # a new installation (or one whose set-up never worked) - not one whose settings file cannot be read: its
        # reminder says what to do
        if not self.demo and not self.cfg.defaults_only and not self.setup_done:
            self.root.after(1200, lambda: self.show_setup(run_now=self.auth.configured))
        elif not self.demo and bool(self.cfg.get("general", "open_main_at_start", default=False)):
            self.root.after(1200, self.show_main)
        if on_ready:
            self.root.after(500, lambda: on_ready(self))
        log.info("%s started (demo=%s)", APP_DISPLAY_NAME, self.demo)
        try:
            self.root.mainloop()
        finally:
            self.stop_event.set()
            self.scheduler.wake()
            self.tray.stop()
            if self.scheduler.is_alive():
                self.scheduler.join(timeout=5)
            self.store.close()
            log.info("%s stopped", APP_DISPLAY_NAME)

    def ui_call(self, fn: Callable[..., Any], *args: Any) -> None:
        """Run ``fn`` on the Tk thread (safe from any thread)."""
        self._ui_queue.put((fn, args))

    def _pump(self) -> None:
        self._pump_count = getattr(self, "_pump_count", 0) + 1
        if self._pump_count % 6 == 0:  # about once a second
            try:
                self.take_map_requests()
            except Exception:
                log.exception("Map requests failed")
        self._run_queued()
        if not self.stop_event.is_set():
            if self.root is not None:
                self.root.after(150, self._pump)
            return
        # RADAR is closing - quit() may be running on another thread at this moment. This is the last turn: what it
        # queued after the queue above was empty runs now, and the loop ends whatever was queued
        self._run_queued()
        if self.root is not None:
            self.root.quit()

    def _run_queued(self) -> None:
        while True:
            try:
                fn, args = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn(*args)
            except Exception:
                log.exception("UI task failed")

    def _background(self, fn: Callable[..., Any], *args: Any, name: str = "worker") -> None:
        def runner() -> None:
            try:
                fn(*args)
            except Exception:
                log.exception("Background task %s failed", name)
        threading.Thread(target=runner, name=name, daemon=True).start()

    def sign_in_quietly(self) -> None:
        """At start (also after an update): sign in at once, without any window - so that it is known who RADAR is
        signed in as before the first scan has its turn. What goes wrong here is the next scan's to report."""
        if not self.setup_done or not self.auth.configured:
            return
        try:
            self.auth.get_token()
        except Exception as exc:  # noqa: BLE001 - the scan says it, with what to do
            log.debug("No sign-in at start: %s", exc)

    def quit(self) -> None:
        """End RADAR (any thread). The end of the main loop is queued before stop_event says that RADAR stops: a
        _pump that sees stop_event set stops rescheduling itself, and must find it."""
        if self.root is not None:
            self.ui_call(self.root.quit)
        self.stop_event.set()
        self.scheduler.wake()
        if self.tray:
            self.tray.stop()

    # ======================================================== scheduling
    @property
    def paused(self) -> bool:
        return bool(self.cfg.get("general", "paused", default=False))

    def new_graph(self) -> GraphClient:
        """A client of Microsoft Graph - for a scan, a look-up, a check: each has one of its own, all keep to RADAR's
        one pace for the sign-in and audit logs. (What a person waits for goes first: the thread a window starts is
        marked - self.pace.at_once() - not the client: the Resolver's one client asks for deliver on the scan's thread
        too, and a window's look-up of an entry gets a client from the plugins' factory, as a scan does.)"""
        return GraphClient(self.auth, self.stop_event, pace=self.pace)

    @property
    def log_pace(self) -> int:
        """general.log_requests_per_10_seconds: requests to the sign-in and audit logs within any 10 seconds, at most
        (0: no pace; what is not a number counts as the default). Read before each of them: a change in the settings
        file counts from the next one on."""
        try:
            return max(0, int(float(self.cfg.get("general", "log_requests_per_10_seconds", default=PACE))))
        except (TypeError, ValueError, OverflowError):
            return PACE

    def on_tick(self) -> None:
        """Called by the scheduler on every tick (background thread)."""
        if self.cfg.reload_if_changed():
            self.on_alerts_changed()
        self._settings_checked()
        if self.alerts.wake_due_snoozes():
            self._attention()
            self.on_alerts_changed()
        if self.updates.due():
            self.check_for_update()
        if self.disk.due():
            self.check_disk()
        # (not by the default retention times while the settings file could not be read)
        if time.monotonic() >= self._next_purge and not self.cfg.defaults_only:
            self._next_purge = time.monotonic() + 6 * 3600
            self.purge_old_alerts()
            self.close_stale_alerts()

    def close_stale_alerts(self) -> int:
        """Low alerts that were seen and have not changed for ``general.auto_close_low_days`` close by themselves
        (into the history, with a note). 0 switches it off."""
        try:
            days = int(self.cfg.get("general", "auto_close_low_days", default=7) or 0)
            closed = self.alerts.close_stale(days) if days > 0 else 0
        except Exception:
            log.exception("Old Low alerts could not be closed")
            return 0
        if closed:
            log.info("%s closed by RADAR: seen and unchanged for %s", _counted(closed, "Low alert"), _counted(days, "day"))
            self.on_alerts_changed()
        return closed

    SETTLE_HOURS = 72

    def settle_after_update(self) -> int:
        """Once after an update: the open reminders are judged again with the rules as they are now, from the
        sign-ins kept on this PC (nothing is read from Microsoft Graph) - only where the sign-in history shows that it
        holds the background sign-ins as far back as the others (plugin.reevaluate). Background sign-ins are kept 3
        hours by default (non_interactive_retention_hours), so by default no reminder is judged again: they all stay as
        the scans left them, and the log says why. Where it does judge, a reminder is confirmed or made worse, never
        lowered (AlertCenter.replace_assessment, only_worse: judged later, it is judged with less than the scans had -
        the rescore command lowers, on request); one made worse is announced as a scan's is. Several open
        reminders about one thing still become one. Either way it is done once
        per version; when nothing changed, nothing is announced. Returns how many reminders changed."""
        if str(self.cfg.get("general", "rules_settled_for", default="") or "") == __version__:
            return 0
        changed = 0
        back: list[Alert] = []  # what came back on screen: announced as a scan's is
        try:
            # (nothing waits for this: a scan may store findings meanwhile - what it stored after this read stands)
            as_read = self.alerts.open_as_stored()
            for rt in self.plugins.ordered():
                if not self.plugins.is_enabled(rt.plugin.id):
                    continue
                for f in rt.plugin.reevaluate(self.plugins.build_context(rt.plugin.id), self.SETTLE_HOURS):
                    # (with what the user switched off now: nothing is merged into an alert switched off)
                    pair = self.alerts.replace_assessment(f, self.min_severity(), as_read, quiet=self.quiet_entries(),
                                                          back=back, only_worse=True)
                    if pair:
                        changed += _differ(*pair)
                    elif self.alerts.any_open(f.supersedes):  # one reminder in the place of several open ones
                        back += self.alerts.ingest(rt.plugin.id, [f], self.min_severity(), quiet=self.quiet_entries())
                        changed += 1
            self.cfg.set("general", "rules_settled_for", value=__version__)
        except Exception:
            log.exception("The open reminders could not be judged again after the update")
            self._announce(back)
            return changed
        log.info("Open reminders after the update to %s: %d changed", __version__, changed)
        if not self._announce(back) and changed:
            self.on_alerts_changed()
        return changed

    def _settle_at_start(self) -> list[Alert]:
        """What an earlier version stored differently, brought in line once the settings are read - at start, or once a
        settings file that could not be read at start can be (never on its defaults: they know neither the user's level
        nor what the user switched off, and the look at the entries made before the update is had once). What is merged
        into an alert that turns into context is settled - with the level and what the user switched off. Returns what
        came up or came back (marked new: the reminders show it)."""
        if self._settled_at_start:
            return []
        self._settled_at_start = True
        back: list[Alert] = []
        try:
            moved = self.alerts.to_signal(self.EXPOSURE_RULE, correlation.REPORT_SIGNAL, self.min_severity(),
                                          self.quiet_entries(), back=back)
            back += self.alerts.correlate_all(self.min_severity(), self.quiet_entries(), back=back)
            if moved:
                log.info("%s moved from the reminders to RADAR > Reports", _counted(moved, "report"))
        except Exception:
            log.warning("Stored alerts could not be brought in line with the current rules", exc_info=True)
        return back

    def _show_at_start(self) -> None:
        """The reminders a few seconds after start (at logon) - with attention only if something is unseen. Not a second
        time: what was announced since (settled after the update, a scan) showed them already."""
        if self._shown_at_start or not self.alerts.count_active():
            return
        self._shown_at_start = True
        self.reminders.show(attention=self.alerts.count_unseen() > 0)

    def _attention(self) -> None:
        """The reminders shown with attention (any thread): what is new is announced - once."""
        if self.reminders is None:  # (none yet - RADAR is starting: the show at start shows it, with attention)
            return
        self._shown_at_start = True
        self.ui_call(self.reminders.show, True)

    def _announce(self, popped: list[Alert], why: str = "after the update") -> bool:
        """Alerts that came up or came back outside a scan's delivery: announced as a scan's are (deliver). (Those the
        user dismissed or snoozed meanwhile are not.) Returns whether any was."""
        popped = [a for a in (self.alerts.get(a.id) for a in {a.id: a for a in popped}.values())
                  if a is not None and a.status == ACTIVE]
        if not popped:
            return False
        log.info("%s back %s: %s", _counted(len(popped), "alert"), why, "; ".join(a.title for a in popped))
        self._attention()
        self.ui_call(self._refresh_open_windows)
        self._refresh_tray()
        return True

    # ------------------------------------------------------- dismissing
    def dismiss_alerts(self, ids: Any, parent: Any = None) -> list[int]:
        """Dismiss reminders. What goes with them (the open steps of a chain, or the chain whose last open steps
        these are) is offered along: one decision should not leave half of it open. Returns what was dismissed.
        ``ids``: alert ids - or the alerts as a window showed them: one a scan made worse meanwhile stays (it pops up),
        as does what changed after the question listed it (AlertCenter.dismiss_shown)."""
        ids = list(ids)
        shown = {a.id: a for a in ids if isinstance(a, Alert)}
        ids = [a.id if isinstance(a, Alert) else int(a) for a in ids]
        if not ids:
            return []
        try:
            extra = self.alerts.companions(ids)
        except Exception:
            log.exception("What goes with a dismissal could not be worked out")
            extra = []
        if extra and self.ask_companions(extra, parent):
            ids += [a.id for a in extra]
            shown.update((a.id, a) for a in extra)
        self.alerts.dismiss([i for i in ids if i not in shown])
        done = set(self.alerts.dismiss_shown(shown.values()))
        return [i for i in ids if i not in shown or i in done]

    def ask_companions(self, extra: list[Alert], parent: Any = None) -> bool:
        from .ui import confirm

        one = len(extra) == 1
        lines = [a.title for a in extra[:6]] + ([f"... and {len(extra) - 6} more"] if len(extra) > 6 else [])
        return confirm.ask(self.root, parent,
                           f"{'One more reminder belongs' if one else f'{len(extra)} more reminders belong'} to what you dismiss",
                           lines, f"Dismiss {'it' if one else 'them'} as well? Otherwise {'it stays' if one else 'they stay'} "
                                  f"open as {'a reminder' if one else 'reminders'}.",
                           yes=f"Dismiss {'it' if one else 'them'} as well", no="Only what I chose")

    # ---------------------------------------------------------- reports
    @staticmethod
    def _report_figures(alert: Alert | None) -> str:
        return " | ".join(f"{k} {v}" for k, v in (alert.fields if alert else {}).items() if str(v).strip().isdigit())

    def report_news(self) -> int:
        """1 when the weekly MFA exposure report has other figures than when RADAR > Reports was last opened."""
        try:
            figures = self._report_figures(self.alerts.latest_of_rule(self.EXPOSURE_RULE))
        except Exception:
            return 0
        return int(bool(figures) and figures != str(self.cfg.get("general", "report_seen", default="") or ""))

    def mark_reports_seen(self) -> None:
        figures = self._report_figures(self.alerts.latest_of_rule(self.EXPOSURE_RULE))
        if figures and figures != str(self.cfg.get("general", "report_seen", default="") or ""):
            self.cfg.set("general", "report_seen", value=figures)

    def purge_old_alerts(self) -> int:
        """Delete dismissed and muted alerts last seen longer ago than ``general.alert_retention_days``."""
        try:
            days = max(1, int(self.cfg.get("general", "alert_retention_days", default=90)))
            removed = self.alerts.purge(days)
        except Exception:
            log.exception("Old alerts could not be removed")
            return 0
        if removed:
            log.info("Removed %s last seen more than %s ago", _counted(removed, "alert"), _counted(days, "day"))
            self.ui_call(self._refresh_history_if_open)
        return removed

    def min_severity(self) -> Severity:
        try:
            return Severity.parse(self.cfg.get("general", "notify_min_severity", default="low"))
        except (KeyError, ValueError):
            return Severity.LOW

    def run_plugin(self, plugin_id: str) -> bool:
        """Run a plugin and process its findings (scheduler thread). Returns success."""
        rt = self.plugins.get(plugin_id)
        if rt is None:
            return True
        if self.cfg.defaults_only:  # the settings file could not be read at start: no scan on the defaults (notice)
            self.last_error = "the settings file cannot be read"
            return False
        self._running.add(plugin_id)
        with self._scans_lock:  # (for the watchdog: when it began, and where it runs)
            self._scans[plugin_id] = ScanRun(datetime.now(timezone.utc), time.monotonic(), threading.get_ident())
        self._refresh_tray()
        try:
            findings = self.plugins.run(plugin_id, defer=True)  # (its bookmarks move when the findings are stored)
            self.offline = False
            # the scan counts as done once its findings are stored: an alert store that cannot be written (a full
            # disk, a damaged radar.db) is a scan that did not finish - not "OK"
            self.last_error = None
            self._auth_failures = 0
            for key in ("auth-required", "other-tenant", f"forbidden:{plugin_id}"):
                self.alerts.resolve_system(key)
            if not self.setup_done:  # it works now (a role that was assigned in the meantime, a later sign-in ...)
                self._setup_finished(scan=False)
            self.deliver(plugin_id, findings)
            self.plugins.delivered(plugin_id)  # the findings are stored: now the plugin moves its bookmarks
            self.last_scan = datetime.now(timezone.utc)
            self._unfinished.pop(plugin_id, None)
        except TenantChangedError:
            self._other_tenant()
            return False
        except AuthRequiredError as exc:
            if not self.setup_done:  # set-up is not finished: explained in the set-up window, not raised as an alert
                self.last_error = "set-up not finished"
                self._setup_needed(f"sign-in: {exc}")
                return False
            self._auth_failures += 1
            self.last_error = "sign-in required"
            # Right after logon WAM/network may not be ready yet: only nag after a second failure.
            if self._auth_failures >= 2:
                self._report_problem("auth-required", "Sign-in required for RADAR",
                                     f"The app could not get a token silently: {exc}",
                                     "Click 'Sign in' below (or open RADAR > Settings > Account and connection).",
                                     [("Sign in", SIGN_IN_LINK), ("Open the connection check", IDENTITY_LINK)])
            return False
        except OperationCancelled:
            return False
        except GraphError as exc:
            if _no_connection(exc):  # Graph was not reached at all (what the client raises after its retries)
                return self._no_connection_now(plugin_id, exc)
            self.offline = False
            if exc.status in (401, 403) and not self.setup_done:
                self.last_error = "set-up not finished"
                self._setup_needed(f"{rt.plugin.name}: HTTP {exc.status} {exc.code}")
            elif exc.status in (401, 403):
                self._report_problem(
                    f"forbidden:{plugin_id}", f"{rt.plugin.name}: access denied by Microsoft Graph",
                    f"{exc.message} (HTTP {exc.status})",
                    "Required: " + ", ".join(rt.plugin.permissions or ["see plugin documentation"])
                    + f". Signed in as {self.auth.account or 'unknown'}.",
                    [("Open the connection check", IDENTITY_LINK), ("Sign in with a different account", "radar://sign-in-select")])
            else:  # (Microsoft answering 429, 5xx after the client's retries, 400 ...): a scan that did not finish
                log.warning("Plugin %s failed: %s", plugin_id, exc)
                return self._scan_failed(plugin_id, rt.plugin.name, str(exc))
            return False
        except Exception as exc:
            if _no_connection(exc):
                return self._no_connection_now(plugin_id, exc)
            self.offline = False
            log.exception("Plugin %s crashed", plugin_id)
            return self._scan_failed(plugin_id, rt.plugin.name, f"{type(exc).__name__}: {exc}")
        finally:
            self._running.discard(plugin_id)
            self._scan_ended(plugin_id)
            self._refresh_tray()

        from . import linkify

        # each kind of problem is a notice of its own, and said again (it pops) when a problem is new to it - also
        # after the notice before was dismissed; the same checks are the same problem, whatever their reasons say now
        left = self.plugins.incomplete(plugin_id)
        failing = self.plugins.failing(plugin_id)
        self.alerts.resolve_system(f"unfinished:{plugin_id}")  # (this scan finished)
        if left:
            self._report_problem(
                f"incomplete:{plugin_id}", f"{rt.plugin.name}: not everything could be judged",
                linkify.cut_list(_said(left), 600, "; ")
                + ". What was read is kept: the next scan judges it again.",
                "Nothing is lost meanwhile. If this stays, the log (RADAR > Settings > About) says more.", [],
                what=_what(left))
        else:
            self.alerts.resolve_system(f"incomplete:{plugin_id}")
        if failing:
            # what keeps failing (a check given up for these sign-ins, a part of the directory that cannot be read):
            # the scans go on without it. Said until it works again - the scans themselves did not fail
            one = len(failing) == 1
            self._tell(
                f"failing:{plugin_id}",
                f"{rt.plugin.name}: scans go on without "
                + (_what(failing)[0] if one else f"{len(failing)} of their parts"),
                linkify.cut_list(_said(failing), 600, "; ")
                + f". {'It is' if one else 'They are'} tried again with every scan; everything else is checked as "
                f"usual. This reminder goes by itself when {'it gets' if one else 'they get'} through again.",
                "If this stays, the log (RADAR > Settings > About) says more.", what=_what(failing))
        else:
            self.alerts.resolve_system(f"failing:{plugin_id}")
        # reading that does not keep up (what is read waits longer and longer): neither a failure nor an incomplete
        # scan - a reminder of its own, said once and left as it was said (what is unread changes with every scan),
        # until the plugin keeps up again
        behind = self.plugins.behind(plugin_id)
        if behind:
            if self.alerts.raise_system(
                    f"behind:{plugin_id}", f"{rt.plugin.name}: reading is behind", " ".join(behind),
                    "This reminder goes by itself once everything is read. The log (RADAR > Settings > About) says how "
                    "long each scan read.", update=False):
                self._attention()
        else:
            self.alerts.resolve_system(f"behind:{plugin_id}")
        return True

    def _no_connection_now(self, plugin_id: str, exc: BaseException) -> bool:
        """The PC is offline, on a network without a way out, or just woke up: nothing is broken - tried again."""
        self.offline = True
        self.last_error = "no connection to Microsoft - trying again"
        log.warning("No connection to Microsoft (%s): %s is tried again", type(exc).__name__, plugin_id)
        return False

    # ------------------------------------------------------- the watchdog
    def start_watchdog(self) -> threading.Thread:
        """The watchdog thread (see check_stalled). It ends with RADAR."""
        thread = threading.Thread(target=self._watch, name="watchdog", daemon=True)
        thread.start()
        return thread

    def _watch(self) -> None:
        """Every WATCH_SECONDS a look at the scans that are running, until RADAR ends. Time the PC spent asleep is no
        scan's: a wake-up far later than asked for moves the start of every running scan on by what was over."""
        last = time.monotonic()
        while not self.stop_event.wait(self.WATCH_SECONDS):
            now = time.monotonic()
            over, last = now - last - self.WATCH_SECONDS, now
            try:
                if over > self.WATCH_SECONDS:
                    self._slept(over)
                self.check_stalled(now)
                if self._running:
                    self._refresh_tray()  # (it says since when, once a scan runs long)
            except Exception:
                log.exception("The watchdog could not look at the running scans")

    def _slept(self, seconds: float) -> None:
        """The PC slept (or RADAR stood still) for ``seconds``: not counted as time the running scans took."""
        with self._scans_lock:
            for run in self._scans.values():
                run.since += seconds

    def check_stalled(self, now: float | None = None) -> list[str]:
        """The watchdog's look (any thread; ``now``: time.monotonic()). A scan that has run for longer than
        ``general.scan_warn_minutes`` (0: never) is said once per run - in the log with the stack of its thread, and as
        a reminder with where it is in plain words. Nothing is stopped: Python cannot stop a thread from outside (the
        sign-in scan keeps each of its checks to a time limit itself). Returns the plugins said now."""
        try:
            minutes = float(self.cfg.get("general", "scan_warn_minutes", default=30) or 0)
        except (TypeError, ValueError, OverflowError):  # (no number, or one no float holds: the default)
            minutes = 30.0
        if minutes != minutes or minutes == float("inf"):  # (nan, infinity: no usable number either)
            minutes = 30.0
        # (a number of minutes too large to be counted in seconds - 1e307 - is longer than any scan runs: never said,
        # as it always was)
        limit = minutes * 60
        if limit <= 0:
            return []
        now = time.monotonic() if now is None else now
        said = []
        # (under the lock: the end of a run - _scan_ended - takes its reminder back only once it is there)
        with self._scans_lock:
            for plugin_id, run in self._scans.items():
                if run.told or now - run.since <= limit:
                    continue
                frames = stacks.of_thread(run.thread)
                if not frames:  # (its thread is gone: the run is ending right now)
                    continue
                run.told = True
                self._say_stalled(plugin_id, run, frames, now - run.since)
                said.append(plugin_id)
        if said:
            self._refresh_tray()
        return said

    def _say_stalled(self, plugin_id: str, run: ScanRun, frames: list[stacks.Frame], seconds: float) -> None:
        rt = self.plugins.get(plugin_id)
        name = rt.plugin.name if rt else plugin_id
        where = stacks.place(frames, 3)
        now_doing = stacks.doing(frames) + (f": {where}" if where else "")
        log.warning("%s: a scan has been running for %s (since %s) - it is %s. Its thread right now (the innermost "
                    "last):\n%s", name, _length(seconds), timefmt.stamp(run.started), now_doing,
                    stacks.stack_text(frames))
        if self.alerts.raise_system(
                f"stalled:{plugin_id}", f"{name}: a scan has been running for {_length(seconds)}",
                f"It started {timefmt.stamp(run.started)} and has not ended. Right now it is {now_doing}. Nothing is "
                "lost: what it has read is kept and waits to be judged. RADAR cannot stop a scan from outside; this "
                "reminder goes when the scan ends.",
                "If it does not end: quit RADAR (Exit in the menu of its icon) and start it again - the next scan goes "
                "on from where the last complete one ended. The log (RADAR > Settings > About) says more: where the "
                "scan was, step by step."):
            self._attention()

    def _scan_ended(self, plugin_id: str) -> None:
        """A run is over, however it ended: what the watchdog said about it goes, and the log says how long it took."""
        with self._scans_lock:
            run = self._scans.pop(plugin_id, None)
            if run is None or not run.told:
                return
            try:
                self.alerts.resolve_system(f"stalled:{plugin_id}")
            except Exception:
                log.exception("The reminder that a scan runs long could not be taken back")
        rt = self.plugins.get(plugin_id)
        log.info("%s: the scan that ran long ended after %s", rt.plugin.name if rt else plugin_id,
                 _length(time.monotonic() - run.since))
        self.ui_call(self._refresh_reminders_if_visible)

    def scanning_since(self, now: float | None = None) -> datetime | None:
        """When the oldest scan still running began - once it has run for longer than SINCE_SECONDS (None: none has)."""
        now = time.monotonic() if now is None else now
        with self._scans_lock:
            return min((run.started for run in self._scans.values() if now - run.since >= self.SINCE_SECONDS),
                       default=None)

    def _since_text(self) -> str:
        """' since 07:50 UTC-5' (the day too when it began on another one) for a scan that runs long, else ''."""
        since = self.scanning_since()
        if since is None:
            return ""
        same_day = since.astimezone().date() == datetime.now().astimezone().date()
        return f" since {timefmt.clock(since) if same_day else timefmt.stamp(since)}"

    # ------------------------------------------------------- reminders switched off
    def quiet_entries(self) -> list[quiet_rules.Quiet]:
        return quiet_rules.active(self.cfg)

    def quiet_alert(self, alert: Alert, subject: str, days: float) -> quiet_rules.Quiet:
        """'Don't remind me about this again': the alert's rule, for one account or application it is about, for a
        time. The alert itself is dismissed - and with it what it stands for in the reminders (its earlier steps and
        earlier alerts of its rule that are still open, radar.ui.story): those are dismissed, their rules stay on."""
        from .ui import story

        entry = quiet_rules.add(self.cfg, alert, subject, days)
        log.info("Reminders of rule %s switched off for one subject until %s", alert.rule_id, entry.until.isoformat())
        try:
            along = story.covered(self.alerts, alert)
        except Exception:
            log.exception("What an alert stands for could not be worked out")
            along = []
        # (as the window showed it: one a scan made worse meanwhile stays and pops up - the entry covers what was seen)
        self.alerts.dismiss_shown([alert, *along])
        self.on_alerts_changed()
        main = getattr(self, "_main", None)
        if main is not None and main.exists():  # Settings > Reminders lists it
            self.ui_call(main._rebuild_sub, "reminders")
        return entry

    def unquiet(self, rule_id: str, subject: str) -> bool:
        return quiet_rules.remove(self.cfg, rule_id, subject)

    def rule_name(self, rule_id: str) -> str:
        for rt in self.plugins.runtimes.values():
            for rule in rt.plugin.rules:
                if rule.id == rule_id:
                    return rule.name
        return rule_id

    def deliver(self, plugin_id: str, findings: list[Finding]) -> list[Alert]:
        # (what a finding follows on from - radar.ties - is worked out inside ingest; it may bring an earlier
        #  alert back as well)
        # an application switched off by its name: by its id, when the directory holds one of that name (it may ask
        # Graph: before the ingest, outside its transaction)
        quiet_rules.pin(self.cfg, findings, named=lambda name: self.resolver.apps_named(name))
        min_severity, quiet = self.min_severity(), self.quiet_entries()  # (the settings: read before, not inside)
        # one delivery is stored whole or not at all: one that fails partway (a full disk for a moment) leaves nothing
        # behind, and the next one stores it whole - and pops what is new. (The alert center's lock first: ingest takes
        # it and then the store's, as everything else does; nothing inside asks the settings or the windows.)
        with self.alerts._lock, self.store.transaction():
            popped = self.alerts.ingest(plugin_id, findings, min_severity, quiet=quiet)
        if popped:
            log.info("%s from %s: %s", _counted(len(popped), "new alert"), plugin_id, "; ".join(a.title for a in popped))
            self._attention()
            self.ui_call(self._refresh_open_windows)  # the main window, history and open alert details follow too
        else:
            self.ui_call(self._refresh_reminders_if_visible)
        self._refresh_tray()
        return popped

    def _report_problem(self, key: str, title: str, summary: str, recommendation: str,
                        links: list[tuple[str, str]], what: list[str] | None = None) -> None:
        self.last_error = title
        self._tell(key, title, summary, recommendation, links, what)

    def _tell(self, key: str, title: str, summary: str, recommendation: str = "",
              links: list[tuple[str, str]] | None = None, what: list[str] | None = None) -> None:
        """A notice of RADAR's own. It pops once - and again when ``what`` (the problems themselves, not their
        wording) holds one that was not said under ``key`` the last time, also when that notice was dismissed. Fewer
        of them, or the same in other words, only update its text. (A notice an earlier version left dismissed, with
        nothing said yet: about other problems.)"""
        if what is not None:
            said = self.store.kv_get("notices", key)
            if not isinstance(said, list):  # (nothing said yet)
                row = self.store.query_one("SELECT status FROM alerts WHERE key=?", (f"{SYSTEM_PLUGIN}:{key}",))
                said = [] if row is not None and row["status"] == DISMISSED else list(what)
            if set(what) - set(said):
                self.alerts.resolve_system(key)
            self.store.kv_set("notices", key, list(what))
        if self.alerts.raise_system(key, title, summary, recommendation, links or []):
            self._attention()

    def _scan_failed(self, plugin_id: str, name: str, why: str) -> bool:
        """A scan that ended with an error (RADAR tries again either way): said once two in a row did - once may be a
        hiccup. When not even the notice can be stored (the alert store itself is what fails), the tray says it, once.
        Returns False (the scan's result)."""
        self.last_error = f"{name}: {why}"
        rt = self.plugins.get(plugin_id)
        if rt is not None:  # (the plugin's own line too: its part may have gone well, the scan did not)
            rt.last_error = why
        failed = self._unfinished[plugin_id] = self._unfinished.get(plugin_id, 0) + 1
        if failed >= 2:
            title = f"{name}: the last scans did not finish"
            try:
                self._report_problem(
                    f"unfinished:{plugin_id}", title,
                    f"{failed} scans in a row ended with an error ({why}). What was read is kept: it is judged as soon "
                    "as a scan finishes.",
                    "RADAR tries again with every scan. If this stays, the log (RADAR > Settings > About) says more.", [])
            except Exception:
                log.exception("The notice that the scans of %s do not finish could not be stored", plugin_id)
                if failed == 2 and self.tray:
                    self.tray.notify(f"{title} ({why})."[:250])
        return False

    def _refresh_reminders_if_visible(self) -> None:
        if self.reminders and self.reminders.visible:
            self.reminders.refresh()
        self._refresh_open_windows()

    def _refresh_open_windows(self) -> None:
        """Every open window that shows stored alerts follows a change (Tk thread): the main window, the alert
        history, and the details of each alert that is open - no window keeps showing what was true when it was
        opened."""
        self._refresh_history_if_open()
        main = getattr(self, "_main", None)
        if main is not None and main.exists():
            try:
                main.refresh()
            except Exception:
                log.exception("The main window could not be updated")
        refresh = getattr(self.reminders, "refresh_details", None)
        if refresh:
            try:
                refresh()
            except Exception:
                log.exception("Open alert details could not be updated")

    def _refresh_history_if_open(self) -> None:
        win = getattr(self, "_history", None)
        if win is not None and win.exists():
            win.refresh()

    def _refresh_tray(self) -> None:
        if self.tray:
            self.tray.refresh()

    def on_alerts_changed(self) -> None:
        self._refresh_tray()
        self.ui_call(self._refresh_open_windows)  # on the UI thread, after the change that called us

    # ========================================================= alert history
    def show_history(self) -> None:
        """Every alert still kept - also dismissed and logged-only ones - with a way to reactivate one."""
        self.show_main("history")

    # ============================================================ main window
    def _open_main(self, page: str = "search", sub: str | None = None):
        """The main window on this page (Tk thread): opened, or brought to the front."""
        from .ui.main import MainWindow

        win = getattr(self, "_main", None)
        if win is not None and win.exists():
            win.focus()
            win.show(page, sub)
            return win
        win = self._main = MainWindow(self.root, self, page, sub)
        return win

    def show_main(self, page: str | None = None, sub: str | None = None) -> None:
        """Tray > Open RADAR: search, attacks, history, reports and the settings in one window. Without a page named it
        opens on the search (what needs a look comes up as a reminder)."""
        self.ui_call(lambda: self._open_main(page or "search", sub))

    # ================================================================ search
    OPENED_LAST = 6   # how many of the things opened last the search page offers

    def search_history(self):
        """The sign-in history for reading (a connection of the calling thread's own), or None before the first scan.
        Opened read-only: it never waits for a scan that is writing to it."""
        from .plugins.signin_threats.history import SignInHistory

        path = paths.plugin_data_dir(self.ATTACK_PLUGIN) / "signins.db"
        return SignInHistory(path, read_only=True) if path.exists() else None

    def unfold(self, line) -> list[tuple[str, str]]:
        """What a sign-in's line on a timeline unfolds into (radar.search.unfold). Called on the UI thread: the
        history is read without waiting for a scan, and let go of at once."""
        from . import search as finder

        history = self.search_history()
        if history is None:
            return []
        try:
            return finder.unfold(history, line)
        finally:
            history.close()

    def _directory(self):
        from .plugins.signin_threats.accounts import AccountDirectory

        return AccountDirectory.load(paths.plugin_data_dir(self.ATTACK_PLUGIN) / "accounts.json")

    def search(self, text: str, limit: int = 5):
        """What the stored data has for ``text`` (radar.search). Called off the UI thread."""
        from . import search as finder

        history = self.search_history()
        if history is None:
            return finder.Results(text)
        try:
            return finder.search(text, history, self._directory(), self.alerts.recent(2000), datetime.now(timezone.utc), limit)
        finally:
            history.close()

    def search_signins(self, text: str):
        """The sign-ins a search found, as lines for the table of all sign-ins. Called off the UI thread."""
        from . import search as finder

        history = self.search_history()
        if history is None:
            return []
        try:
            return finder.signin_list(text, history, self._directory(), datetime.now(timezone.utc))
        finally:
            history.close()

    def account_view(self, user_id: str):
        """Everything stored about one account (radar.search.account_view). Called off the UI thread."""
        from . import search as finder

        now = datetime.now(timezone.utc)
        alerts = self.alerts.since(now - timedelta(days=finder.DAYS + 1))
        names = self.store.kv_get(f"plugin:{self.ATTACK_PLUGIN}", "asn_names", {}) or {}
        history = self.search_history()
        if history is None:
            return finder.AccountView(user_id, user_id)
        try:
            settings = self.cfg.get("plugins", self.ATTACK_PLUGIN, "settings", default={}) or {}
            return self._with_follows(finder.account_view(user_id, history, self._directory(), alerts, now, names,
                                                          settings=settings))
        finally:
            history.close()

    def thing_view(self, kind: str, key: str):
        """Everything stored about a device, an address, a network, a country or an application. Off the UI thread."""
        from . import search as finder

        now = datetime.now(timezone.utc)
        alerts = self.alerts.since(now - timedelta(days=finder.DAYS + 1))
        names = self.store.kv_get(f"plugin:{self.ATTACK_PLUGIN}", "asn_names", {}) or {}
        history = self.search_history()
        if history is None:
            return finder.AccountView(key, key, kind=kind, key=key)
        try:
            return self._with_follows(finder.thing_view(kind, key, history, self._directory(), alerts, now, names))
        finally:
            history.close()

    def _with_follows(self, view):
        """A page's open alerts with the line the reminders show under them: what each follows on from."""
        from .ui import story

        try:
            view.follows = story.follows_of(self.alerts, view.open_alerts)
        except Exception:
            log.exception("What the open alerts follow on from could not be read")
        return view

    def search_age(self) -> str:
        """How old what the search reads is: '30 days, up to 07:50 UTC-5' (the last scan that finished)."""
        from . import search as finder

        return f"{finder.DAYS} days, up to {timefmt.stamp(self.last_scan)}" if self.last_scan else f"{finder.DAYS} days"

    def opened_last(self) -> list[dict]:
        return list(self.store.kv_get("radar", "opened_last", []) or [])

    def remember_opened(self, kind: str, key, title: str = "", line: str = "") -> None:
        """What was opened from the search: offered again on its empty page (the newest first, each once)."""
        mine = {"kind": kind, "key": key, "title": title or str(key), "line": line, "when": timefmt.stamp(datetime.now(timezone.utc))}
        rest = [x for x in self.opened_last() if (x.get("kind"), x.get("key")) != (kind, key)]
        self.store.kv_set("radar", "opened_last", ([mine] + rest)[:self.OPENED_LAST])

    def clear_opened(self) -> None:
        self.store.kv_set("radar", "opened_last", [])

    def open_found(self, kind: str, key, title: str = "") -> None:
        """Open what a search hit, a habit or a timeline line names (Tk thread)."""
        if kind == "alert":
            alert = self.alerts.get(int(key))
            if alert is not None:
                self.open_alert(alert)
        elif kind == "signin":
            rt = self.plugins.get(self.ATTACK_PLUGIN)
            if rt is not None and rt.plugin.entry_id_field:
                self.view_entry(None, {rt.plugin.entry_id_field: str(key), "Application": title})
        elif kind == "change":
            self.view_audit(audit_id=str(key))
        else:  # an account, a device, an address, a network, a country, an application: its page
            main = self._open_main("search")
            page = main.page("search") if main is not None else None
            if page is not None:
                self.remember_opened(kind, key, title)
                page.show_thing(kind, key, title)

    def open_account_in_entra(self, user_id: str) -> None:
        webbrowser.open("https://entra.microsoft.com/#view/Microsoft_AAD_UsersAndTenants/UserProfileMenuBlade/~/overview/userId/"
                        + quote(str(user_id), safe=""))

    def offices_editor(self, parent: Any, on_close: Callable[[], None]):
        """The offices editor as a page (Settings > Offices): what is stored now, suggestions in the background."""
        from .plugins.signin_threats import offices as model
        from .ui.offices import OfficesWindow

        def settings() -> dict:
            return self.cfg.get("plugins", self.ATTACK_PLUGIN, "settings", default={}) or {}

        def save(items: list) -> str | None:
            try:
                self.cfg.set("plugins", self.ATTACK_PLUGIN, "settings", value=model.save_into(settings(), items))
            except Exception as exc:
                log.exception("Offices could not be saved")
                return str(exc)
            log.info("Offices saved: %s", ", ".join(o.name for o in items) or "none")
            return None

        current = model.load(settings())
        win = self._offices_win = OfficesWindow(self.root, self, current, save, first_time=not current,
                                                parent=parent, on_close=on_close)

        def work() -> None:
            rt = self.plugins.get(self.ATTACK_PLUGIN)
            try:
                rows = rt.plugin.office_suggestions(self.plugins.build_context(self.ATTACK_PLUGIN)) if rt else []
            except Exception:
                log.exception("Office suggestions failed")
                rows = []
            self.ui_call(lambda: win.exists() and win.show_suggestions(rows))

        self._background(work, name="office-suggestions")
        return win

    def hosts_editor(self, parent: Any, on_close: Callable[[], None]):
        """The virtual-desktops editor as a page (Settings > Virtual desktops)."""
        from .plugins.signin_threats import hosts as model
        from .ui.hosts import HostsWindow

        def settings() -> dict:
            return self.cfg.get("plugins", self.ATTACK_PLUGIN, "settings", default={}) or {}

        def save(entries: list) -> str | None:
            try:
                self.cfg.set("plugins", self.ATTACK_PLUGIN, "settings", value=model.save_into(settings(), entries))
            except Exception as exc:
                log.exception("Virtual desktops could not be saved")
                return str(exc)
            log.info("Virtual desktops saved: %s", ", ".join(e["match"] for e in entries) or "none")
            return None

        win = self._hosts_win = HostsWindow(self.root, self, model.load(settings()), save, parent=parent, on_close=on_close)

        def work() -> None:
            rt = self.plugins.get(self.ATTACK_PLUGIN)
            try:
                rows = rt.plugin.host_suggestions(self.plugins.build_context(self.ATTACK_PLUGIN)) if rt else []
            except Exception:
                log.exception("Virtual desktop suggestions failed")
                rows = []
            self.ui_call(lambda: win.exists() and win.show_suggestions(rows))

        self._background(work, name="host-suggestions")
        return win

    def on_alerts_dismissed(self) -> None:
        """Reminders were dismissed from another window: the reminders, the history and the tray follow."""
        self._refresh_tray()
        self._refresh_reminders_if_visible()

    def open_alert(self, alert: Alert) -> None:
        """The details window of a stored alert (the same one the reminders open)."""
        self.reminders.open_details(alert)

    def reactivate(self, ids: Iterable[int]) -> int:
        """Alert history > Reactivate (Tk thread): the alerts are put back among the reminders - and what follows from it
        is settled at once, with them (AlertCenter.reactivate: their ties, the responses on record, the signals they are
        partners of). What that brings back as a scan would is announced as a scan's is; the alerts put back are shown
        without attention: the user just put them back. Returns how many were."""
        min_severity, quiet = self.min_severity(), self.quiet_entries()  # (the settings: read before, not inside)
        back: list[Alert] = []
        done = self.alerts.reactivate(ids, min_severity, quiet, back=back)
        self.on_alerts_reactivated()
        self._announce(back, "with alerts put back")
        return done

    def on_alerts_reactivated(self) -> None:
        """Alerts were put back among the reminders: show them there."""
        self._refresh_tray()
        self.reminders.show(attention=False)

    # ========================================================= tray state
    def reminder_counts(self) -> tuple[int, int]:
        """What the reminders list: their rows - one for each decision, an alert stands for its earlier open steps
        (radar.ui.story) - and how many of them hold something new. Only read here, on whichever thread asks (the
        tray's, the Tk thread, a scan): they are counted in the background after a change, a moment behind it (_count).
        Before the first count: the open alerts themselves."""
        with self._count_lock:
            counted = self._counted
            due = not self._counting and self.store.changes() != self._counted_at
            if due:
                self._counting = True
        if due:
            self._background(self._count, name="count")
        if counted is None:
            return self.alerts.count_active(), self.alerts.count_unseen()
        return counted

    def _count(self) -> None:
        """The reminders' rows counted (a background thread) - again if the store changed meanwhile - then the tray
        shows them."""
        from .ui import story

        try:
            while True:
                at = self.store.changes()
                try:
                    counted = story.counts(self.alerts)
                except Exception:
                    if self.stop_event.is_set():
                        raise
                    log.exception("The reminders could not be counted")
                    counted = self._counted  # (the numbers before stay: counted again after the next change)
                with self._count_lock:
                    self._counted, self._counted_at = counted, at
                    self._counting = again = self.store.changes() != at
                if not again:
                    break
        except Exception:  # (RADAR is stopping: its store is closed - nothing to count, nothing to say)
            with self._count_lock:
                self._counting = False
            log.debug("The reminders were not counted", exc_info=True)
            return
        self._refresh_tray()

    def tray_state(self) -> tuple[str, str]:
        n, unseen = self.reminder_counts()
        if self.paused:
            state, text = "paused", "monitoring paused"
        elif self.cfg.defaults_only:  # the settings file could not be read at start: RADAR does not scan (notice)
            state, text = "warn", "settings file cannot be read"
        elif not self.demo and not self.setup_done:
            state, text = "warn", "set-up not finished"
        elif self.auth.state == "other_tenant":
            state, text = "warn", "signed in to another tenant"
        elif self.auth.state == "required":
            state, text = "warn", "sign-in required"
        elif n:
            state, text = "alert", f"{n} reminder{'s' if n != 1 else ''}" + (f", {unseen} new" if unseen else "")
            if max(self._unfinished.values(), default=0) >= 2:  # (scans that keep failing are not hidden behind them)
                text += " - the last scans failed"
        elif self.last_error:
            state, text = "warn", "no connection, trying again" if self.offline else "last scan failed"
        elif self._running:
            since = self._since_text()  # (a scan that runs long says since when)
            state, text = "busy", f"scanning{since}" if since else "scanning..."
        else:
            state = "ok"
            text = f"last scan {timefmt.clock(self.last_scan)}" if self.last_scan else "starting..."
        return state, f"{APP_DISPLAY_NAME} - {text}"

    def status_line(self) -> str:
        if self.paused:
            return "Status: paused"
        if self._running:
            names = self.running_names()
            return f"Status: scanning{self._since_text()} ({', '.join(names)})"
        if self.auth.state == "required":
            return "Status: sign-in required"
        if self.last_error:
            return f"Status: {self.last_error[:80]}"
        if self.last_scan:
            return f"Status: OK, last scan {timefmt.clock(self.last_scan)}"
        return "Status: waiting for first scan"

    def running_names(self) -> list[str]:
        """The names of the plugins scanning right now. (The scheduler adds and removes them meanwhile: read from a
        copy, each looked up once.)"""
        return [rt.plugin.name for rt in (self.plugins.get(p) for p in list(self._running)) if rt]

    def plugin_status_text(self, rt: PluginRuntime) -> str:
        if rt.running:
            return (rt.status_text or "Running...")[:90]
        if rt.last_error:
            return f"Last run failed: {rt.last_error}"[:90]
        if rt.last_success:
            found = f"{rt.last_findings} finding" + ("" if rt.last_findings == 1 else "s")
            return f"Last run {timefmt.clock(rt.last_success)}: {rt.status_text or found}"[:90]
        return "Not run yet" if self.plugins.is_enabled(rt.plugin.id) else "Disabled"

    def entry_id_field(self, alert: Alert) -> str:
        rt = self.plugins.get(alert.plugin_id)
        return rt.plugin.entry_id_field if rt else ""

    def view_entry(self, alert: Alert | None, row: dict[str, str]) -> None:
        """Open the original sign-in log entry behind an evidence row (Tk thread; fetch runs in background)."""
        from .ui.entry import EntryWindow

        rt = self.plugins.get(alert.plugin_id) if alert else None
        if rt is None or not rt.plugin.entry_id_field:
            rt = self.plugins.get(self.ATTACK_PLUGIN)  # sign-in rows in alerts of other plugins (chains ...)
        if rt is None or not rt.plugin.entry_id_field:
            return
        entry_id = row.get(rt.plugin.entry_id_field, "")
        subtitle = "   ·   ".join(p for p in (row.get("User"), row.get("Time"), row.get("Application"),
                                               row.get("Result"), f"Request ID {entry_id}") if p)
        win = EntryWindow(self.root, entry_id, subtitle, row.get("_event", ""), app=self)
        plugin_id = rt.plugin.id

        def work() -> None:
            try:
                with self.pace.at_once():  # (a person waits: before the scans - the client is a scan's kind, the thread not)
                    record = rt.plugin.fetch_entry(self.plugins.build_context(plugin_id), row)
            except Exception as exc:
                log.warning("Fetching log entry %s failed: %s", entry_id, exc)
                self.ui_call(win.show_error, str(exc))
                return
            if record:
                self.ui_call(win.show_record, record)
            else:
                self.ui_call(win.show_error, "entry not found (Entra keeps sign-in logs for 30 days)")

        self._background(work, name="fetch-entry")

    # ================================================ links in detail views
    @property
    def resolver(self):
        from .resolver import Resolver

        if getattr(self, "_resolver", None) is None:
            self._resolver = Resolver(self.new_graph)
        return self._resolver

    def entity_action(self, entity: Any, action: str, row: dict | None = None, alert: Alert | None = None,
                      status: Callable[..., None] | None = None) -> None:
        """A click on a link in a detail view (Tk thread). ``status(text, error=False)`` reports progress."""
        from . import linkify

        say = status or (lambda text, error=False: None)
        url = linkify.static_url(entity, action)
        if url:
            self.open_link(url)
            say(f"Opened {url}")
            return
        if action == "view_signin":
            self.view_entry(alert, row if row and row.get("Sign-in ID") == entity.value else {"Sign-in ID": entity.value})
        elif action in ("view_audit", "view_correlation"):
            audit_id = entity.value if action == "view_audit" else ""
            corr = entity.value if action == "view_correlation" else (row or {}).get("Correlation ID", "")
            self.view_audit(audit_id, corr, row)
        elif action == "open_alert":
            ref = str(getattr(entity, "ref", "") or "")
            alert = self.alerts.get(int(ref)) if ref.isdigit() else None   # (a link that names the very alert)
            if alert is not None:
                self.reminders.open_details(alert)
            elif not self.open_alert_titled(entity.value):
                say(f"Alert '{entity.short}' is no longer stored (purged after the retention period).", True)
        else:
            self._resolve_and_open(entity, action, say)

    def _resolve_and_open(self, entity: Any, action: str, say: Callable[..., None]) -> None:
        from . import linkify

        kind = linkify.resolve_kind(entity, action)
        say(f"Looking up {entity.short} in Entra ID...")

        def report(text: str, error: bool = False) -> None:
            self.ui_call(say, text, error)

        def work() -> None:
            try:  # (whatever happens, the status says how it ended: "Looking up ..." never stays)
                info = self.resolver.resolve(kind, getattr(entity, "ref", "") or entity.value)
                if info is None:
                    report(f"{entity.short} was not found in this directory (deleted, external, or not a directory "
                           "object).", True)
                    return
                target = linkify.PRIMARY_ACTION.get(info["kind"], "") if action == "find_id" else action
                url = linkify.portal_url(target, info) if target else ""
                text = linkify.describe(info)
                if url:
                    self.open_link(url)
                    report(f"Opened in Entra: {text}")
                elif target in ("app_credentials", "app_owners") and info.get("kind") == "app":
                    report(f"{text}: no app registration in this tenant (it belongs to another organisation), "
                           "so there are no secrets or owners to show here.")
                else:
                    report(f"{entity.short} is the {text}.")
            except Exception as exc:
                log.warning("Lookup of %s %s failed: %s", kind, entity.value, exc)
                report(f"Could not look up {entity.short}: {exc}", True)

        self._background(work, name="resolve")

    def view_audit(self, audit_id: str = "", correlation_id: str = "", row: dict | None = None) -> None:
        """Show the audit entries of one operation in the app (Tk thread; fetch runs in background)."""
        from .resolver import fetch_audit_entries
        from .ui.entry import AuditWindow

        row = row or {}
        subtitle = "   ·   ".join(p for p in (row.get("Time"), row.get("Activity"), row.get("Initiated by"),
                                               f"Correlation ID {correlation_id}" if correlation_id else "",
                                               f"Audit ID {audit_id}" if audit_id else "") if p)
        win = AuditWindow(self.root, self, subtitle, highlight=audit_id)

        def work() -> None:
            try:
                with self.pace.at_once():  # (a person waits)
                    records = fetch_audit_entries(self.resolver.graph, audit_id, correlation_id)
            except Exception as exc:
                log.warning("Fetching audit entries %s/%s failed: %s", audit_id, correlation_id, exc)
                self.ui_call(win.show_error, str(exc))
                return
            if records:
                self.ui_call(win.show_records, records)
            else:
                self.ui_call(win.show_error, "entry not found (Entra keeps audit logs for 30 days)")

        self._background(work, name="fetch-audit")

    def open_alert_titled(self, title: str) -> bool:
        """Open the stored alert with this title (an earlier step, a correlated alert)."""
        alert = self.alerts.find_by_title(title)
        if alert is None:
            return False
        self.reminders.open_details(alert)
        return True

    def describe_origin(self, alert: Alert) -> str:
        if alert.is_system:
            return "RADAR"
        if alert.plugin_id == "correlation":
            return "Attack-chain correlation (steps of several detections)"
        rt = self.plugins.get(alert.plugin_id)
        if not rt:
            return alert.plugin_id
        rule = next((r.name for r in rt.plugin.rules if r.id == alert.rule_id), "")
        return f"{rt.plugin.name} > {rule}" if rule else rt.plugin.name

    # ==================================================== ongoing attacks
    ATTACK_PLUGIN = "signin_threats"
    ATTACK_RULES = {"guessing": ("distributed_attack", "brute_force", "mfa_exempt_watch", "password_spray"),
                    "known": ("password_not_completed", "mfa_fatigue"),
                    "sessions": ("session_theft", "aitm_replay")}
    REMINDER_STATE = {"active": "open", "snoozed": "snoozed", "dismissed": "dismissed", "muted": "logged only"}

    BADGE_HOURS = 72  # the period the figure on the navigation is counted for until the page shows another one

    def count_attacked_accounts(self, hours: float | None = None) -> int | None:
        """How many accounts are under attack right now - guessing, a known password, a stolen session - for the
        figure on the navigation (worker thread: it reads the sign-in history). What it was counted from is kept:
        the Ongoing attacks page opens with it instead of starting empty."""
        rt = self.plugins.get(self.ATTACK_PLUGIN)
        if rt is None or not hasattr(rt.plugin, "ongoing") or self.threat_data_as_of() is None:
            return None
        if hours is None:  # the period the page shows (it opens on BADGE_HOURS): one figure, the same in both places
            hours = self.__dict__.get("_attack_hours", self.BADGE_HOURS)
        result = rt.plugin.ongoing(self.plugins.build_context(self.ATTACK_PLUGIN), hours)
        self._keep_attacks(result, self.threat_data_as_of())
        return result.attacked_now

    def _keep_attacks(self, result: Any, as_of: datetime | None) -> None:
        """The overview last computed for a period: (it, the moment its data is from)."""
        kept = self.__dict__.setdefault("_attacks_kept", {})
        kept[float(result.hours)] = (result, as_of)

    def kept_attacks(self, hours: float) -> tuple[Any, datetime | None] | None:
        return self.__dict__.get("_attacks_kept", {}).get(float(hours))

    def _tell_attack_count(self, result: Any) -> None:
        """The page has loaded: the figure on the navigation is the one of what it shows, whatever period that is -
        and it is counted for that period from now on."""
        self._attack_hours = float(result.hours)
        main = getattr(self, "_main", None)
        if main is not None and main.exists():
            main.set_attack_count(result.attacked_now)

    def show_attacks(self) -> None:
        """Live overview of running password attacks (independent of reminders)."""
        self.show_main("attacks")

    def refresh_threat_data(self) -> str:
        """Read sign-ins AND accounts again now (one scan, so all data has the same age) and wait for it.
        Call from a worker thread. Returns '' or why it did not work."""
        rt = self.plugins.get(self.ATTACK_PLUGIN)
        if rt is None:
            return "sign-in threat detection is not available"
        if hasattr(rt.plugin, "request_full_refresh"):
            rt.plugin.request_full_refresh()
        finished, outcome = threading.Event(), {}
        self.scheduler.trigger(self.ATTACK_PLUGIN, done=lambda ok: (outcome.update(ok=ok), finished.set()))
        if not finished.wait(timeout=900):
            return "the scan did not finish within 15 minutes"
        if not outcome.get("ok"):
            return (rt.last_error or self.last_error or "the scan failed")[:160]
        return rt.plugin.refresh_error() if hasattr(rt.plugin, "refresh_error") else ""

    def threat_data_as_of(self) -> datetime | None:
        rt = self.plugins.get(self.ATTACK_PLUGIN)
        if rt is None or not hasattr(rt.plugin, "data_as_of"):
            return None
        return rt.plugin.data_as_of(self.plugins.build_context(self.ATTACK_PLUGIN))

    def load_attacks(self, win: Any, hours: float, refresh: bool = False, then_refresh: bool = False) -> None:
        """Compute the overview in the background (history analysis takes a few seconds).

        ``refresh``: read the data from Entra first. ``then_refresh``: show what the app has, then refresh."""
        rt = self.plugins.get(self.ATTACK_PLUGIN)
        if rt is None or not hasattr(rt.plugin, "ongoing"):
            win.show_error("sign-in threat detection is not available")
            return

        kept = None if refresh else self.kept_attacks(hours)
        if kept is not None:  # what the figure on the navigation was counted from: there at once, with its age
            self._show_attacks_result(win, kept[0], kept[1], True)

        def work() -> None:
            try:  # (the page always hears back: a refresh that fails must not leave it turning)
                error = self.refresh_threat_data() if refresh else ""
                result = rt.plugin.ongoing(self.plugins.build_context(self.ATTACK_PLUGIN), hours)
                as_of = self.threat_data_as_of()
            except Exception as exc:
                log.exception("Ongoing-attacks overview failed")
                self.ui_call(win.show_error, str(exc) or type(exc).__name__)
                return
            self._keep_attacks(result, as_of)
            self.ui_call(self._tell_attack_count, result)
            self.ui_call(self._show_attacks_result, win, result, as_of, then_refresh, error)
            if then_refresh:
                self.load_attacks(win, hours, refresh=True)

        self._background(work, name="attacks")

    def _show_attacks_result(self, win: Any, result: Any, as_of: datetime | None = None, busy: bool = False,
                             error: str = "") -> None:
        def reminder(section: str, row: Any) -> str:
            alert = self.alerts.latest_about(row.account, self.ATTACK_RULES[section], getattr(row, "user_id", ""))
            return self.REMINDER_STATE.get(alert.status, alert.status) if alert else "-"
        if result.hours != win.hours:
            return  # the user chose another period meanwhile; its own result follows
        win.show(result, reminder, as_of=as_of, busy=busy, error=error)

    # ========================================================= offices
    def show_offices(self) -> None:
        """Settings > Offices: names, places and IP addresses of the offices (first set-up and later)."""
        self.show_main("settings", "offices")

    def show_hosts(self) -> None:
        """Settings > Virtual desktops: Citrix / AVD / shared hosts whose place is not the person's."""
        self.show_main("settings", "hosts")

    # ======================================================== live map
    MAP_HEARTBEAT = "map.open"   # touched by the map process while its window is open
    MAP_SCAN_SECONDS = 120       # sign-ins are read this often while the map is open

    @staticmethod
    def map_command() -> list[str]:
        """The live map runs as a process of its own (``python -m radar.mapview``): this app never imports it, so
        the map cannot slow down, block or crash the scanning and the reminders."""
        import sys

        exe = sys.executable
        if getattr(sys, "frozen", False):  # the packaged program: the same exe starts the map (a process of its own)
            return [exe, "--mapview"]
        windowless = os.path.join(os.path.dirname(exe), "pythonw.exe")
        return [windowless if os.path.exists(windowless) else exe, "-m", "radar.mapview"]

    def show_map(self) -> None:
        """Tray: open the live sign-in map (starts only now; nothing of it is loaded before)."""
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
            subprocess.Popen(self.map_command(), creationflags=flags, close_fds=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            log.info("Live map started")
        except Exception as exc:
            log.exception("Live map could not be started")
            self.tray.notify(f"The live map could not be started: {exc}")

    MAP_REQUESTS = "map-requests"  # written by the map process: "open this user / device"

    def take_map_requests(self) -> None:
        """Clicks in the live map on a user, device or sign-in: open their detail view (Tk thread, called about
        once a second). Only these kinds, only the actions the detail views offer; anything else is dropped."""
        import json

        from . import linkify

        if not self.map_open():
            return
        folder = paths.plugin_data_dir(self.ATTACK_PLUGIN) / self.MAP_REQUESTS
        try:
            files = sorted(p for p in folder.iterdir() if p.suffix == ".json")
        except OSError:
            return
        for path in files[:5]:
            try:
                request = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                request = {}
            try:
                path.unlink()
            except OSError:
                continue  # could not take it: do not act on it twice
            kind, value, action = (str(request.get(k) or "") for k in ("kind", "value", "action"))
            if kind not in ("user", "device", "signin") or action not in {a for _l, a in linkify.ACTIONS.get(kind, [])} \
                    or not value or len(value) > 200:
                log.warning("Map request ignored: %r", request)
                continue

            def say(text: str, error: bool = False) -> None:
                if error:
                    self.tray.notify(text)

            self.entity_action(linkify.Entity(kind, value, 0, len(value)), action, status=say)

    def map_open(self) -> bool:
        """Is a live map window open right now? (one file-stat; the map process touches the file every 20 s)"""
        try:
            path = paths.plugin_data_dir(self.ATTACK_PLUGIN) / self.MAP_HEARTBEAT
            return datetime.now().timestamp() - path.stat().st_mtime < 60
        except OSError:
            return False

    # ================================================ MFA exposure report
    EXPOSURE_RULE = "mfa_exposure_report"

    def show_exposure_report(self) -> None:
        """Tray: the MFA exposure report (independent of the weekly reminder).

        Opens at once with the data the app has and refreshes it in the background (sign-ins and accounts in one
        scan); the window shows the age of the data and has a Refresh button."""
        rt = self.plugins.get(self.ATTACK_PLUGIN)
        if rt is None or not hasattr(rt.plugin, "exposure_report"):
            self.tray.notify("Sign-in threat detection is not available.")
            return

        def work() -> None:
            if self.threat_data_as_of() is None:  # nothing read yet: there is nothing to show first
                self.tray.notify("Reading accounts and MFA exclusions from Entra ID - the report opens in a moment.")
                error = self.refresh_threat_data()
                finding = self._build_exposure_report()
                if finding is None:
                    self.tray.notify(f"MFA exposure report: {error}" if error else self.NO_EXPOSURE)
                    return
                self.ui_call(self._open_exposure_report, finding, self.threat_data_as_of(), False, error)
                return
            finding = self._build_exposure_report()
            if finding is None:
                self.tray.notify(self.NO_EXPOSURE)
                return
            self.ui_call(self._open_exposure_report, finding, self.threat_data_as_of(), True, "")

        def said() -> None:  # (whatever goes wrong is said: the report was asked for and does not just stay away)
            try:
                work()
            except Exception as exc:
                log.exception("MFA exposure report could not be opened")
                self.tray.notify(f"The MFA exposure report could not be opened: {str(exc) or type(exc).__name__}"[:250])

        self._background(said, name="exposure-report")

    NO_EXPOSURE = "No account can sign in without MFA (no exclusions from the MFA policies)."

    def _build_exposure_report(self) -> Finding | None:
        rt = self.plugins.get(self.ATTACK_PLUGIN)
        try:
            return rt.plugin.exposure_report(self.plugins.build_context(self.ATTACK_PLUGIN))
        except Exception:
            log.exception("MFA exposure report failed")
            return None

    def _open_exposure_report(self, finding: Finding, as_of: datetime | None, refresh: bool, error: str,
                              replace: Any = None) -> None:
        """Open the report window (Tk thread); ``refresh``: start the background refresh for it right away."""
        from .ui.details import DetailsWindow

        win: Any = None
        win = DetailsWindow(self.root, self, Alert.from_finding(self.ATTACK_PLUGIN, finding),
                            on_dismiss=lambda _a: None, on_refresh=lambda: self.refresh_exposure_report(win))
        win.report = finding
        win.age.set(as_of, busy=False, error=error)
        if replace is not None and replace.exists():  # the new report takes the place of the old one, seamlessly
            try:
                win.top.geometry(replace.top.geometry())
                win.top.keep_place = True  # not moved to the mouse's screen: it stands in for the old window
                replace.top.after(400, replace.top.destroy)  # once the new window is visible
            except Exception:
                log.debug("could not replace the report window", exc_info=True)
        if refresh:
            self.refresh_exposure_report(win)

    def refresh_exposure_report(self, win: Any) -> None:
        """Refresh the data behind an open report; the window is only rebuilt if the report changed."""
        if not win.exists() or win.age.busy:
            return
        win.age.set(busy=True, keep_time=True)

        def work() -> None:
            try:  # (the window always hears back: a refresh that fails must not leave it turning)
                error = self.refresh_threat_data()
                finding = self._build_exposure_report()
                as_of = self.threat_data_as_of()
            except Exception as exc:
                log.exception("MFA exposure report could not be refreshed")
                self.ui_call(failed, str(exc) or type(exc).__name__)
                return
            self.ui_call(done, finding, as_of, error)

        def failed(error: str) -> None:
            if win.exists():
                win.age.set(busy=False, error=error, keep_time=True)

        def done(finding: Finding | None, as_of: datetime | None, error: str) -> None:
            if not win.exists():
                return
            if finding is None:  # nothing is exposed any more
                win.top.destroy()
                self.tray.notify(self.NO_EXPOSURE)
            elif self._same_report(finding, win.report):
                win.age.set(as_of, busy=False, error=error)
            else:
                self._open_exposure_report(finding, as_of, False, error, replace=win)

        self._background(work, name="exposure-refresh")

    @staticmethod
    def _same_report(a: Finding, b: Finding) -> bool:
        def content(f: Finding) -> tuple:
            fields = {k: v for k, v in f.fields.items() if k != "Data as of"}
            return f.title, f.summary, fields, f.evidence, f.score
        return content(a) == content(b)

    @property
    def exposure_reminder(self) -> bool:
        return self.plugins.rule_enabled(self.ATTACK_PLUGIN, self.EXPOSURE_RULE)

    def toggle_exposure_reminder(self) -> None:
        self.toggle_rule(self.ATTACK_PLUGIN, self.EXPOSURE_RULE)

    def open_attack_details(self, account: Any) -> None:
        """Current assessment of one attacked account (a live finding, not a stored reminder)."""
        from .ui.details import DetailsWindow

        alert = Alert.from_finding(self.ATTACK_PLUGIN, account.as_finding())
        alert.fields = {"Status": f"{account.status} (last attempt {timefmt.stamp(account.last)})",
                        **alert.fields}
        DetailsWindow(self.root, self, alert, on_dismiss=lambda _a: None)

    # ============================================================ actions
    def show_reminders_from_tray(self) -> None:
        def show() -> None:
            if not self.reminders.show(attention=False):
                self.tray.notify("No active security reminders.")
        self.ui_call(show)

    def scan_now(self, plugin_id: str | None = None) -> None:
        self.scheduler.trigger(plugin_id)

    def toggle_plugin(self, plugin_id: str) -> None:
        enabled = not self.plugins.is_enabled(plugin_id)
        self.plugins.set_enabled(plugin_id, enabled)
        log.info("Plugin %s %s", plugin_id, "enabled" if enabled else "disabled")
        if enabled:
            self.scheduler.reschedule(plugin_id)

    def toggle_rule(self, plugin_id: str, rule_id: str) -> None:
        self.plugins.set_rule_enabled(plugin_id, rule_id, not self.plugins.rule_enabled(plugin_id, rule_id))

    def toggle_pause(self) -> None:
        self.cfg.set("general", "paused", value=not self.paused)
        self.scheduler.wake()

    # ---------------------------------------------------------------- sound
    @property
    def sound_enabled(self) -> bool:
        return bool(self.cfg.get("general", "play_sound", default=True))

    @property
    def respect_mute(self) -> bool:
        return bool(self.cfg.get("general", "respect_system_mute", default=True))

    def play_reminder_sound(self) -> tuple[bool, str]:
        if not self.sound_enabled:
            return False, "reminder sound is turned off"
        return audio.play_reminder(respect_mute=self.respect_mute)

    def toggle_sound(self) -> None:
        self.cfg.set("general", "play_sound", value=not self.sound_enabled)

    def toggle_respect_mute(self) -> None:
        self.cfg.set("general", "respect_system_mute", value=not self.respect_mute)

    def test_sound(self) -> None:
        played, reason = self.play_reminder_sound()
        if not played:
            self.tray.notify(f"Reminder sound not played: {reason}.")

    # ----------------------------------------------------------- appearance
    @property
    def dark_mode(self) -> bool:
        return bool(self.cfg.get("general", "dark_mode", default=False))

    @property
    def animations(self) -> bool:
        return bool(self.cfg.get("general", "animations", default=True))

    def toggle_dark_mode(self) -> None:
        """Tray: switch light/dark; open windows recolour in place."""
        from .ui import theme

        dark = not self.dark_mode
        self.cfg.set("general", "dark_mode", value=dark)
        if self.root is not None:
            self.ui_call(theme.set_mode, self.root, dark)

    def toggle_animations(self) -> None:
        from .ui import theme

        enabled = not self.animations
        self.cfg.set("general", "animations", value=enabled)
        self.ui_call(theme.set_animations, enabled)

    def toggle_startup(self) -> None:
        if startup.is_enabled():
            startup.disable()
        else:
            startup.enable()

    def sign_in(self, select_account: bool = False) -> None:
        def work() -> None:
            try:
                user = self.auth.sign_in_interactive(select_account=select_account)
            except TenantChangedError:
                self._other_tenant()
                return
            except Exception as exc:
                log.warning("Interactive sign-in failed: %s", exc)
                self.tray.notify(f"Sign-in failed: {exc}"[:250])
                return
            for key in ("auth-required", "other-tenant"):
                self.alerts.resolve_system(key)
            self.last_error = None
            self.tray.notify(f"Signed in as {user}. Scanning now.")
            self.ui_call(self._refresh_reminders_if_visible)
            self.scan_now()
        self._background(work, name="sign-in")

    def use_windows_account(self) -> None:
        self.auth.use_windows_account()
        self.scan_now()

    # ------------------------------------------------------- another tenant
    def _other_tenant(self) -> None:
        """A sign-in led to another tenant than the stored data's: nothing is read; the user decides (reminder)."""
        self._report_problem(
            "other-tenant", "RADAR is signed in to another tenant than its stored data",
            f"Signed in as {self.auth.account or 'unknown'} (tenant {self.auth.other_tenant}). The alerts, sign-in "
            f"history and baselines RADAR has stored belong to tenant {tenant.known(self.cfg)}. Two tenants are "
            f"never mixed, so nothing is read until this is settled.",
            "Either sign in with an account of the original tenant, or start fresh for the new tenant: the stored "
            "data is moved to the folder 'archive' in RADAR's data folder (nothing is deleted) and RADAR restarts "
            "with new baselines. Settings stay - look through offices and exceptions afterwards.",
            [("Start fresh for this tenant", FRESH_START_LINK), ("Sign in with a different account", "radar://sign-in-select")])
        self.last_error = "signed in to another tenant"

    def start_fresh(self) -> None:
        """Reminder link: archive the stored data and restart for the tenant now signed in to (asks first)."""
        from tkinter import messagebox

        new = self.auth.other_tenant
        if not new or self.demo:
            return
        if not messagebox.askyesno(
                APP_DISPLAY_NAME,
                f"Start fresh for tenant {new}?\n\nThe stored alerts, sign-in history and baselines of tenant "
                f"{tenant.known(self.cfg) or 'unknown'} are moved to the folder 'archive' in RADAR's data folder. "
                f"Nothing is deleted.\n\nRADAR closes and starts again; close the live map first.", parent=self.root):
            return
        name = tenant.request_fresh_start(self.cfg, new)
        log.info("Fresh start requested for tenant %s (archive %s)", new, name)
        self.restart_requested = True
        self.quit()

    # ------------------------------------------------------------ new version
    UPDATE_DOWNLOADING = "Downloading {} %"
    UPDATE_CHECKING = "Checking the download"
    UPDATE_INSTALLING = "Installing - RADAR closes and starts again"

    def check_for_update(self, by_hand: bool = False) -> None:
        """Ask GitHub for the latest release (on the calling thread). A newer one is announced once with a
        notification - a click on it offers the update (or opens the release page) - and stays in the tray menu."""
        release = self.updates.check()
        self._refresh_tray()
        self.ui_call(self._show_update_status)  # Settings > New versions, if it is open
        if release is not None and self.tray:
            self._announce_update(release)
        elif by_hand and self.tray:
            newer = self.updates.available
            if newer is not None:
                self._announce_update(newer)
            elif not self.check_updates:
                self.tray.notify("The check for new versions is switched off (Settings).")
            else:
                self.tray.notify(f"RADAR {__version__} is the current version - or GitHub could not be reached.")

    def look_for_update(self) -> None:
        """Settings > Appearance and start > New versions > Look now."""
        self._background(lambda: self.check_for_update(by_hand=True), name="update-check")

    def open_update_page(self) -> None:
        from . import updates

        release = self.updates.available
        webbrowser.open(release.url if release else updates.RELEASES_PAGE)

    def _announce_update(self, release: Any) -> None:
        if self.can_update_now():
            self.tray.notify(f"RADAR {release.version} is available (you have {__version__}). Click here to update.",
                             on_click=self.offer_update)
        else:
            self.tray.notify(f"RADAR {release.version} is available (you have {__version__}). "
                             f"Click here to open the release page.", on_click=self.open_update_page)

    def can_update_now(self) -> bool:
        """Can Update now install the newer release that is known? Otherwise the link leads to the release page."""
        return self._can_install(self.updates.available)

    def _can_install(self, release: Any) -> bool:
        """Only the installed program, only a release with its installer and a published checksum, never the demo."""
        return not self.demo and release is not None and release.installable and updater.installable()

    def update_ready(self) -> bool:
        """Settings > New versions: can its Update now button be pressed right now?"""
        return self.can_update_now() and not self._updating

    def offer_update(self) -> None:
        """The notification, the tray line and Settings > Update now (any thread): ask, then update. A release that
        cannot be installed from here: the release page, as before."""
        self.ui_call(self._ask_update)

    def _ask_update(self) -> None:
        if not self.can_update_now():
            self.open_update_page()
            return
        if self._updating or self._asking_update:  # one question, one update: the one going on is shown
            if self._updating:
                self.show_main("settings", "appearance")
            return
        self._asking_update = True
        release = self.updates.available  # the one the question names is the one installed, whatever a check finds

        def ask() -> None:
            from .ui import confirm

            main = getattr(self, "_main", None)
            parent = main.top if main is not None and main.exists() else None
            try:
                yes = confirm.ask(
                    self.root, parent, f"Update RADAR to {release.version}?",
                    [f"RADAR {release.version}, {release.setup_size / (1024 * 1024):.1f} MB (you have {__version__}).",
                     "RADAR downloads the installer from GitHub and checks it against the checksum published for "
                     "this release.",
                     "Then RADAR closes, the new version is installed, and RADAR starts again. Your settings and data "
                     "stay.",
                     "An open live map loses its connection and must be opened again."],
                    "If the download does not match the checksum, nothing is installed.", yes="Update now", no="Later")
            finally:
                self._asking_update = False
            if not yes or self.start_update(release):
                return
            if self._updating:  # (one is going on after all: that one is shown)
                self.show_main("settings", "appearance")
            elif self.tray:
                self.tray.notify(f"RADAR {release.version} can no longer be installed from here; nothing was "
                                 f"downloaded. Click here for the release page.", on_click=self.open_update_page)
        # (after this turn of the UI queue, not inside it: the queue keeps going while the question waits)
        self.root.after(0, ask)

    def start_update(self, release: Any) -> bool:
        """Download and check ``release``'s installer - the one the question named -, then close: the installer is
        started once RADAR has stopped (pending_install, see __main__.after_run) and starts RADAR again. Asked first
        (offer_update). False when nothing was started - one is going on, or this release cannot be installed."""
        if not self._can_install(release):
            return False
        with self._update_lock:
            if self._updating:
                return False
            self._updating = True
        self._set_update_status(self.UPDATE_DOWNLOADING.format(0))
        self.show_main("settings", "appearance")  # where the progress is shown
        self._background(self._run_update, release, name="update")
        return True

    def _run_update(self, release: Any) -> None:
        log.info("Update to %s: downloading %s (%d bytes) from GitHub", release.version, release.setup_name,
                 release.setup_size)
        shown = [-1]

        def progress(done: int, total: int) -> None:
            if self.stop_event.is_set():  # Exit was chosen meanwhile: no more is downloaded into a closing program
                raise updater.Cancelled("RADAR is closing; nothing was installed.")
            percent = 100 if done >= total else min(99, done * 100 // max(1, total))
            if percent != shown[0]:  # (a line for each percent, not for each piece)
                shown[0] = percent
                self._set_update_status(self.UPDATE_CHECKING if percent == 100
                                        else self.UPDATE_DOWNLOADING.format(percent))
        try:
            setup = updater.download(release, progress=progress)
        except updater.Cancelled:
            self._update_stopped(release)
            return
        except updater.UpdateError as exc:
            self._update_failed(release, str(exc))
            return
        except Exception:  # noqa: BLE001 - whatever it was: RADAR keeps running, the update can be tried again
            log.exception("Update to %s failed", release.version)
            self._update_failed(release, "The update could not be completed; nothing was installed.")
            return
        if self.stop_event.is_set():  # Exit while the last piece came in: an Exit installs nothing
            updater.clean_up()
            self._update_stopped(release)
            return
        log.info("Update to %s: the download matches the published checksum; RADAR closes and then starts the "
                 "installer, which starts RADAR again", release.version)
        # Started only once the main loop has ended (__main__.after_run): the loop does not end while a question is
        # open, and the installer waits for RADAR to be gone for a minute only
        self.pending_install = (setup, release.version)
        self._set_update_status(self.UPDATE_INSTALLING)
        self.quit()

    def _update_failed(self, release: Any, message: str) -> None:
        log.warning("Update to %s did not happen: %s", release.version, message)
        with self._update_lock:
            self._updating = False
        self._set_update_status("")
        if self.tray:
            self.tray.notify(message)

    def _update_stopped(self, release: Any) -> None:
        """Exit was chosen while the download ran: nothing is installed, and RADAR is closing - nothing to tell."""
        log.info("Update to %s: stopped, RADAR is closing; nothing was installed", release.version)
        with self._update_lock:
            self._updating = False
        self.update_status = ""

    def _set_update_status(self, text: str) -> None:
        self.update_status = text
        self.ui_call(self._show_update_status)

    def _show_update_status(self) -> None:
        """Settings > New versions follows (Tk thread)."""
        main = getattr(self, "_main", None)
        if main is not None and main.exists():
            main.refresh_version()

    def tell_update_outcome(self) -> None:
        """At start: how an update started with Update now went (told once). Leftover downloads are removed."""
        try:
            outcome, version = updater.take_outcome()
        except Exception:  # noqa: BLE001 - never in the way of a start
            log.exception("The outcome of the last update could not be read")
            return
        if outcome == updater.UPDATED:
            log.info("Update: RADAR was updated to %s", version)
            if self.tray:
                self.tray.notify(f"RADAR was updated to {version}.")
        elif outcome == updater.NOT_COMPLETED:
            log.warning("Update: the update to %s did not complete, still %s (see logs\\%s)", version, __version__,
                        updater.SETUP_LOG)
            if self.tray:
                self.tray.notify(f"The update to RADAR {version} did not complete; this is still {__version__}. The "
                                 f"installer's log, {updater.SETUP_LOG}, is in the logs folder (Settings > Advanced > "
                                 f"Data folder). Click here for the release page.", on_click=self.open_update_page)
        elif outcome == updater.NOT_STARTED:
            log.warning("Update: the installer of %s could not be started, still %s", version, __version__)
            if self.tray:
                self.tray.notify(f"The update to RADAR {version} did not happen: the installer could not be started. "
                                 f"This is still {__version__}; nothing was installed. Click here for the release "
                                 f"page.", on_click=self.open_update_page)
        if outcome:  # the installer that just ran may still hold its file: removed a little later
            self._background(lambda: self.stop_event.wait(120) or updater.clean_up(), name="update-clean-up")

    @property
    def check_updates(self) -> bool:
        return bool(self.cfg.get("general", "check_for_updates", default=True))

    def toggle_check_updates(self) -> None:
        self.cfg.set("general", "check_for_updates", value=not self.check_updates)
        if not self.check_updates:  # what was known is forgotten - also where it is shown
            self.updates.available = None
            self._refresh_tray()
            self.ui_call(self._show_update_status)

    # ------------------------------------------------------ disk encryption
    def disk_status(self) -> disk.Status:
        """What Windows says about the disk RADAR keeps its data on (asked now)."""
        return disk.read(paths.data_dir())

    def check_disk(self) -> None:
        """Remind when the disk is not encrypted (once, until it is - or until the reminder is switched off)."""
        status, remind = self.disk.check()
        if not remind:
            if self.alerts.resolve_system(disk.ALERT_KEY):
                self.on_alerts_changed()
            return
        title, summary, recommendation = disk.reminder(status)
        if self.alerts.raise_system(disk.ALERT_KEY, title, summary, recommendation,
                                    [("Open the Windows encryption settings", disk.SETTINGS_LINK)], severity=Severity.LOW):
            log.info("Drive %s is not encrypted (%s): reminder raised", status.drive, status.what)
            self._attention()

    @property
    def remind_disk(self) -> bool:
        return bool(self.cfg.get("general", "remind_disk_not_encrypted", default=True))

    def toggle_remind_disk(self) -> None:
        self.cfg.set("general", "remind_disk_not_encrypted", value=not self.remind_disk)
        self.check_disk()  # off: the reminder goes at once; on: it is there if there is reason for it

    def open_disk_settings(self) -> None:
        disk.open_settings()

    # ------------------------------------------------------------- set-up
    @property
    def identity_label(self) -> str:
        from . import identity

        return identity.LABELS[identity.current(self.cfg.get("auth", default={}) or {})[0]]

    @property
    def setup_done(self) -> bool:
        """Has RADAR been set up - an identity chosen and a check passed? Until then sign-in and permission
        problems belong to the set-up window, not to the reminders."""
        done = self.cfg.get("general", "setup_done", default=None)
        if done is None:  # an installation from before this existed: set up if it has ever stored sign-ins
            done = self.auth.configured and (paths.plugin_data_dir(self.ATTACK_PLUGIN) / "signins.db").exists()
            self.cfg.set("general", "setup_done", value=bool(done))
        return bool(done)

    def apply_identity(self, values: dict[str, str]) -> None:
        """Store which application RADAR signs in as (from the set-up window); a change signs in afresh."""
        auth = self.cfg.get("auth", default={}) or {}
        if all(auth.get(k) == v for k, v in values.items()):
            return
        for key, value in values.items():
            self.cfg.set("auth", key, value=value)
        self.auth.reset()
        log.info("Set-up: sign-in identity set to %s", self.identity_label)

    def show_setup(self, run_now: bool = False) -> None:
        """Settings > Account and connection - and by itself while set-up is not finished."""
        def show() -> None:
            self._open_main("settings", "account")
            win = getattr(self, "_setup", None)
            if win is None or not win.exists():
                return
            log.info("Set-up page opened (set-up %s)", "finished" if self.setup_done else "not finished")
            if run_now and not win.busy:
                win.top.after(400, lambda: win.exists() and not win.busy and win.start(save=False))
        self.ui_call(show)

    def _setup_needed(self, why: str) -> None:
        """A scan could not sign in or read while set-up is not finished: bring up the set-up window (once per
        start - after that the tray icon says so and the menu opens it)."""
        log.warning("Set-up not finished: %s", why)
        self._refresh_tray()
        if not getattr(self, "_setup_prompted", False):
            self._setup_prompted = True
            self.show_setup(run_now=self.auth.configured)

    def run_setup_check(self, win: Any, other_account: bool = False) -> None:
        """Sign in and try each thing RADAR reads; the window is told step by step (background thread)."""
        from . import identity, setup_check

        def work() -> None:
            checks: list = []
            try:  # (the window always hears back: a check that stops on the way ends as one that did not pass)
                kind = identity.current(self.cfg.get("auth", default={}) or {})[0]
                if other_account:
                    try:
                        self.auth.sign_in_interactive(select_account=True)
                        first = setup_check.Check(setup_check.SIGN_IN, "Sign in", True, True, f"signed in as {self.auth.account}")
                    except Exception as exc:  # noqa: BLE001
                        first = setup_check.Check(setup_check.SIGN_IN, "Sign in", False, True, *setup_check.explain_auth(str(exc), kind))
                else:
                    first = setup_check.sign_in(self.auth, kind)
                if self.auth.state == "other_tenant":
                    self._other_tenant()
                checks.append(first)
                self.ui_call(win.step_done, first)
                if first.ok:
                    with self.pace.at_once():  # (a person waits for the check)
                        checks += setup_check.probe(self.new_graph(), self.auth.account or "", kind,
                                                    on_result=lambda c: self.ui_call(win.step_done, c))
            except Exception as exc:  # noqa: BLE001
                log.exception("The connection check stopped")
                checks.append(setup_check.Check("stopped", "Check", False, True, f"the check stopped ({type(exc).__name__}: {exc}).",
                                                "Check again in a moment. If this stays, the log (RADAR > Settings > About) says more."))
            self.ui_call(self._setup_checked, win, checks)
        self._background(work, name="setup-check")

    def _setup_checked(self, win: Any, checks: list) -> None:
        from . import setup_check

        if self.cfg.defaults_only:  # signing in may work on the defaults - RADAR does not scan on them
            checks = [setup_check.Check(
                "settings", "Settings file", False, True,
                f"its settings file cannot be read ({self.cfg.last_error}).",
                "Correct it first (the reminder 'RADAR's settings file cannot be read' opens it), or choose 'Start "
                "with the default settings' there; then check again.")] + list(checks)
        win.finished(checks)
        if setup_check.working(checks):
            self._setup_finished(scan=True)
        else:
            problem = setup_check.first_problem(checks)
            log.warning("Set-up check: RADAR cannot work yet (%s)", problem.detail if problem else "check did not finish")
            self._refresh_tray()

    def _setup_finished(self, scan: bool) -> None:
        """RADAR can sign in and read: from now on problems are reminders again, and the user is told it runs."""
        first_time = not self.setup_done
        self.cfg.set("general", "setup_done", value=True)
        for key in ["auth-required", "identity"] + [f"forbidden:{pid}" for pid in self.plugins.runtimes]:
            self.alerts.resolve_system(key)
        self.last_error = None
        self._auth_failures = 0
        log.info("Set-up %s: RADAR is working (signed in as %s, identity: %s)",
                 "finished" if first_time else "checked", self.auth.account, self.identity_label)
        main = getattr(self, "_main", None)
        if main is not None:
            self.ui_call(lambda: main.exists() and main.setup_finished())
        if first_time and self.tray:
            self.tray.notify("RADAR is set up and working. It keeps running here in the notification area and shows "
                             "a reminder when it finds something.")
        self.ui_call(self._refresh_reminders_if_visible)
        self._refresh_tray()
        if scan:
            self.scan_now()


    def reload_plugins(self) -> None:
        self.plugins.discover()
        errors = len(self.plugins.load_errors)
        loaded = len(self.plugins.runtimes)
        self.tray.notify(f"{loaded} plugin{'' if loaded == 1 else 's'} loaded" + (f", {errors} failed" if errors else ""))
        self.scheduler.wake()

    def open_link(self, url: str) -> None:
        if url == IDENTITY_LINK:
            self.show_setup(run_now=True)
        elif url == SIGN_IN_LINK:
            self.sign_in(False)
        elif url == "radar://sign-in-select":
            self.sign_in(True)
        elif url == FRESH_START_LINK:
            self.start_fresh()
        elif url == disk.SETTINGS_LINK:
            self.open_disk_settings()
        elif url == SETTINGS_FILE_LINK:
            self.open_config()
        elif url == SETTINGS_ASIDE_LINK:
            self.set_settings_aside()
        else:
            webbrowser.open(url)

    def open_config(self) -> None:
        subprocess.Popen(["notepad.exe", str(paths.config_path())])

    def _settings_checked(self) -> None:
        """A settings file that cannot be read (a slip in an edit, a damaged file) is said - its error and where it is -
        until it can be read again. It is left as it is and nothing is written into it meanwhile; at start RADAR then
        has nothing but its default settings and does not scan on them, later it goes on with what it read last.
        (Not on the window's thread: read at last after a start on the defaults, the store is brought in line - on a big
        one that takes a while.)"""
        with self._settings_lock:
            self._check_settings()

    def _check_settings(self) -> None:
        error, start = self.cfg.last_error, self.cfg.defaults_only
        if (error, start) == self._settings_said:
            return
        was, self._settings_said = self._settings_said, (error, start)
        if not error:
            resolved = self.alerts.resolve_system(SETTINGS_KEY) and was is not None
            if was is not None and was[1]:  # read at last after a start on the defaults: RADAR works with it now
                log.info("The settings file can be read again: RADAR scans")
                self.last_error = None
                # (the screen follows once the store is in line: what the settling moved or muted as well as the notice)
                if not self._announce(self._settle_at_start(), "once the settings file could be read"):
                    self.on_alerts_changed()
                if not self.demo:
                    self._background(self.settle_after_update, name="settle")
                self.scan_now()
            elif resolved:
                self.on_alerts_changed()
            elif was is None:  # (the look as RADAR starts: a file put right while it started - after the store was
                self._settle_at_start()  # left as it was on the defaults - is read now: the store is brought in line)
            return
        path = self.cfg.path
        try:
            saved = f" (saved {timefmt.stamp(datetime.fromtimestamp(path.stat().st_mtime, timezone.utc))})"
        except OSError:
            saved = ""
        if start:
            if was is None:  # (a start that cannot scan is said at every start, also when it was dismissed before)
                self.alerts.resolve_system(SETTINGS_KEY)
            self.last_error = "the settings file cannot be read"
            summary = (f"{path}{saved} has an error: {error}. RADAR does not scan until it can be read - with the "
                       "default settings it would know no break-glass accounts, offices or exceptions. The file is left "
                       "as it is.")
            recommendation = ("Correct the file and save it: RADAR reads it again by itself and scans. Or start with "
                              "the default settings: the file is kept under another name in the same folder.")
            choice = "Start with the default settings"
        else:
            summary = (f"{path}{saved} has an error: {error}. RADAR goes on with the settings it read before. Until "
                       "the file can be read, nothing is written into it: what you change in RADAR's settings "
                       "meanwhile is not saved.")
            recommendation = ("Correct the file and save it: RADAR reads it again by itself. Or keep the settings in "
                              "use: the file is kept under another name in the same folder, and they are written in "
                              "its place.")
            choice = "Keep the settings in use"
        self._tell(SETTINGS_KEY, "RADAR's settings file cannot be read", summary, recommendation,
                   [("Open the settings file", SETTINGS_FILE_LINK), (choice, SETTINGS_ASIDE_LINK)])
        self._refresh_tray()

    def set_settings_aside(self) -> None:
        """Notice link: the settings file that cannot be read is kept under another name, and RADAR goes on with the
        settings in use - at start its default settings - written in its place. Asks first."""
        from tkinter import messagebox

        if not self.cfg.last_error:
            return
        start = self.cfg.defaults_only
        mine = tenant.known(self.cfg)  # (kept in radar.db too: the defaults go on with it)
        if not messagebox.askyesno(
                APP_DISPLAY_NAME,
                "Start with the default settings?\n\nThe settings file is kept as it is, under another name in the "
                "same folder. RADAR starts over with its default settings: the set-up asks again how RADAR signs in, "
                "and break-glass accounts, offices and exceptions are empty until you enter them again. "
                + (f"The alerts and the sign-in history stay, with the tenant they were read from ({mine}): a sign-in "
                   "to another tenant reads nothing into them." if mine else
                   "The alerts and the sign-in history stay; they belong to the tenant of the next sign-in.")
                if start else
                "Keep the settings in use?\n\nThe settings file is kept as it is, under another name in the same "
                "folder, and the settings RADAR uses now are written in its place. What was changed in the file since "
                "RADAR last read it is only in the kept copy.", parent=self.root):
            return
        try:
            kept = self.cfg.set_aside()
        except OSError as exc:
            log.warning("The settings file could not be set aside: %s", exc)
            messagebox.showwarning(APP_DISPLAY_NAME, f"The settings file could not be set aside: {exc}", parent=self.root)
            return
        log.info("The settings file that could not be read is kept as %s; RADAR goes on with %s", kept,
                 "its default settings" if start else "the settings in use")
        # (at start on the defaults this brings the store in line - _settle_at_start -, which takes a while on a big one:
        #  not on the window's thread)
        self._background(self._settings_checked, name="settings")
        if start and not self.demo and not self.setup_done:
            self.show_setup()

    def open_log(self) -> None:
        subprocess.Popen(["notepad.exe", str(paths.log_file())])

    def open_data_dir(self) -> None:
        os.startfile(paths.data_dir())  # noqa: S606 - opens Explorer

    def allow_user_plugin(self, name: str) -> None:
        """Tray > Plugins > (new) ...: a file in the plugins folder is only loaded after this question."""
        def ask() -> None:
            from tkinter import messagebox

            if not messagebox.askyesno(
                    APP_DISPLAY_NAME,
                    f"Load the plugin '{name}'?\n\nA plugin is a program. It runs with your rights and can use RADAR's "
                    f"sign-in to Microsoft Graph. Only allow a plugin you wrote or have read.", parent=self.root,
                    default=messagebox.NO):
                return
            self.plugins.allow_user_plugin(name)
            log.info("User plugin %s allowed", name)
            self.reload_plugins()
        self.ui_call(ask)

    def open_plugins_dir(self) -> None:
        os.startfile(paths.user_plugin_dir())  # noqa: S606
