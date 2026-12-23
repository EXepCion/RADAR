"""Background scheduler: runs due plugins, handles "run now", pause and snooze wake-ups."""
from __future__ import annotations

import logging
import math
import threading
import time
from typing import TYPE_CHECKING

from .config import shown

if TYPE_CHECKING:  # pragma: no cover
    from datetime import datetime

    from .app import App

log = logging.getLogger(__name__)
RETRY_AFTER_FAILURE = 300  # seconds
TICK, STARTUP_DELAY = 30, 20  # seconds: general.tick_seconds and general.startup_delay_seconds by default


class Scheduler(threading.Thread):
    def __init__(self, app: "App"):
        super().__init__(name="scheduler", daemon=True)
        self.app = app
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self._forced: set[str] = set()
        self._waiting: dict[str, list] = {}  # plugin id -> callbacks(ok) to call after its next run
        self._last_run: dict[str, float] = {}
        self._due: dict[str, float] = {}
        self._t0 = time.monotonic()
        self._said: set[tuple[str, str]] = set()  # settings of no use said in the log already (the scheduler's thread)
        self._failing: dict[str, str] = {}  # setting -> why it cannot be read, said in the log (see _setting)

    # ------------------------------------------------------------ control
    def wake(self) -> None:
        self._wake.set()

    def trigger(self, plugin_id: str | None = None, done=None) -> None:
        """Run a plugin (or all enabled plugins) as soon as possible, even while paused.
        ``done(ok)`` is called (scheduler thread) when the run of ``plugin_id`` has finished."""
        with self._lock:
            self._forced.add(plugin_id or "*")
            if done is not None and plugin_id:
                self._waiting.setdefault(plugin_id, []).append(done)
        self._wake.set()

    def next_scan(self) -> "datetime | None":
        """When the next plugin is due (None: nothing is scheduled yet, or everything is switched off)."""
        from datetime import datetime, timedelta, timezone

        pm = self.app.plugins
        due = [self._due[rt.plugin.id] for rt in pm.ordered() if pm.is_enabled(rt.plugin.id) and rt.plugin.id in self._due]
        if not due:
            return None
        return datetime.now(timezone.utc) + timedelta(seconds=max(0.0, min(due) - time.monotonic()))

    def reschedule(self, plugin_id: str) -> None:
        """Make a plugin due now (e.g. right after it was enabled)."""
        with self._lock:
            self._due[plugin_id] = 0.0
        self._wake.set()

    def _map_wants_scan(self, pid: str) -> bool:
        try:
            if not self.app.map_open():
                return False
            last = self._last_run.get(pid, 0.0)
            return time.monotonic() - last >= self.app.MAP_SCAN_SECONDS
        except Exception:
            return False

    # --------------------------------------------------------------- loop
    def run(self) -> None:
        """Wait a tick (or a wake-up), run what is due - until RADAR stops. Whatever goes wrong in one turn is said in
        the log, and the next turn comes as usual: the scheduler never ends before RADAR does."""
        log.info("Scheduler started")
        while not self.app.stop_event.is_set():
            try:
                self._wake.wait(timeout=self._tick_seconds())
                self._wake.clear()
            except Exception:  # noqa: BLE001 - it did not wait: it must not go round without waiting either
                log.exception("Scheduler wait failed")
                self._pause()
            if self.app.stop_event.is_set():
                break
            try:
                self._tick()
            except Exception:
                log.exception("Scheduler tick failed")
        log.info("Scheduler stopped")

    def _pause(self) -> None:
        """A tick's default time without the wake-up: a wait that failed is never a loop that spins."""
        try:
            self.app.stop_event.wait(TICK)
        except Exception:  # noqa: BLE001
            time.sleep(TICK)

    def _tick_seconds(self) -> float:
        """general.tick_seconds: 5 at least, and no longer than a wait can be - one that is no number of seconds
        ("30s", nan, infinity, a list) counts as the default, 30, said once. Never an error: the loop waits on it."""
        value = self._setting("tick_seconds", TICK)
        try:
            seconds = int(value or TICK)
        except (TypeError, ValueError, OverflowError):
            self._unfit("tick_seconds", value, "a number of seconds", TICK)
            seconds = TICK
        return float(min(max(5, seconds), threading.TIMEOUT_MAX))

    def _startup_delay(self) -> float:
        """general.startup_delay_seconds: one that is no number of seconds (text, a list) - or infinity, with which no
        plugin would ever be due - counts as the default, 20, said once. nan and -infinity are no wait, as they always
        were (a plug-in is due once its time is not later than now)."""
        value = self._setting("startup_delay_seconds", STARTUP_DELAY)
        try:
            seconds = float(value or 0)
        except (TypeError, ValueError, OverflowError):
            seconds = math.inf
        if seconds == math.inf:
            self._unfit("startup_delay_seconds", value, "a number of seconds", STARTUP_DELAY)
            return STARTUP_DELAY
        return seconds if math.isfinite(seconds) else 0.0

    def _setting(self, key: str, default: float) -> object:
        """A setting of the scheduler - its default when the settings cannot be read now (said in the log once while
        it lasts, not at every tick)."""
        try:
            value = self.app.cfg.get("general", key, default=default)
        except Exception as exc:  # noqa: BLE001 - whatever it was: the scheduler goes on with the default
            why = f"{type(exc).__name__}: {exc}"
            if self._failing.get(key) != why:
                self._failing[key] = why
                log.exception("The setting general.%s could not be read: the default, %s, is used", key, default)
            return default
        self._failing.pop(key, None)
        return value

    def _unfit(self, key: str, value: object, what: str, default: float) -> None:
        """Say once for each setting and value that it is no use, and that its default is used."""
        said = shown(value)
        if (key, said) not in self._said:
            self._said.add((key, said))
            log.warning("config.json: general.%s is %s, not %s - the default, %s, is used", key, said, what, default)

    def _tick(self) -> None:
        self.app.on_tick()
        with self._lock:
            forced, self._forced = self._forced, set()
        startup_delay = self._startup_delay()
        paused = self.app.paused
        pm = self.app.plugins
        for rt in pm.ordered():
            if self.app.stop_event.is_set():
                return
            pid = rt.plugin.id
            enabled = pm.is_enabled(pid)
            is_forced = pid in forced or ("*" in forced and enabled)
            if not is_forced:
                due = self._due.setdefault(pid, self._t0 + startup_delay)
                if pid == getattr(self.app, "ATTACK_PLUGIN", None) and self._map_wants_scan(pid):
                    due = 0.0  # a live map is open: read sign-ins more often than the normal interval
                if paused or not enabled or due > time.monotonic():
                    continue
            with self._lock:
                waiting = self._waiting.pop(pid, [])
            try:
                ok = self.app.run_plugin(pid)
            except Exception:
                ok = False
                log.exception("Plugin run %s failed", pid)
            self._last_run[pid] = time.monotonic()
            for callback in waiting:
                try:
                    callback(ok)
                except Exception:
                    log.exception("Scan callback failed")
            interval = pm.interval_seconds(pid)
            if ok and pm.again(pid):
                # it has more to do right away (a backlog judged in portions): due at once, and the loop does not
                # wait for the next tick
                self._due[pid] = 0.0
                self._wake.set()
            else:
                self._due[pid] = time.monotonic() + (interval if ok else min(interval, RETRY_AFTER_FAILURE))
