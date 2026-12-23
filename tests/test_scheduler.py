import logging
import threading
import time
from types import SimpleNamespace

import pytest

from radar.config import ConfigManager
from radar.plugin_manager import PluginManager
from radar.scheduler import Scheduler
from radar.store import Store


class FakeRuntime:
    def __init__(self, pid):
        self.plugin = type("P", (), {"id": pid})()


class FakePlugins:
    def __init__(self):
        self.enabled = {"a": True, "b": False}

    def ordered(self):
        return [FakeRuntime("a"), FakeRuntime("b")]

    def is_enabled(self, pid):
        return self.enabled[pid]

    def interval_seconds(self, pid):
        return 3600

    def again(self, pid):
        return False


class FakeApp:
    def __init__(self, tmp_path):
        self.stop_event = threading.Event()
        self.cfg = ConfigManager(tmp_path / "config.json")
        self.cfg.set("general", "startup_delay_seconds", value=0)
        self.cfg.set("general", "tick_seconds", value=5)
        self.plugins = FakePlugins()
        self.paused = False
        self.runs: list[str] = []
        self.ran = threading.Event()

    def on_tick(self):
        pass

    def run_plugin(self, pid):
        self.runs.append(pid)
        self.ran.set()
        return True


def test_scheduler_thread_runs_enabled_plugins_and_forced_runs(tmp_path):
    app = FakeApp(tmp_path)
    sched = Scheduler(app)
    sched.start()  # must not clash with threading.Thread internals
    try:
        sched.wake()
        assert app.ran.wait(5)
        assert app.runs == ["a"]  # b is disabled, a not due again for an hour
        app.ran.clear()
        sched.trigger("b")  # forced run works even for a disabled plugin
        assert app.ran.wait(5)
        assert app.runs == ["a", "b"]
        app.paused = True
        app.ran.clear()
        sched.trigger()  # "scan now" while paused still runs enabled plugins
        assert app.ran.wait(5)
        assert app.runs[-1] == "a"
    finally:
        app.stop_event.set()
        sched.wake()
        sched.join(5)
    assert not sched.is_alive()


# ------------------------------------------------------------------------------------------------ settings of no use
# No value in the settings file ends the scheduler or fails its tick: one that is no number of seconds (or minutes)
# counts as the default, said once in the log; whatever goes wrong in one turn is said, and the next turn comes.
def said(caplog, name):
    return [r.getMessage() for r in caplog.records if name in r.getMessage() and r.levelno == logging.WARNING]


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 10 ** 400, "15m", [15], True], ids=repr)
def test_an_interval_that_is_no_number_of_minutes_counts_as_the_default_and_ends_no_tick(tmp_path, caplog, value):
    # (json reads NaN, Infinity and 1e400 as floats: int(nan * 60) raised - every tick failed, nothing was scanned)
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None, user_dir=tmp_path / "plugins",
                       stop_event=threading.Event())
    pm.discover()
    default = pm.runtimes["signin_threats"].plugin.default_interval_minutes
    cfg.set("plugins", "signin_threats", "interval_minutes", value=value)
    with caplog.at_level(logging.WARNING):
        seconds = [pm.interval_seconds("signin_threats") for _ in range(3)]
    expected = max(60, int(default * 60)) if value is not True else 60   # (true: 1 minute, as it always was)
    assert seconds == [expected] * 3
    assert len(said(caplog, "interval_minutes")) == (0 if value is True else 1)


@pytest.mark.parametrize("minutes, seconds", [(5, 300), (0.5, 60), (2.5, 150), ("10", 600), (0, 60), (-3, 60)])
def test_an_interval_of_minutes_is_kept_to_as_it_always_was(tmp_path, minutes, seconds):
    cfg = ConfigManager(tmp_path / "config.json")
    pm = PluginManager(cfg, Store(":memory:"), graph_factory=lambda: None, user_dir=tmp_path / "plugins",
                       stop_event=threading.Event())
    pm.discover()
    cfg.set("plugins", "signin_threats", "interval_minutes", value=minutes)
    assert pm.interval_seconds("signin_threats") == seconds


def scheduler_with(general, turns=1):
    """A scheduler whose settings are ``general`` (what they lack: the default), for ``turns`` turns of its loop - each
    wait returns at once (``waits``: how long each was to be); RADAR stops in the wait after the last turn."""
    waits = []
    app = SimpleNamespace(stop_event=SimpleNamespace(is_set=lambda: len(waits) > turns),
                          cfg=SimpleNamespace(get=lambda section, key, default=None: general.get(key, default)))
    s = Scheduler(app)
    s._wake = SimpleNamespace(wait=lambda timeout: waits.append(timeout), clear=lambda: None, set=lambda: None)
    s.waits = waits
    return s


@pytest.mark.parametrize("value", ["30s", float("nan"), float("inf"), [5], {"s": 5}], ids=repr)
def test_a_tick_that_is_no_number_of_seconds_does_not_end_the_scheduler(caplog, value):
    # (int("30s") raised out of the loop, before any try: the scheduler's thread ended and RADAR scanned no more)
    s = scheduler_with({"tick_seconds": value}, turns=3)
    ticks = []
    s._tick = lambda: ticks.append(1)
    with caplog.at_level(logging.WARNING):
        s.run()
    assert s.waits == [30.0] * 4 and len(ticks) == 3
    assert len(said(caplog, "general.tick_seconds")) == 1


@pytest.mark.parametrize("value, wait", [(5, 5.0), (60, 60.0), ("45", 45.0), (2, 5.0), (0, 30.0), (None, 30.0),
                                         (7.9, 7.0), (10 ** 20, threading.TIMEOUT_MAX),
                                         (10 ** 400, threading.TIMEOUT_MAX)])
def test_a_tick_of_seconds_is_kept_to_as_it_always_was_and_never_longer_than_a_wait_can_be(value, wait):
    s = scheduler_with({"tick_seconds": value})
    s._tick = lambda: None
    s.run()
    assert set(s.waits) == {wait}


@pytest.mark.parametrize("value", ["20s", float("inf"), [0]], ids=repr)
def test_a_startup_delay_that_is_no_number_of_seconds_counts_as_the_default_and_fails_no_tick(caplog, value):
    s = scheduler_with({"startup_delay_seconds": value}, turns=2)
    s.app.on_tick, s.app.paused = (lambda: None), False
    s.app.plugins = FakePlugins()
    s.app.run_plugin = lambda pid: True
    with caplog.at_level(logging.WARNING):
        s.run()
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert s._due == {"a": s._t0 + 20, "b": s._t0 + 20}   # (not yet due: the default delay counts from the start)
    assert len(said(caplog, "general.startup_delay_seconds")) == 1


@pytest.mark.parametrize("value", [float("nan"), -float("inf"), -5, 0, False, None])
def test_a_startup_delay_of_nan_or_below_0_is_no_wait_as_it_always_was(caplog, value):
    # (a plug-in is due once its time is not later than now - with nan or -infinity it always was at once)
    s = scheduler_with({"startup_delay_seconds": value}, turns=2)
    s.app.on_tick, s.app.paused = (lambda: None), False
    s.app.plugins = FakePlugins()
    ran = []
    s.app.run_plugin = lambda pid: ran.append(pid) or True
    with caplog.at_level(logging.WARNING):
        s.run()
    assert ran == ["a"]                                  # (at once - "b" is switched off)
    assert said(caplog, "general.startup_delay_seconds") == []


def test_whatever_goes_wrong_in_one_turn_is_said_and_the_next_turn_comes(caplog):
    s = scheduler_with({}, turns=3)
    ticks = []

    def tick():
        ticks.append(1)
        if len(ticks) == 1:
            raise RuntimeError("example failure")

    s._tick = tick
    s.app.cfg.get = lambda section, key, default=None: (_ for _ in ()).throw(PermissionError(13, "locked"))
    with caplog.at_level(logging.WARNING):
        s.run()                                        # (the settings cannot be read either: the defaults count)
    assert len(ticks) == 3 and s.waits == [30.0] * 4
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR].count("Scheduler tick failed") == 1


def test_a_setting_that_cannot_be_read_is_said_once_while_it_lasts_not_at_every_tick(caplog):
    # the settings file locked by another program for five turns, readable for one, then locked again: said once for
    # each time it could not be read (with what went wrong) - not a traceback at every tick
    s = scheduler_with({"tick_seconds": 10}, turns=8)
    ticks = []
    s._tick = lambda: ticks.append(1)
    real = s.app.cfg.get

    def get(section, key, default=None):
        if len(ticks) != 5:
            raise PermissionError(13, "The process cannot access the file")
        return real(section, key, default)

    s.app.cfg.get = get
    with caplog.at_level(logging.WARNING):
        s.run()
    assert s.waits == [30.0] * 5 + [10.0] + [30.0] * 3                   # (the default while it cannot be read)
    told = [r for r in caplog.records if "could not be read" in r.getMessage()]
    assert [r.getMessage() for r in told] == ["The setting general.tick_seconds could not be read: the default, 30, "
                                              "is used"] * 2
    assert all(r.exc_info for r in told)                                   # (what went wrong, with it)


def test_after_a_wake_up_the_scheduler_waits_its_tick_again_it_never_spins():
    # (without clearing the wake-up the loop no longer waits after the first "scan now": every turn would ask
    # on_tick and the plug-ins what is due, at full speed)
    turns = []
    app = SimpleNamespace(stop_event=threading.Event(), paused=False,
                          cfg=SimpleNamespace(get=lambda *a, default=None: {"tick_seconds": 30}.get(a[-1], default)),
                          plugins=SimpleNamespace(ordered=lambda: []), on_tick=lambda: turns.append(time.monotonic()))
    sched = Scheduler(app)
    sched.start()
    try:
        sched.wake()                                            # "scan now"
        deadline = time.monotonic() + 30
        while not turns and time.monotonic() < deadline:
            time.sleep(0.01)
        time.sleep(1.0)                                         # a tick is 30 s: no second turn comes meanwhile
        assert len(turns) == 1
    finally:
        app.stop_event.set()
        sched.wake()
        sched.join(10)
    assert not sched.is_alive()


def test_a_wait_that_fails_is_said_and_the_loop_pauses_it_never_spins(caplog):
    s = scheduler_with({}, turns=2)
    paused, ticks = [], []
    s.app.stop_event.wait = lambda seconds: paused.append(seconds)
    s._wake = SimpleNamespace(wait=lambda timeout: (s.waits.append(timeout), 1 / 0), clear=lambda: None)
    s._tick = lambda: ticks.append(1)
    with caplog.at_level(logging.ERROR):
        s.run()
    assert paused == [30] * 3 and len(ticks) == 2           # (each failed wait: a pause of a tick, then the turn)
    assert [r.getMessage() for r in caplog.records] == ["Scheduler wait failed"] * 3
