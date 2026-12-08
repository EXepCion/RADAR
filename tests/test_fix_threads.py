"""Fix round 1.0.15, group "threads": what RADAR's threads must never do to each other.

- A closed window's Tk objects (images, fonts, variables) are let go of on the Tk thread - never by a scan, watchdog,
  tray or search thread calling into Tcl, which waits for the Tk thread while it may hold a lock the Tk thread waits
  for (the alert store's): RADAR would stand still for good.
- The tray's numbers are read, not worked out, on the thread that asks (the tray thread on a right-click, the Tk thread
  after every selection or dismissal): the rows of the reminders are counted in the background after a change.
- The run of the rules after an update never takes back what a scan stored after it read the history.
- "Dismiss all" dismisses what the list shows - not an alert a scan is storing at that moment.
- A settings file that cannot be read is what the tray and the main window's status say (RADAR does not scan).

Made-up data only (contoso.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)."""
import gc
import os
import subprocess
import sys
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import weakref
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_ui import FakeApp, root  # noqa: F401  (the Tk fixture)

from radar.alerts import ACTIVE, DISMISSED, Alert, AlertCenter
from radar.plugin_api import Finding, Severity
from radar.store import Store

REPO = Path(__file__).resolve().parents[1]
NOW = datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture
def app(tmp_path, monkeypatch):
    """A real App on an empty data folder, without windows: what the UI would be asked to do is done at once."""
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    a = App(demo=True)
    a.cfg.set("general", "setup_done", value=True)
    a.shown = []
    a.reminders = SimpleNamespace(show=lambda attention=False: a.shown.append(attention), visible=False,
                                  refresh=lambda: None)
    a.ui_call = lambda fn, *args: fn(*args)
    a.tray = None
    yield a
    a.stop_event.set()
    a.store.close()


def _until(check, seconds: float = 30.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.05)
    return bool(check())


def _child(tmp_path, script: str, *args: str, timeout: int = 300) -> str:
    """Run ``script`` in a Python process of its own (a hang there cannot stop this test run); its output."""
    env = {**os.environ, "RADAR_HOME": str(tmp_path / "home"),
           "PYTHONPATH": os.pathsep.join([str(REPO / "src"), str(REPO / "tests")])}
    try:
        out = subprocess.run([sys.executable, "-c", script, *args], cwd=str(tmp_path), env=env, capture_output=True,
                             text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return f"killed after {timeout} s: {exc.stdout or ''}{exc.stderr or ''}"
    return (out.stdout + out.stderr).strip()


# ============================================================== n1: Tk objects are let go of on the Tk thread
EVERY_WINDOW = r'''
import collections, faulthandler, gc, threading, time, tkinter as tk
from datetime import datetime, timedelta, timezone

gc.disable()   # what the closed windows leave is collected below - on a scan thread, as Python may do it in RADAR
from radar.app import App
from radar.plugin_api import Finding, Severity
from radar.ui import theme
from radar.ui.reminder import ReminderWindow

root = tk.Tk()
root.withdraw()
theme.init(root)
app = App(demo=True)
app.cfg.set("general", "setup_done", value=True)
app.root, app.tray = root, None
pending = collections.deque()   # what other threads hand to the Tk thread: run by settle() below
app.ui_call = lambda fn, *a: pending.append((fn, a))
app._background = lambda fn, *a, name="": pending.append((fn, a))
app.refresh_threat_data = lambda: ""
app.show_map = lambda: None
app.reminders = ReminderWindow(root, app)
now = datetime.now(timezone.utc).replace(microsecond=0)
app.alerts.ingest("signin_threats", [Finding(
    key="k1", rule_id="impossible_travel", severity=Severity.HIGH, score=85, title="Impossible travel: zoe@contoso.com",
    occurred_at=now - timedelta(hours=3), factors=[(45, "9,350 km in 37 min")], subjects=["zoe@contoso.com"],
    fields={"User": "zoe@contoso.com", "IP address": "203.0.113.9"},
    evidence=[{"Time": "08.12. 09:00", "User": "zoe@contoso.com", "IP address": "203.0.113.9", "Sign-in ID": "s1"}])])
alert = app.alerts.active()[0]


def settle(n=10):
    for _ in range(n):
        while pending:
            fn, a = pending.popleft()
            try:
                fn(*a)
            except Exception:
                pass
        root.update()
        time.sleep(0.005)


def close_new(before):
    def close():
        new = [w for w in root.winfo_children() if w not in before and isinstance(w, tk.Toplevel) and w.winfo_exists()]
        if not new:
            root.after(100, close)
            return
        for w in new:
            w.grab_release()
            w.destroy()
    root.after(300, close)


# every kind of window RADAR has, opened and closed as the user does
app.reminders.show()
settle()
app.reminders.open_details(alert)                      # the details of a reminder
settle()
for d in list(app.reminders._details.values()):
    d.top.destroy()
settle()
app.reminders.refresh_details()
app.reminders.hide()
from radar.ui.details import DetailsWindow
d = DetailsWindow(root, app, alert, on_dismiss=lambda a: None, on_refresh=lambda: None)   # ... with live data
settle()
d.top.destroy()
del d
from radar.ui.entry import AuditWindow, EntryWindow
for w in (EntryWindow(root, "00000000-0000-4000-8000-000000000001", "a sign-in", app=app), AuditWindow(root, app, "a change")):
    settle()
    w.top.destroy()
del w
for page in ("search", "attacks", "history", "reports", "settings"):   # the main window, on each of its pages
    win = app._open_main(page)
    settle()
    if page == "search":
        win.page("search").show_thing("account", "00000000-0000-4000-8000-0000000000aa", "Zoe")
        settle()
    win.top.destroy()
    settle()
del win
from radar.ui import confirm
close_new(set(root.winfo_children()))
confirm.ask(root, None, "One more reminder belongs to what you dismiss", ["A reminder"], "Dismiss it as well?",
            yes="Dismiss it as well", no="Only what I chose")
settle()

store = app.store
faulthandler.dump_traceback_later(60, exit=True)


def scan():
    with store._lock:      # a scan reading the alert store (Store.query holds the lock while it fetches) ...
        gc.collect()       # ... when the cycle collector runs on it


def on_the_tk_thread():
    threading.Thread(target=scan, name="scan", daemon=True).start()
    time.sleep(0.5)
    app.alerts.count_active()   # the Tk thread reads the alerts (a refresh of the reminders)
    faulthandler.cancel_dump_traceback_later()
    print("finished", flush=True)
    root.quit()


root.after(50, on_the_tk_thread)
root.mainloop()
'''


def test_after_every_kind_of_window_was_closed_a_collection_on_a_scan_thread_holding_the_store_lock_stops_nothing(tmp_path):
    """The reviewer's case, with RADAR's own windows: what they leave when they are closed may be collected on a scan
    thread while it holds the alert store's lock - the Tk thread, reading the store, must still get it."""
    outcome = _child(tmp_path, EVERY_WINDOW)
    assert "finished" in outcome.splitlines(), "RADAR stood still (the threads' stacks):\n" + outcome[-6000:]


ANYTHING_TK = r'''
import faulthandler, gc, sys, threading, time, tkinter as tk, tkinter.font as tkfont
from PIL import Image, ImageTk

gc.disable()
from radar.store import Store
from radar.ui import theme

root = tk.Tk()
root.withdraw()
theme.init(root)
store = Store(sys.argv[1])


class Closed:   # whatever a window leaves when it is closed: it and what it holds refer to each other
    pass


w = Closed()
w.me = w
w.photo = ImageTk.PhotoImage(Image.new("RGBA", (8, 8)), master=root)
w.image = tk.PhotoImage(master=root, width=8, height=8)
w.font = tkfont.Font(root=root, family="Segoe UI", size=9)     # a font of its own (deleted with it)
w.var = tk.StringVar(root, "x")
w.var.trace_add("write", lambda *_a: None)
images, fonts, variables = {str(w.photo), str(w.image)}, {w.font.name}, {str(w.var)}
del w
held = [ImageTk.PhotoImage(Image.new("RGBA", (8, 8)), master=root)]   # and one whose last reference goes on a scan
images.add(str(held[0]))
faulthandler.dump_traceback_later(30, exit=True)


def scan():
    with store._lock:
        held.clear()    # the last reference let go of on the scan thread, holding the store's lock
        gc.collect()    # and the cycle collector running there


def on_the_tk_thread():
    threading.Thread(target=scan, name="scan", daemon=True).start()
    time.sleep(0.5)
    store.query("SELECT COUNT(*) FROM kv")
    faulthandler.cancel_dump_traceback_later()
    root.after(1500, check)


def check():
    left = sorted(images & set(root.tk.splitlist(root.tk.call("image", "names")))) + sorted(
        fonts & set(root.tk.splitlist(root.tk.call("font", "names")))) + [
        v for v in variables if root.tk.getboolean(root.tk.call("info", "exists", v))]
    print(f"finished; still in Tcl: {left}", flush=True)
    root.quit()


root.after(50, on_the_tk_thread)
root.mainloop()
'''


def test_a_tk_object_let_go_of_on_another_thread_never_waits_for_the_tk_thread_and_is_deleted_on_it(tmp_path):
    """The second line: whatever a window leaves - also what no window of today leaves, an image, a font of its own,
    a variable - let go of on a scan thread that holds the store's lock (by the cycle collector or as the last
    reference) does not wait for the Tk thread; the Tk thread deletes it in Tcl soon after."""
    outcome = _child(tmp_path, ANYTHING_TK, str(tmp_path / "radar.db"), timeout=120)
    assert outcome.splitlines()[-1:] == ["finished; still in Tcl: []"], \
        "a Tk object let go of on another thread waited for the Tk thread (stacks) or stayed in Tcl:\n" + outcome[-6000:]


def _tcl_bound(o) -> bool:
    """A Python object whose finalizer calls into Tcl (and would wait for the Tk thread from any other thread)."""
    if isinstance(o, tk.Image):
        return bool(o.name)
    if isinstance(o, tkfont.Font):
        return bool(getattr(o, "delete_font", False))
    if isinstance(o, tk.Variable):
        return o._tk is not None
    return False


def _tcl_objects() -> list:
    return [o for o in gc.get_objects() if isinstance(o, (tk.Image, tkfont.Font, tk.Variable)) and _tcl_bound(o)]


def test_a_closed_details_window_leaves_none_of_its_tk_images_to_the_cycle_collector(root):  # noqa: F811
    """The window the reviewer found (and its data-age line): what it made for itself is let go of when it closes,
    on the Tk thread - nothing is left for the collector to free on whichever thread it runs. (Images in the theme's
    caches stay: they are kept for the next window.)"""
    from radar.ui.details import DetailsWindow

    app = FakeApp()
    app.alerts.ingest("signin_threats", [Finding(
        key="k", rule_id="impossible_travel", severity=Severity.HIGH, score=85, title="Impossible travel: zoe@contoso.com",
        occurred_at=NOW - timedelta(hours=3), factors=[(45, "9,350 km in 37 min")], subjects=["zoe@contoso.com"],
        fields={"User": "zoe@contoso.com", "IP address": "203.0.113.9"},
        evidence=[{"Time": "08.12. 09:00", "User": "zoe@contoso.com", "IP address": "203.0.113.9"}])])
    alert = app.alerts.active()[0]
    gc.collect()
    before = {id(o) for o in _tcl_objects()}
    gc.disable()
    try:
        win = DetailsWindow(root, app, alert, on_dismiss=lambda _a: None, on_refresh=lambda: None)
        root.update()
        win.top.destroy()      # the user closes it (Escape, Close or the window's X)
        del win
        for _ in range(5):
            root.update()
        alive = [weakref.ref(o) for o in _tcl_objects() if id(o) not in before]
        names = {id(r): type(r()).__name__ for r in alive}
        gc.collect()           # (here on the Tk thread; in RADAR on whichever thread allocates next)
        left_to_the_collector = [names[id(r)] for r in alive if r() is None]
    finally:
        gc.enable()
    assert left_to_the_collector == [], f"freed only by the cycle collector: {left_to_the_collector}"


def test_a_closed_main_window_leaves_none_of_its_tk_images_to_the_cycle_collector(root, tmp_path, monkeypatch):  # noqa: F811
    """The main window is kept by the app until the next one opens; then the closed one is let go of - with nothing
    of its own left for the collector."""
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    a = App(demo=True)
    a.cfg.set("general", "setup_done", value=True)
    a.root, a.tray = root, None
    a.ui_call = lambda fn, *args: root.after(0, lambda: fn(*args))
    a._background = lambda fn, *args, name="": root.after(0, lambda: fn(*args))
    a.refresh_threat_data = lambda: ""
    gc.collect()
    before = {id(o) for o in _tcl_objects()}
    gc.disable()
    try:
        for _ in range(2):     # opened, closed - and opened again: the app lets go of the first one
            win = a._open_main("reports")
            for _ in range(5):
                root.update()
            win.top.destroy()
            for _ in range(5):
                root.update()
        del win
        a._main = None
        alive = [weakref.ref(o) for o in _tcl_objects() if id(o) not in before]
        names = {id(r): type(r()).__name__ for r in alive}
        gc.collect()
        left_to_the_collector = [names[id(r)] for r in alive if r() is None]
    finally:
        gc.enable()
        a.store.close()
    assert left_to_the_collector == [], f"freed only by the cycle collector: {left_to_the_collector}"


def _drains(r) -> int:
    """How many deletions of what other threads let go of (theme._drain) are waiting to run on this root."""
    return sum(1 for job in r.tk.splitlist(r.tk.call("after", "info"))
               if str(r.tk.splitlist(r.tk.call("after", "info", job))[0]).endswith("_drain"))


def test_the_finalizers_are_set_once_and_each_root_drains_once_while_it_lives(root):  # noqa: F811
    """theme.init sets it up: the finalizers once per process (each class keeps its own, for the Tk thread itself) -
    also when the theme is set up again, for another root or the same; one drain per root; a root that is gone
    drains no more."""
    from PIL import ImageTk

    from radar.ui import theme

    patched = {cls: cls.__del__ for cls in theme.ORIGINAL_FINALIZERS}
    assert {tk.Image, tkfont.Font, tk.Variable, ImageTk.PhotoImage} <= set(patched)
    assert all(own.__module__ != theme.__name__ for own in theme.ORIGINAL_FINALIZERS.values())  # tkinter's, Pillow's
    other = tk.Tk()
    other.withdraw()
    try:
        theme.init(other)
        theme.init(other)
        theme.init(root)
        assert {cls: cls.__del__ for cls in theme.ORIGINAL_FINALIZERS} == patched     # not patched over again
        assert (_drains(root), _drains(other)) == (1, 1)
    finally:
        other.destroy()
    end = time.monotonic() + 3 * theme.DRAIN_MS / 1000
    while time.monotonic() < end:
        root.update()
        time.sleep(0.02)
    assert (_drains(root), _drains(other)) == (1, 0)


# ============================================================== n3: the tray reads numbers, counted in the background
def _reminders(app, accounts: int) -> None:
    findings = []
    for n in range(accounts):
        user = f"user{n:03d}@contoso.com"
        for back in range(6):   # today's alert of the account, and five earlier ones of the same rule (dismissed)
            findings.append(Finding(
                key=f"nc:{user}:{back}", rule_id="new_country", severity=Severity.MEDIUM, score=50,
                title=f"Sign-in from a new country: {user}", occurred_at=NOW - timedelta(days=back * 4, hours=1),
                fields={"User": user, "Country": "Atlantis", "IP address": f"203.0.113.{n % 250 + 1}"},
                subjects=[user], evidence=[{"Time": "01.12. 01:00", "User": user}]))
    app.alerts.ingest("signin_threats", findings)
    app.alerts.dismiss([a.id for a in app.alerts.active() if not a.key.endswith(":0")])


def test_the_tray_state_is_there_at_once_with_many_reminders(app):
    _reminders(app, 150)
    started = time.perf_counter()
    state, text = app.tray_state()
    took = time.perf_counter() - started
    assert took < 0.25, f"one tray refresh holds the thread that asks for {took:.1f} s"
    assert state == "alert" and "150 reminders" in text
    assert _until(lambda: app.reminder_counts() == (150, 150)), app.reminder_counts()


def test_the_thread_that_asks_only_reads_the_numbers_and_they_are_the_rows_counted_after_a_change(app, monkeypatch):
    from radar.ui import story

    user = "zoe@contoso.com"
    app.alerts.ingest("signin_threats", [Finding(
        key=f"nc:{n}", rule_id="new_country", severity=Severity.MEDIUM, score=50, title=f"Sign-in from a new country: {user}",
        occurred_at=NOW - timedelta(days=n, hours=1), fields={"User": user, "Country": "Atlantis"}, subjects=[user])
        for n in range(3)])                     # three open alerts of one rule about one account: one row, one decision
    worked_out_on = []
    real = story.rows
    monkeypatch.setattr(story, "rows", lambda *a, **k: (worked_out_on.append(threading.current_thread()), real(*a, **k))[1])
    app.tray_state()                            # the tray thread on a right-click, the Tk thread after a selection ...
    app.reminder_counts()
    assert threading.current_thread() not in worked_out_on, "the thread that asked worked out the reminders' rows"
    assert _until(lambda: app.reminder_counts() == (1, 1)), app.reminder_counts()   # ... counted in the background
    app.alerts.mark_seen([a.id for a in app.alerts.active()])
    app.on_alerts_changed()
    app.reminder_counts()
    assert _until(lambda: app.reminder_counts() == (1, 0)), app.reminder_counts()
    assert threading.current_thread() not in worked_out_on


def test_the_earlier_alerts_of_a_reminder_are_looked_for_among_its_accounts_alerts_only(monkeypatch):
    """How often the same came before is asked for every open reminder whenever the reminders are listed: what the
    rule found about other accounts (a noisy rule logs hundreds of them) is not read for it."""
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [Finding(
        key=f"nc:other{i:03d}", rule_id="new_country", severity=Severity.LOW, score=20,
        title=f"Sign-in from a new country: other{i:03d}@contoso.com", occurred_at=NOW - timedelta(hours=2 + i * 2),
        fields={"User": f"other{i:03d}@contoso.com"}, subjects=[f"other{i:03d}@contoso.com"]) for i in range(300)],
        min_severity=Severity.MEDIUM)            # logged only
    ac.ingest("signin_threats", [Finding(
        key=f"nc:zoe:{back}", rule_id="new_country", severity=Severity.MEDIUM, score=50,
        title="Sign-in from a new country: zoe@contoso.com", occurred_at=NOW - timedelta(days=back * 5, hours=1),
        fields={"User": "zoe@contoso.com"}, subjects=["zoe@contoso.com"]) for back in range(3)])
    alert = next(a for a in ac.active() if a.key == "nc:zoe:0")
    read = []
    real = Alert.from_row
    monkeypatch.setattr(Alert, "from_row", classmethod(lambda cls, r: (read.append(r["key"]), real(r))[1]))
    earlier = ac.earlier_same(alert)
    assert [a.key for a in earlier] == ["nc:zoe:2", "nc:zoe:1"]
    assert sorted(read) == ["nc:zoe:1", "nc:zoe:2"], f"{len(read)} alerts read for it"


def test_what_is_read_for_the_earlier_alerts_keeps_those_about_the_same_application_by_its_id():
    """The same application by its id (another account may have done it), whatever the case the id was stored in;
    an alert about an application only (no account) is compared as before."""
    ac = AlertCenter(Store(":memory:"))
    app_id = "8f3c1a2e-5b7d-4c11-9a0e-00000000c0de"   # (made up)

    def credential(key: str, back: int, user: str = "", ids: str = app_id) -> Finding:
        fields = {"App": "Payroll Sync", "_App ID": ids, **({"User": user} if user else {})}
        return Finding(key=key, rule_id="app_credential", severity=Severity.MEDIUM, score=50,
                       title=f"New credential on Payroll Sync ({key})", occurred_at=NOW - timedelta(days=back, hours=1),
                       fields=fields, subjects=[user] if user else [])

    ac.ingest("signin_threats", [credential("then", 6, "ben@contoso.com", app_id.upper()),
                                 credential("not it", 5, "ben@contoso.com", "00000000-0000-4000-8000-000000000bad"),
                                 credential("app only", 4), credential("zoe", 2, "zoe@contoso.com"), credential("now", 0)])
    by_key = {a.key: a for a in ac.recent()}
    assert [a.key for a in ac.earlier_same(by_key["zoe"])] == ["then", "app only"]
    assert [a.key for a in ac.earlier_same(by_key["now"])] == ["then", "app only", "zoe"]


def test_alerts_about_an_application_with_a_name_beyond_a_z_are_found_near_each_other():
    """Subjects are stored as JSON (ASCII, escaped): an application named "Zählerstand Portal" is found as stored."""
    from radar import ties
    from radar.alerts import _iso

    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [Finding(
        key=k, rule_id=rule, severity=Severity.MEDIUM, score=50, title=f"{rule}: Zählerstand Portal",
        occurred_at=NOW - timedelta(hours=h), fields={"App": "Zählerstand Portal"}, subjects=["app:Zählerstand Portal"])
        for k, rule, h in (("consent", "app_consent", 3), ("secret", "app_credential", 1))])
    secret = next(a for a in ac.recent() if a.key == "secret")
    near = ac._alerts_near(sorted(ties.accounts(secret)), secret.id, _iso(NOW - timedelta(days=1)), _iso(NOW))
    assert [a.key for a in near] == ["consent"]


# ============================================================== n11: the re-run after an update and the first scan
SPRAY = "signin_threats:password_spray:203.0.113.7"


def spray(score: int, accounts: int) -> Finding:
    return Finding(key=SPRAY, rule_id="password_spray", severity=Severity.HIGH if score >= 70 else Severity.MEDIUM,
                   score=score, title=f"Password spray from 203.0.113.7: {accounts} accounts",
                   occurred_at=NOW - timedelta(hours=2), fields={"IP address": "203.0.113.7", "Accounts": str(accounts)},
                   factors=[(score, f"{accounts} accounts tried")])


def _rerun_beside_the_first_scan(app, monkeypatch):
    """The re-run reads the history as it is at start (the spray had reached 6 accounts); the first scan, while the
    re-run is still going, finds it has reached 14 (High). Both on threads of their own, as in RADAR."""
    plugin = app.plugins.get("signin_threats").plugin
    rerun_began, scan_delivered = threading.Event(), threading.Event()

    def reevaluate(self, ctx, hours):
        found = [spray(50, 6)]          # what the history held when the re-run read it
        rerun_began.set()
        scan_delivered.wait(3)          # (the re-run of a large history takes longer than the first scan)
        return found

    monkeypatch.setattr(type(plugin), "reevaluate", reevaluate)
    app.cfg.set("general", "rules_settled_for", value="")       # the first start of a new version
    settle = threading.Thread(target=app.settle_after_update, name="settle", daemon=True)
    settle.start()
    assert rerun_began.wait(10)
    out = {}

    def scan():
        out["popped"] = app.deliver("signin_threats", [spray(85, 14)])
        scan_delivered.set()

    scanner = threading.Thread(target=scan, name="scheduler", daemon=True)
    scanner.start()
    scanner.join(20)
    settle.join(20)
    assert not scanner.is_alive() and not settle.is_alive(), "the scan or the re-run never ended"
    (alert,) = [a for a in app.alerts.recent() if a.key == SPRAY]
    return alert, [a.key for a in out["popped"]]


def test_the_rerun_after_an_update_does_not_take_back_what_the_first_scan_found(app, monkeypatch):
    app.alerts.ingest("signin_threats", [spray(50, 6)])        # stored before the update
    alert, popped = _rerun_beside_the_first_scan(app, monkeypatch)
    assert (alert.severity, alert.score, alert.title) == (Severity.HIGH, 85, "Password spray from 203.0.113.7: 14 accounts"), \
        f"the later scan's finding was overwritten: {alert.severity.label} {alert.score}, {alert.title!r}"
    assert alert.status == ACTIVE and popped == [SPRAY]


def test_with_reminders_from_high_on_the_high_reminder_the_first_scan_raised_stays(app, monkeypatch):
    app.cfg.set("general", "notify_min_severity", value="high")
    app.alerts.ingest("signin_threats", [spray(50, 6)], min_severity=Severity.HIGH)   # logged only (Medium)
    alert, popped = _rerun_beside_the_first_scan(app, monkeypatch)
    assert alert.status == ACTIVE and (alert.severity, alert.score) == (Severity.HIGH, 85), \
        f"the High reminder the scan raised: {alert.severity.label} {alert.score}, {alert.status}"
    assert popped == [SPRAY]


def test_the_rerun_still_judges_what_a_tie_rerated_and_what_a_scan_only_saw_again():
    """Only a finding a scan stored since the re-run read keeps it from an alert: a rating a tie changed meanwhile
    (the re-run's own re-rating of what follows on from an alert it judged does that) does not - nor a scan that saw
    the alert again and judged it no higher."""
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [spray(80, 9)], now=NOW - timedelta(hours=1))      # rated by the rules before
    as_read = ac.open_as_stored()
    ac._store.execute("UPDATE alerts SET score=score+5 WHERE key=?", (SPRAY,))      # a tie re-rated it
    assert ac.replace_assessment(spray(50, 6), as_read=as_read) is not None

    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [spray(80, 9)], now=NOW - timedelta(hours=1))
    as_read = ac.open_as_stored()
    ac.ingest("signin_threats", [spray(40, 5)], now=NOW)            # a scan saw it again, lower: left as it was
    replaced = ac.replace_assessment(spray(50, 6), as_read=as_read)
    assert replaced is not None and (replaced[1].score, replaced[1].title) == (50, "Password spray from 203.0.113.7: 6 accounts")


# ============================================================== n36: "Dismiss all" while a scan stores an alert
def test_dismiss_all_during_a_scan_dismisses_what_the_list_shows_not_the_alert_being_stored(root):  # noqa: F811
    from radar.ui.reminder import ReminderWindow

    app = FakeApp()
    ac = app.alerts
    ac.ingest("signin_threats", [Finding(
        key="old", rule_id="new_country", severity=Severity.LOW, score=35, title="Sign-in from new country (PT): ana@contoso.com",
        occurred_at=NOW - timedelta(hours=3), fields={"User": "ana@contoso.com"}, subjects=["ana@contoso.com"])],
        now=NOW - timedelta(hours=3))
    win = ReminderWindow(root, app)
    try:
        win.show()
        root.update()
        assert len(win.tree.get_children()) == 1             # the list shows the Low alert
        stored, clicked, out = threading.Event(), threading.Event(), {}
        real = ac._tie_around

        def tie_around(*args, **kw):    # the scan thread, after storing the new alert, while it works out its ties
            stored.set()
            clicked.wait(5)
            return real(*args, **kw)

        ac._tie_around = tie_around
        scan = threading.Thread(target=lambda: out.setdefault("popped", ac.ingest("signin_threats", [Finding(
            key="new", rule_id="aitm_replay", severity=Severity.HIGH, score=85,
            title="Sign-in through a phishing proxy: ben@contoso.com", occurred_at=NOW,
            fields={"User": "ben@contoso.com", "IP address": "198.51.100.23"}, subjects=["ben@contoso.com"])], now=NOW)),
            name="scheduler", daemon=True)
        scan.start()
        assert stored.wait(5)
        win.dismiss_all()               # the user clicks "Dismiss all" on the list that shows the Low alert
        clicked.set()
        scan.join(10)
        by_key = {a.key: a for a in ac.recent()}
        assert by_key["old"].status == DISMISSED
        assert by_key["new"].status == ACTIVE and [a.key for a in out["popped"]] == ["new"], \
            f"a High alert the user never saw: {by_key['new'].status}, popped {[a.key for a in out['popped']]}"
    finally:
        win.top.destroy()
        root.update()


BEN = "signin_threats:new_country:ben"


def _ben(severity: Severity, score: int, title: str, when: datetime) -> Finding:
    return Finding(key=BEN, rule_id="new_country", severity=severity, score=score, title=title, occurred_at=when,
                   fields={"User": "ben@contoso.com", "IP address": "198.51.100.23", "Country": "PT"},
                   subjects=["ben@contoso.com"])


@pytest.mark.parametrize("click", ["Dismiss all", "Dismiss"])
def test_a_dismissal_during_a_scan_that_makes_a_shown_alert_worse_keeps_the_worse_alert(root, click):  # noqa: F811
    """The list shows ben's new-country alert as Low; at the moment of the click a scan makes it High (a phishing
    proxy). The click was about the Low alert: the High one stays and pops up - with "Dismiss all" as with the
    selected row's Dismiss."""
    from radar.app import App
    from radar.ui.reminder import ReminderWindow

    app = FakeApp()
    app.dismiss_alerts = lambda ids, parent=None: App.dismiss_alerts(app, ids, parent)   # (RADAR's own)
    ac = app.alerts
    ac.ingest("signin_threats", [_ben(Severity.LOW, 35, "Sign-in from new country (PT): ben@contoso.com",
                                      NOW - timedelta(hours=3))], now=NOW - timedelta(hours=3))
    win = ReminderWindow(root, app)
    try:
        win.show()
        root.update()
        assert len(win.tree.get_children()) == 1             # the list shows the Low alert (selected)
        stored, clicked, out = threading.Event(), threading.Event(), {}
        real = ac._tie_around

        def tie_around(*args, **kw):    # the scan thread: the worse finding is stored, its ties are worked out
            stored.set()
            clicked.wait(5)
            return real(*args, **kw)

        ac._tie_around = tie_around
        scan = threading.Thread(target=lambda: out.setdefault("popped", ac.ingest("signin_threats", [_ben(
            Severity.HIGH, 85, "Sign-in through a phishing proxy (PT): ben@contoso.com", NOW)], now=NOW)),
            name="scheduler", daemon=True)
        scan.start()
        assert stored.wait(5)
        win.dismiss_all() if click == "Dismiss all" else win.dismiss_selected()
        clicked.set()
        scan.join(10)
        (alert,) = [a for a in ac.recent() if a.key == BEN]
        assert alert.status == ACTIVE and [a.key for a in out["popped"]] == [BEN], \
            f"the High alert the user never saw: {alert.severity.label}, {alert.status}, popped {out['popped']}"
        win.refresh()
        win.dismiss_all() if click == "Dismiss all" else win.dismiss_selected()   # now shown as High: dismissed
        assert ac.get(alert.id).status == DISMISSED
    finally:
        win.top.destroy()
        root.update()


def test_dont_remind_again_on_an_alert_a_scan_made_worse_meanwhile_keeps_the_worse_alert(app):
    """"Don't remind me again" on ben's alert as the window shows it (Low) - a scan made it High a moment before the
    click: the entry is stored as asked, for what the user saw; the High alert stays and pops up."""
    app.alerts.ingest("signin_threats", [_ben(Severity.LOW, 35, "Sign-in from new country (PT): ben@contoso.com",
                                              NOW - timedelta(hours=3))], now=NOW - timedelta(hours=3))
    (shown,) = app.alerts.active()                      # what the details window shows
    popped = app.alerts.ingest("signin_threats", [_ben(
        Severity.HIGH, 85, "Sign-in through a phishing proxy (PT): ben@contoso.com", NOW)], now=NOW)
    entry = app.quiet_alert(shown, "ben@contoso.com", 30)
    (alert,) = [a for a in app.alerts.recent() if a.key == BEN]
    assert (entry.rule_id, entry.subject, entry.severity) == ("new_country", "ben@contoso.com", int(Severity.LOW))
    assert [a.key for a in popped] == [BEN] and alert.status == ACTIVE and alert.severity == Severity.HIGH, \
        f"the High alert the user never saw: {alert.severity.label}, {alert.status}"
    app.quiet_alert(alert, "ben@contoso.com", 30)        # on the High alert, as now shown: dismissed
    assert app.alerts.get(alert.id).status == DISMISSED


# ============================================================== the tray's numbers at start and at the end
def test_the_tray_shows_the_counted_rows_once_its_icon_is_there(app):
    """The first count may end before the tray icon exists (its refresh finds no icon): the icon, once there, shows
    the rows counted - not the open alerts it was made with until the first scan."""
    from radar.tray import Tray

    user = "zoe@contoso.com"
    app.alerts.ingest("signin_threats", [Finding(
        key=f"nc:{n}", rule_id="new_country", severity=Severity.MEDIUM, score=50, title=f"Sign-in from a new country: {user}",
        occurred_at=NOW - timedelta(days=n, hours=1), fields={"User": user, "Country": "Atlantis"}, subjects=[user])
        for n in range(3)])                     # three open alerts, one decision: one row
    counted = threading.Event()
    background = app._background
    app._background = lambda fn, *a, name="": background(lambda *x: (fn(*x), counted.set()), *a, name=name)
    app.tray = tray = Tray(app)                 # (Tray.start: its thread asks for the state, then makes the icon)
    state, title = app.tray_state()
    assert title == "RADAR - 3 reminders, 3 new"                 # the open alerts, until the first count ends
    assert counted.wait(30) and app._counted == (1, 1)           # it ended - there was no icon to update
    tray.icon, tray._shown = SimpleNamespace(visible=False, title=title, icon=None), (state, title)
    tray._setup(tray.icon)                      # the icon is there
    assert tray.icon.title == "RADAR - 1 reminder, 1 new"


def test_a_count_that_meets_radar_stopping_ends_quietly(app, caplog):
    app.stop_event.set()
    app.store.close()                           # (RADAR stops: its store is closed while a count runs)
    app._counting = True
    with caplog.at_level("DEBUG"):
        app._count()
    assert app._counting is False, "no count would ever run again"
    assert [r.getMessage() for r in caplog.records if r.levelno >= 30] == []


# ============================================================== a settings file that cannot be read, in the tray
def test_the_tray_and_the_main_window_say_that_the_settings_file_cannot_be_read(app, monkeypatch):
    """RADAR does not scan on the defaults (its notice says why and what to do): the tray and the status in the main
    window say that - not that the last scan failed."""
    from radar.ui.main import MainWindow

    monkeypatch.setattr(app.cfg, "defaults_only", True)
    app.last_error = "the settings file cannot be read"      # (what a scan that was not run leaves, app.run_plugin)
    assert app.tray_state() == ("warn", "RADAR - settings file cannot be read")
    shown = SimpleNamespace(_setup_mode=False, app=app)
    assert MainWindow.status_now(shown) == ("error", "Settings file cannot be read", "No scans until it can be read")
