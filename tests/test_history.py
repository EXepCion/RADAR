"""Alert history: every kept alert in one window, a dismissed one can be reactivated; and the tray menu's layout."""
import tkinter as tk
from types import SimpleNamespace

import pytest

from radar.alerts import ACTIVE, DISMISSED, MUTED, SNOOZED, AlertCenter
from radar.plugin_api import Finding, Severity
from radar.store import Store


def center():
    c = AlertCenter(Store(":memory:"))
    c.ingest("p", [Finding(key="a", title="Password attack: bea@contoso.com", severity=Severity.MEDIUM, summary="rotating IPs"),
                   Finding(key="b", title="New country (BR): cy@contoso.com", severity=Severity.LOW),
                   Finding(key="c", title="Device registered by dan", severity=Severity.INFO),
                   Finding(key="d", title="Risky sign-in: eve@contoso.com", severity=Severity.HIGH)])
    return c


def by_title(c):
    return {a.title.split(":")[0].split(" by")[0]: a for a in c.recent(100)}


def test_reactivate_brings_a_dismissed_alert_back_as_new():
    c = center()
    a = by_title(c)
    assert a["Device registered"].status == MUTED  # below the notification level: logged only
    c.mark_seen([a["Password attack"].id])
    c.dismiss([a["Password attack"].id])
    c.snooze([a["New country (BR)"].id], 60)
    assert c.count_active() == 1 and c.get(a["Password attack"].id).status == DISMISSED
    assert c.reactivate([a["Password attack"].id, a["New country (BR)"].id, a["Device registered"].id, a["Risky sign-in"].id]) == 3
    assert c.count_active() == 4  # the open one was left as it was, the other three are back
    back = c.get(a["Password attack"].id)
    assert back.status == ACTIVE and not back.seen and back.snooze_until is None  # shown as new again
    assert c.get(a["New country (BR)"].id).status == ACTIVE and c.get(a["Device registered"].id).status == ACTIVE
    # a system note comes and goes with its cause: not reactivated by hand
    c.raise_system("signin", "Sign-in needed", "x")
    note = [x for x in c.recent(100) if x.is_system][0]
    c.dismiss([note.id])
    assert c.reactivate([note.id]) == 0 and c.get(note.id).status == DISMISSED


@pytest.mark.parametrize("switched_off", [False, True], ids=["announced", "switched-off"])
def test_reactivating_announces_what_it_brings_back_and_shows_the_alerts_put_back_without_attention(monkeypatch,
                                                                                                    switched_off):
    # Bob's spray merged into his campaign; Anna's session theft (Medium, seen) came after it from the same known
    # attacker address. Alert history > Reactivate on the spray: the theft follows on from it now - High, back and
    # announced as a scan would announce it, unless what the user switched off now covers it (the settings are read
    # before the put-back, not inside it). The spray itself is shown without attention
    from datetime import timedelta

    from test_fix_notices import _quiet
    from test_read_again import ANNA, NOW, attacker, finding, spray_merged, told

    from radar import quiet as quiet_rules
    from radar.app import App

    app = _quiet(App(demo=True))
    try:
        spray = spray_merged(app.alerts)
        told(app.alerts, "signin_threats", [finding("l", 55, "session_theft", ANNA, 0.5, keys=[attacker(0.5)])])
        app.alerts.mark_seen([a.id for a in app.alerts.recent()])
        entries = [quiet_rules.Quiet("session_theft", ANNA, NOW + timedelta(days=30), int(Severity.HIGH),
                                     NOW - timedelta(days=1))] if switched_off else []
        monkeypatch.setattr(app, "quiet_entries", lambda: entries)
        real = app.alerts.reactivate

        def put_back(*args, **kw):
            with monkeypatch.context() as m:
                m.setattr(app.cfg, "get", lambda *a, **k: pytest.fail("the settings were read inside the put-back"))
                return real(*args, **kw)

        monkeypatch.setattr(app.alerts, "reactivate", put_back)
        assert app.reactivate([spray.id]) == 1
        theft, spray = app.alerts._by_key("l"), app.alerts._by_key("c")
        assert (spray.status, spray.seen, theft.score) == (ACTIVE, False, 70)
        if switched_off:
            assert app.shown == [False] and (theft.status, theft.seen) == (ACTIVE, True)
        else:
            assert app.shown == [False, True] and (theft.status, theft.seen) == (ACTIVE, False)
    finally:
        app.stop_event.set()
        app.store.close()


def test_history_filters():
    from radar.ui.history import can_reactivate, matches

    c = center()
    a = by_title(c)
    c.dismiss([a["Password attack"].id])
    a = by_title(c)
    attack, country, device = a["Password attack"], a["New country (BR)"], a["Device registered"]
    assert matches(attack, None, Severity.INFO, []) and matches(attack, {DISMISSED}, Severity.MEDIUM, ["bea", "rotating"])
    assert not matches(attack, {ACTIVE, SNOOZED}, Severity.INFO, [])        # state
    assert not matches(country, None, Severity.MEDIUM, [])                   # severity
    assert not matches(attack, None, Severity.INFO, ["bea", "nothing-like-this"])  # every word must occur
    assert can_reactivate(attack) and can_reactivate(device) and not can_reactivate(country)


@pytest.fixture(scope="module")
def root():
    from radar.ui import theme

    try:
        r = tk.Tk()
    except tk.TclError as exc:  # pragma: no cover - no desktop available
        pytest.skip(f"no Tk display: {exc}")
    r.withdraw()
    theme.init(r)
    yield r
    r.destroy()


def test_history_window_lists_filters_and_reactivates(root):
    from radar.ui.history import HistoryWindow

    class App:
        def __init__(self):
            self.alerts = center()
            self.cfg = SimpleNamespace(get=lambda *path, default=None: default)
            self.opened, self.reactivated = [], 0

        def describe_origin(self, alert):
            return "test rule"

        def open_alert(self, alert):
            self.opened.append(alert.title)

        def reactivate(self, ids):
            self.reactivated += 1
            return self.alerts.reactivate(ids)

    app = App()
    attack = by_title(app.alerts)["Password attack"]
    app.alerts.dismiss([attack.id])
    win = HistoryWindow(root, app)
    try:
        root.update()
        rows = {win.tree.set(i, "Alert"): win.tree.set(i, "State") for i in win.tree.get_children("")}
        assert rows == {"Password attack: bea@contoso.com": "dismissed", "New country (BR): cy@contoso.com": "open",
                        "Device registered by dan": "logged only", "Risky sign-in: eve@contoso.com": "open"}
        assert "4 of 4 alerts: 2 open, 0 snoozed, 1 dismissed, 1 logged only" in win.summary.cget("text")
        assert str(win.reactivate_btn.cget("state")) == "disabled"            # nothing selected yet
        win.show_var.set("Dismissed")
        win.refresh()
        assert [win.tree.set(i, "Alert") for i in win.tree.get_children("")] == ["Password attack: bea@contoso.com"]
        win.show_var.set("All alerts")
        win.search_var.set("eve risky")                                       # (refreshes by itself)
        assert [win.tree.set(i, "Alert") for i in win.tree.get_children("")] == ["Risky sign-in: eve@contoso.com"]
        win.tree.selection_set(win.tree.get_children(""))
        win._selection_changed()
        assert str(win.reactivate_btn.cget("state")) == "disabled"            # an open alert needs no reactivating
        win.open_selected()
        assert app.opened == ["Risky sign-in: eve@contoso.com"]
        win.search_var.set("")
        win.tree.selection_set(str(attack.id))
        win._selection_changed()
        assert str(win.reactivate_btn.cget("state")) == "normal"
        win.reactivate_selected()
        assert app.alerts.get(attack.id).status == ACTIVE and app.reactivated == 1
        assert win.tree.set(str(attack.id), "State") == "open" and "1 alert reactivated" in win.hint.label.cget("text")
    finally:
        win.top.destroy()


def test_tray_menu_layout():
    """The menu a user sees: the reminders, the two windows, the two everyday switches - everything that is set once
    lives in the main window's Settings, so the menu has no submenus and no entry twice."""
    pytest.importorskip("pystray")
    from radar.tray import Tray

    app = SimpleNamespace(
        reminder_counts=lambda: (3, 1), status_line=lambda: "Last scan 12:00",
        paused=False, updates=SimpleNamespace(available=None))
    opened = []
    for name in ("show_reminders_from_tray", "show_map", "scan_now", "toggle_pause", "quit", "offer_update"):
        setattr(app, name, lambda *a: None)
    app.show_main = lambda *a: opened.append(a)
    tray = Tray(app)
    tray.refresh = lambda: None

    import pystray

    def texts(items):
        return [i.text for i in items if i is not pystray.Menu.SEPARATOR]

    top = list(tray._items())
    assert texts(top)[2:] == ["Open RADAR", "Show reminders (3, 1 new)", "Live map...", "Scan now", "Pause monitoring",
                              "Settings...", "Exit"]
    assert [i.text for i in top if i.default] == ["Open RADAR"]                  # a click on the icon: the window
    assert not any(i.submenu for i in top if i is not pystray.Menu.SEPARATOR)
    by_text = {i.text: i for i in top if i is not pystray.Menu.SEPARATOR}
    by_text["Open RADAR"](None)
    by_text["Settings..."](None)
    assert opened == [(), ("settings",)]                                          # the main window, and its settings

    # a newer release puts one more line above Settings
    app.updates.available = SimpleNamespace(version="9.9.0")
    assert "New version 9.9.0 available..." in texts(list(tray._items()))
    app.updates.available = None
    seen = texts(top)
    assert len(seen) == len(set(seen)), "an entry appears twice in the menu"


def test_the_state_column_sorts_by_what_needs_a_look_not_by_the_alphabet():
    from radar.ui.history import state_role
    from radar.ui.tables import sort_key

    states = ["logged only", "dismissed", "open", "snoozed"]
    assert sorted(states, key=sort_key) == ["open", "snoozed", "dismissed", "logged only"]
    assert state_role("open") and state_role("logged only") != state_role("open")
