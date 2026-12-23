"""RADAR's start: what an earlier version stored differently is brought in line once the settings are read - never on the
defaults of a settings file that cannot be read (they know neither the user's level nor what the user switched off);
the reminders are shown with attention once for what is new; what the log and the watchdog say. Example data only."""
import json
import logging
import threading
from datetime import timedelta
from types import SimpleNamespace

import pytest

from radar.alerts import ACTIVE, MERGED_KEY_FIELD, MUTED, SWITCHED_OFF_SEEN
from radar.plugin_api import Finding, Severity
from test_merged_stays import anna_and_bob, as_an_earlier_version_left_it, bob, finding, for_anna, told
from test_open_again import NOW, by_key


def quiet_app(app):
    """The app without windows: what the reminders were asked to show (with attention or not) is recorded."""
    app.shown = []
    app.reminders = SimpleNamespace(show=lambda attention=False: app.shown.append(attention), visible=False,
                                    refresh=lambda: None, refresh_details=lambda: None)
    app.ui_call = lambda fn, *args: fn(*args)
    app.tray = None
    app.scan_now = lambda plugin_id=None: None
    return app


def settings(path, good, readable):
    path.write_text(good if readable else good.rstrip("}") + ",}", encoding="utf-8")


@pytest.mark.parametrize("readable_at_start", [True, False], ids=["settings-readable", "settings-unreadable-at-start"])
def test_a_start_on_an_unreadable_settings_file_does_not_bring_back_what_was_hidden_before_the_update(
        tmp_path, monkeypatch, readable_at_start):
    # the update: Bob's alert merged into the campaign, which the user switched off for Anna before the update - it
    # stays hidden. On the first start the settings file has a slip; the user corrects it, the next scan runs. The start
    # on the defaults settles nothing, so the one look at the entries made before the update is not used up on them
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.app import App

    paths.db_path().parent.mkdir(parents=True, exist_ok=True)
    as_an_earlier_version_left_it(paths.db_path())
    entry = for_anna(since=NOW - timedelta(days=3))                 # made three days before the update
    good = json.dumps({"general": {"setup_done": True, "quiet_reminders": [entry.to_dict()]}}, indent=2)
    settings(paths.config_path(), good, readable_at_start)
    app = quiet_app(App(demo=True))
    try:
        assert app.cfg.defaults_only is (not readable_at_start)
        if not readable_at_start:                                   # nothing recorded as seen on the defaults
            assert app.store.kv_get("core", SWITCHED_OFF_SEEN) is None
        paths.config_path().write_text(good, encoding="utf-8")      # the slip corrected
        app.cfg.reload_if_changed()
        app._settings_checked()
        assert not app.cfg.defaults_only and [q.to_dict() for q in app.quiet_entries()] == [entry.to_dict()]
        popped = app.deliver("signin_threats", [finding("z", 50, rule="other", fields={"Account": "carol@contoso.com"},
                                                        subjects=["carol@contoso.com"])])
        assert [a.key for a in popped] == ["z"]
        assert by_key(app.alerts)["one"].status == MUTED
    finally:
        app.stop_event.set()
        app.store.close()


@pytest.mark.parametrize("readable_at_start", [True, False], ids=["settings-readable", "settings-unreadable-at-start"])
def test_what_is_merged_into_context_is_settled_against_the_users_level_once_the_settings_are_read(
        tmp_path, monkeypatch, readable_at_start):
    # the user is reminded from High on. Bob's Medium alert is merged into an alert that is left as context: settled at
    # start against the user's level (out of it, logged only - no reminder below the level). On the defaults of a file
    # that cannot be read nothing is settled - it stays as it was until the file is read, then it is settled so
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.alerts import AlertCenter
    from radar.app import App
    from radar.store import Store

    paths.db_path().parent.mkdir(parents=True, exist_ok=True)
    ac = AlertCenter(Store(paths.db_path()))
    told(ac, [bob(rule="password_spray")])                          # Medium (50)
    told(ac, [anna_and_bob(supersedes=["one"])])
    ac._store.execute("UPDATE alerts SET status=?, signal=? WHERE key='both'", (MUTED, "campaign"))
    ac.mark_seen([a.id for a in by_key(ac).values()])
    ac._store.close()
    good = json.dumps({"general": {"setup_done": True, "notify_min_severity": "high"}}, indent=2)
    settings(paths.config_path(), good, readable_at_start)
    app = quiet_app(App(demo=True))                                 # RADAR starts
    try:
        x = by_key(app.alerts)["one"]
        if readable_at_start:
            assert "Merged into" not in x.fields and x.status == MUTED  # out of the context alert, logged only
            return
        assert app.cfg.defaults_only
        assert x.status == MUTED and x.fields[MERGED_KEY_FIELD] == "both" and x.seen   # as it was
        paths.config_path().write_text(good, encoding="utf-8")      # the slip corrected
        app.cfg.reload_if_changed()
        app._settings_checked()
        x = by_key(app.alerts)["one"]
        assert "Merged into" not in x.fields and x.status == MUTED and app.shown == []
    finally:
        app.stop_event.set()
        app.store.close()


def test_a_start_on_an_unreadable_settings_file_shows_its_notice_with_the_reminders_at_start(tmp_path, monkeypatch):
    # the notice ("RADAR does not scan") is raised before the reminders exist: the show a few seconds after start shows
    # it, with attention - it is not taken as shown already
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.app import App

    paths.config_path().parent.mkdir(parents=True, exist_ok=True)
    paths.config_path().write_text('{"general": {"setup_done": true,}}', encoding="utf-8")   # (a slip)
    app = App(demo=True)
    try:
        assert app.cfg.defaults_only
        assert any("settings file" in a.title for a in app.alerts.active())
        quiet_app(app)                       # (run() makes the reminders after this; a few seconds later the show)
        app._show_at_start()
        assert app.shown == [True]
    finally:
        app.stop_event.set()
        app.store.close()


def test_starting_with_the_default_settings_brings_the_store_in_line_off_the_windows_thread(tmp_path, monkeypatch):
    # "Start with the default settings" in the notice of a settings file that cannot be read (a click: the window's
    # thread). What follows - the store brought in line once the settings are read, over every stored signal - takes a
    # while on a big store: it runs on a thread of its own, and the window goes on
    from tkinter import messagebox

    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.app import App

    paths.config_path().parent.mkdir(parents=True, exist_ok=True)
    paths.config_path().write_text('{"general": {"setup_done": true,}}', encoding="utf-8")   # (a slip)
    app = quiet_app(App(demo=True))
    try:
        assert app.cfg.defaults_only
        seen = []
        real = app.alerts.correlate_all
        monkeypatch.setattr(app.alerts, "correlate_all",
                            lambda *a, **k: (seen.append(threading.current_thread()), real(*a, **k))[1])
        monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: True)
        app.root = None
        app.set_settings_aside()                                     # (the click)
        assert not app.cfg.defaults_only
        for t in [t for t in threading.enumerate() if t.name == "settings"]:
            t.join(30)
        assert seen and threading.current_thread() not in seen
        assert not any("settings file" in a.title for a in app.alerts.active())    # (the notice is resolved)
    finally:
        app.stop_event.set()
        app.store.close()


def report_as_an_earlier_version_kept_it(store):
    """The MFA exposure report among the reminders, as 1.0.15 left it (RADAR > Reports is where it belongs now)."""
    from radar.alerts import AlertCenter
    from radar.app import App

    f = Finding(key="exp|1", rule_id=App.EXPOSURE_RULE, severity=Severity.MEDIUM, title="MFA exposure report",
                occurred_at=NOW, summary="Report for contoso.com")
    AlertCenter(store).ingest("signin_threats", [f], Severity.LOW)
    store.execute("UPDATE alerts SET signal='', status=? WHERE key='exp|1'", (ACTIVE,))


def test_what_settling_changes_once_the_settings_file_can_be_read_is_shown_on_screen(tmp_path, monkeypatch):
    # RADAR started on a settings file with a slip (defaults only: nothing settled). The slip is corrected: the store is
    # brought in line now (_settle_at_start) - here the report goes to RADAR > Reports - and then the tray and the open
    # windows follow (not before it, for the notice that is resolved only: the reminders would keep showing the report
    # until a scan delivers)
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.app import App

    paths.config_path().parent.mkdir(parents=True, exist_ok=True)
    good = json.dumps({"general": {"setup_done": True}}, indent=2)
    settings(paths.config_path(), good, readable=False)
    app = App(demo=True)
    events = []
    try:
        assert app.cfg.defaults_only
        app.reminders = SimpleNamespace(show=lambda attention=False: events.append("show"), visible=True,
                                        refresh=lambda: events.append("refresh"), refresh_details=lambda: None)
        app.ui_call = lambda fn, *args: fn(*args)
        app.tray = SimpleNamespace(refresh=lambda: events.append("refresh"))
        app.scan_now = lambda plugin_id=None: None
        report_as_an_earlier_version_kept_it(app.store)
        real = app.alerts.to_signal
        monkeypatch.setattr(app.alerts, "to_signal", lambda *a, **k: (events.append("moved"), real(*a, **k))[1])
        monkeypatch.setattr(app, "_refresh_open_windows", lambda: events.append("refresh"))
        paths.config_path().write_text(good, encoding="utf-8")                        # the slip corrected
        app.cfg.reload_if_changed()
        app._settings_checked()
        assert [a.status for a in app.alerts.recent(100) if a.key == "exp|1"] == [MUTED]   # it did move ...
        assert "refresh" in events[events.index("moved"):], events                      # ... and the screen follows
    finally:
        app.stop_event.set()
        app.store.close()


def test_a_settings_file_put_right_while_radar_starts_brings_the_store_in_line(tmp_path, monkeypatch):
    # RADAR starts on a settings file with a slip: the store is left as it is (defaults only). The slip is corrected
    # while RADAR is still starting - before its first look at the settings: that look finds the file read, and the
    # store is brought in line then, as at any start (here the report goes to RADAR > Reports)
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar import paths
    from radar.app import App
    from radar.plugin_manager import PluginManager
    from radar.store import Store

    paths.db_path().parent.mkdir(parents=True, exist_ok=True)
    store = Store(paths.db_path())
    report_as_an_earlier_version_kept_it(store)
    store.close()
    good = json.dumps({"general": {"setup_done": True}}, indent=2)
    settings(paths.config_path(), good, readable=False)
    real = PluginManager.discover

    def discover(self):                                             # (RADAR is starting: meanwhile the slip is
        real(self)                                                  # corrected, and the settings read again)
        paths.config_path().write_text(good, encoding="utf-8")
        self._cfg.reload_if_changed()

    monkeypatch.setattr(PluginManager, "discover", discover)
    app = quiet_app(App(demo=True))
    try:
        assert not app.cfg.defaults_only
        assert [a.status for a in app.alerts.recent(100) if a.key == "exp|1"] == [MUTED]
    finally:
        app.stop_event.set()
        app.store.close()


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    a = quiet_app(App(demo=True))
    a.cfg.set("general", "setup_done", value=True)
    yield a
    a.stop_event.set()
    a.store.close()


def test_what_settling_brings_back_right_after_start_is_announced_once(app):
    # settled after the update (or once the settings file could be read) a moment after start: the reminders are
    # shown with attention then - the show a few seconds after start does not announce it a second time
    told(app.alerts, [bob()])
    app.alerts.mark_seen([a.id for a in app.alerts.active()])
    told(app.alerts, [finding("two", 60, fields={"Account": "carol@contoso.com"}, subjects=["carol@contoso.com"])])
    assert app._announce([by_key(app.alerts)["two"]])
    app._show_at_start()
    assert app.shown == [True]


@pytest.mark.parametrize("unseen", [True, False])
def test_the_reminders_are_shown_once_at_start_with_attention_only_for_what_is_unseen(app, unseen):
    told(app.alerts, [bob()])
    if not unseen:
        app.alerts.mark_seen([a.id for a in app.alerts.active()])
    app._show_at_start()
    app._show_at_start()
    assert app.shown == [unseen]


def test_nothing_open_shows_nothing_at_start(app):
    app._show_at_start()
    assert app.shown == []


@pytest.mark.parametrize("n, said", [(1, "1 alert back after the update: "), (2, "2 alerts back after the update: ")])
def test_what_came_back_is_counted_in_words_in_the_log(app, caplog, n, said):
    caplog.set_level(logging.INFO)
    told(app.alerts, [finding(f"k{i}", 60, fields={"Account": f"user{i}@contoso.com"}, subjects=[f"user{i}@contoso.com"])
                      for i in range(n)])
    assert app._announce(app.alerts.active())
    assert any(r.getMessage().startswith(said) for r in caplog.records)


def announcing(store):
    """An app that only announces: what it did (attention, a refresh of the windows, the tray)."""
    told = []
    fake = SimpleNamespace(alerts=SimpleNamespace(get=lambda alert_id: store.get(alert_id)),
                           _attention=lambda: told.append("attention"), ui_call=lambda fn, *a: told.append("ui"),
                           _refresh_open_windows=lambda: None, _refresh_tray=lambda: told.append("tray"))
    return fake, told


def test_an_alert_that_came_back_but_was_dismissed_meanwhile_is_not_announced(caplog):
    # (one the user dismissed or snoozed meanwhile would pop up the reminders with attention, logged as back)
    from radar.alerts import DISMISSED, SNOOZED
    from radar.app import App

    gone = SimpleNamespace(id=1, status=ACTIVE, title="Password spray on 5 accounts")
    later = SimpleNamespace(id=2, status=ACTIVE, title="New country for anna@contoso.com")
    store = {1: SimpleNamespace(id=1, status=DISMISSED, title=gone.title),
             2: SimpleNamespace(id=2, status=SNOOZED, title=later.title)}
    fake, told = announcing(store)
    with caplog.at_level(logging.INFO, logger="radar"):
        assert App._announce(fake, [gone, later]) is False
    assert told == [] and "back after the update" not in caplog.text


def test_an_alert_that_came_back_twice_is_announced_once_as_the_store_has_it(caplog):
    # (counted once - "1 alert back" -, with its title as the store has it now)
    from radar.app import App

    old = SimpleNamespace(id=7, status=ACTIVE, title="old title")
    store = {7: SimpleNamespace(id=7, status=ACTIVE, title="Impossible travel for anna@contoso.com")}
    fake, told = announcing(store)
    with caplog.at_level(logging.INFO, logger="radar"):
        assert App._announce(fake, [old, old]) is True
    assert told.count("attention") == 1
    assert "1 alert back after the update: Impossible travel for anna@contoso.com" in caplog.text


@pytest.mark.parametrize("changed", [True, False], ids=["a rating changed", "nothing changed"])
def test_reminders_judged_again_after_an_update_refresh_the_windows_only_when_one_changed(caplog, changed):
    # nothing came back on screen (that is announced - and refreshes - by itself): a reminder whose rating changed
    # refreshes the open windows and the tray; when nothing changed, nothing is refreshed
    from radar.app import App

    refreshed = []
    finding = SimpleNamespace(supersedes=[])
    alert = lambda score: SimpleNamespace(severity=2, score=score, status="active", title="t", summary="", fields={},  # noqa: E731
                                          factors=[], evidence=[])
    rt = SimpleNamespace(plugin=SimpleNamespace(id="signin_threats", reevaluate=lambda ctx, hours: [finding]))
    fake = SimpleNamespace(
        cfg=SimpleNamespace(get=lambda *a, default=None: "", set=lambda *a, value=None: None),
        alerts=SimpleNamespace(open_as_stored=lambda: {}, get=lambda alert_id: None, any_open=lambda keys: False,
                               replace_assessment=lambda f, sev, as_read, quiet=None, back=None, only_worse=False:
                               only_worse and (alert(50), alert(60 if changed else 50))),
        plugins=SimpleNamespace(ordered=lambda: [rt], is_enabled=lambda pid: True, build_context=lambda pid: None),
        SETTLE_HOURS=48, min_severity=lambda: 0, quiet_entries=lambda: [],
        on_alerts_changed=lambda: refreshed.append("refresh"))
    fake._announce = lambda popped, why="after the update": App._announce(fake, popped, why)
    with caplog.at_level(logging.INFO, logger="radar"):
        assert App.settle_after_update(fake) == int(changed)
    assert refreshed == (["refresh"] if changed else [])


@pytest.mark.parametrize("value", [10 ** 309, "1e999", "nan", "abc", None],
                         ids=["309-digits", "1e999", "nan", "abc", "null"])
def test_a_watchdog_setting_that_is_no_usable_number_counts_as_the_default(app, value):
    from radar.app import ScanRun

    app._scans["signin_threats"] = ScanRun(NOW, 0.0, threading.get_ident())
    app.cfg.set("general", "scan_warn_minutes", value=value)
    if value is None:                                               # (null: as 0 - "never", as before)
        assert app.check_stalled(now=10 * 3600) == []
        return
    assert app.check_stalled(now=29 * 60) == []
    assert app.check_stalled(now=31 * 60) == ["signin_threats"]


def test_a_finite_scan_warn_minutes_too_large_to_count_in_seconds_is_never_said(app):
    # (1e307 minutes: 1.0.15 never warned - 1e307 * 60 is infinity, and no scan runs longer than that. The value is a
    # number: only the seconds it makes are too many for a float)
    from radar.app import ScanRun

    app._scans["signin_threats"] = ScanRun(NOW, 0.0, threading.get_ident())
    app.cfg.set("general", "scan_warn_minutes", value=1e307)
    assert app.check_stalled(now=31 * 60) == [] and app.check_stalled(now=10 ** 9) == []


# ================================================== the first start after the update, from the release before's data
# (the release before run from its own code - read from git, as test_upgrade_audit does; skipped where git or the
# release commit is not at hand - and this version's, each in a process of its own on the same data folder)
INVITES = r'''
OTHER_GROUP = "aaaaaaaa-0000-4000-8000-000000000002"


class Graph2(FakeGraph):
    def get_all(self, path, params=None, max_pages=None):
        if path == "/v1.0/groups":
            yield {"id": ROLE_GROUP, "displayName": "Tier0 Admins"}
            yield {"id": OTHER_GROUP, "displayName": "Helpdesk Pool"}
            return
        yield from FakeGraph.get_all(self, path, params, max_pages)

    def get(self, path, params=None):
        if path.startswith("/v1.0/groups/" + OTHER_GROUP):
            return {"displayName": "Helpdesk Pool"}
        return FakeGraph.get(self, path, params)


GRAPH.__class__ = Graph2


def group_add(i, minutes, member, who=ADMIN):
    return audit(i, "Add member to group", minutes,
                 [{"type": "Group", "id": OTHER_GROUP, "displayName": "Helpdesk Pool", "modifiedProperties": []},
                  user(member)], category="GroupManagement", who=who)


def invite(i, minutes, guest="jane_fabrikam.com", who=ADMIN):
    return audit(i, "Invite external user", minutes,
                 [{"type": "User", "id": f"id-guest-{guest}", "userPrincipalName": f"{guest}#EXT#@contoso.onmicrosoft.com",
                   "modifiedProperties": []}], category="UserManagement", who=who)


def fields(app):
    return {k: {f: v for f, v in a["fields"].items() if not f.startswith("_")} for k, a in alerts(app).items()}


# the admin's day: a role given (logged twice), a change of PIM settings, members added to both groups, a guest invited
DAY = [given(1, 50), given(2, 49, name="Add member to role outside of PIM (permanent)"), pim_setting(3, 45),
       group_member(4, 40), group_add(41, 39, "pat@contoso.com"), invite(42, 38)]
'''


@pytest.fixture(scope="module")
def versions(tmp_path_factory):
    """run(version, home, script): the script with the code of that version on the data folder ``home`` (its
    RADAR_HOME), in a process of its own; returns its last printed line, read as JSON."""
    import io
    import os
    import shutil
    import subprocess
    import sys
    import tarfile
    from datetime import datetime, timezone

    from earlier_version import RELEASE, REPO
    from test_upgrade_audit import EARLIER, HARNESS, NOW_VERSION

    root = tmp_path_factory.mktemp("radar-first-start")
    (root / "harness").mkdir()
    (root / "harness" / "upgrade_harness.py").write_text(HARNESS + INVITES, encoding="utf-8")
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    earlier = root / EARLIER

    def code(version):
        if version == NOW_VERSION:
            return REPO / "src"
        if not earlier.exists():
            try:
                tar = subprocess.run(["git", "archive", RELEASE, "src"], cwd=REPO, capture_output=True,
                                     check=True).stdout
                tarfile.open(fileobj=io.BytesIO(tar)).extractall(earlier, filter="data")
            except (OSError, subprocess.CalledProcessError, tarfile.TarError) as exc:
                shutil.rmtree(earlier, ignore_errors=True)
                pytest.skip(f"the code of the release before could not be read from git: {exc}")
        return earlier / "src"

    def run(version, home, script):
        env = {**os.environ, "RADAR_HOME": str(home), "PYTHONPATH": str(code(version)), "H_NOW": now}
        prelude = (f"import sys\nsys.path.insert(0, {str(root / 'harness')!r})\nfrom upgrade_harness import *\n"
                   f"assert radar.__version__ == {version!r}, radar.__version__\n")
        ran = subprocess.run([sys.executable, "-c", prelude + script], env=env, capture_output=True, text=True,
                             timeout=300, cwd=str(root))
        assert ran.returncode == 0, ran.stderr[-4000:]
        return json.loads(ran.stdout.strip().splitlines()[-1])

    def folder(name):
        path = root / name
        path.mkdir()
        return path

    return SimpleNamespace(run=run, folder=folder, earlier=EARLIER, now=NOW_VERSION)


ADMINS_DAY = '''
app = start()
scan(app, "directory_audit", DAY)
app.alerts.snooze([by_key(app, "privgroup|a4").id], 7 * 24 * 60)
done(fields=fields(app))
close(app)
'''
OPENED = '''
app = start()
done(fields=fields(app))
close(app)
'''


def test_the_first_start_leaves_what_a_guest_invite_is_correlated_with_as_it_was(versions):
    # the admin's day under the release before: a role given, members added to two role-assignable groups, a guest
    # invited - the invite is correlated with several of the admin's alerts. The first start of this version correlates
    # every signal again: the same partners are "Correlated with" in the order they were - a field the user sees does
    # not change at the update when nothing in it is new
    home = versions.folder("first-start-fields")
    built = versions.run(versions.earlier, home, ADMINS_DAY)["fields"]
    opened = versions.run(versions.now, home, OPENED)["fields"]
    guest = "guest|id-guest-jane_fabrikam.com"
    assert len(built[guest]["Correlated with"].split("\n")) >= 2
    assert sorted(built[guest]["Correlated with"].split("\n")) == sorted(opened[guest]["Correlated with"].split("\n"))
    assert opened[guest]["Correlated with"] == built[guest]["Correlated with"]
