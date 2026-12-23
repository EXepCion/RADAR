"""RADAR's own notices and its settings file.

- Every new problem of a scan is said (it pops), also after the user dismissed the notice of an earlier one; the same
  problem said in other words (a count, where a check was) is not said again.
- A scan that fails in any way is said: Microsoft Graph refusing scan after scan, or findings that cannot be stored.
- A settings file that cannot be read is left as it is, said with its error and where it is, and RADAR does not scan
  on the default settings meanwhile - until the file is corrected or the user chooses to start with the defaults.
  While RADAR runs, a slip saved into the file is said too, and never written over.
- A hand edit of the settings file is never written over by a setting RADAR writes.
- A save is on the disk before it replaces the settings file.
- The attack-chain alerts of earlier versions are closed once, not at every start.
- A fresh start that a file in use stopped halfway can be completed.
- (A second look) a delivery is stored whole or not at all; the tenant of the stored data outlives the settings file;
  nothing says RADAR works while it does not scan; a notice pops only for what is new in it, and names what keeps
  failing as what it is; a broken settings file that is deleted is written again; a failed scan shows on the plugin's
  line and on the tray behind open reminders; --check-auth refuses an unreadable settings file.

Made-up data only (contoso.com, documentation addresses, made-up GUIDs)."""
import json
import logging
import os
import sqlite3
import threading
import time
import webbrowser
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from radar import chains, paths, tenant
from radar import quiet as quiet_rules
from radar.alerts import ACTIVE, DISMISSED, AlertCenter
from radar.config import ConfigManager
from radar.graph import GraphError
from radar.plugin_api import Finding, ProofKey, Severity
from radar.plugins.signin_threats import plugin as plugin_mod
from radar.plugins.signin_threats import rules
from radar.plugins.signin_threats.history import SignInHistory
from radar.store import Store

PLUGIN = "signin_threats"


def _quiet(a):
    """No window and no thread: what would pop up is counted, UI work and background work run at once."""
    a.shown = []
    a.reminders = SimpleNamespace(show=lambda attention=False: a.shown.append(attention), visible=False,
                                  refresh=lambda: None)
    a.ui_call = lambda fn, *args: fn(*args)
    a._background = lambda fn, *args, name="": fn(*args)
    a.tray = None
    return a


@pytest.fixture
def started():
    """Starts RADAR (demo: no scheduler, no tray) on the test's data folder - as often as a test asks."""
    from radar.app import App

    made = []

    def start():
        a = _quiet(App(demo=True))
        made.append(a)
        return a

    yield start
    for a in made:
        a.stop_event.set()
        a.store.close()


@pytest.fixture
def app(started):
    a = started()
    a.cfg.set("general", "setup_done", value=True)
    return a


def notices(app):
    """RADAR's own notices that are open."""
    return [a for a in app.alerts.active() if a.is_system]


def record_runs(app, findings=()):
    runs = []

    def run(plugin_id, defer=False):
        runs.append(plugin_id)
        return list(findings)

    app.plugins.run = run
    return runs


def bump(path: Path) -> None:
    """A later time than RADAR's own last save (a save by hand in an editor)."""
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))


# ================================================================ n5: a check given up after its first notice
NOW = datetime.now(timezone.utc)
LIMIT = 0.3


def _raw(i, minutes_ago):
    when = (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")
    return {"id": f"id{i}", "createdDateTime": when, "userId": f"u{i}", "userPrincipalName": f"user{i}@contoso.com",
            "ipAddress": "198.51.100.20", "status": {"errorCode": 0},
            "location": {"countryOrRegion": "CA", "city": "Toronto"}, "clientAppUsed": "Browser",
            "isInteractive": True, "appDisplayName": "Office 365"}


class _Graph:
    def __init__(self, rows=()):
        self.rows = list(rows)

    def get_pages(self, path, params=None, max_pages=None):
        if "auditLogs/signIns" in path and "'interactiveUser'" in (params or {}).get("$filter", "") and self.rows:
            yield self.rows

    def get(self, path, params=None):
        return {"value": []}


def _slow(rc):
    time.sleep(LIMIT + 0.15)
    rc.history.query(limit=1)
    return [Finding(key="bf|1", title="Example", severity=Severity.LOW, rule_id="brute_force")]


def _quick(rc):
    return []


def test_a_check_given_up_is_said_also_when_its_first_notice_was_dismissed(app, monkeypatch):
    """The first time a check runs out of time the notice says the next scan judges those sign-ins again; the user
    dismisses it. The next scan gives the check up - those sign-ins go without it. That is a new problem: it pops."""
    monkeypatch.setattr(plugin_mod, "RULES", [rules.RuleDef(rd.meta, {"brute_force": _slow, "password_spray": _quick}[rd.meta.id])
                                              for rd in rules.RULES if rd.meta.id in ("brute_force", "password_spray")])
    app.cfg.set("plugins", PLUGIN, "settings", "rule_timeout_seconds", value=LIMIT)
    app.plugins._graph_factory = lambda: _Graph([_raw(i, 10 + i) for i in range(3)])

    assert app.run_plugin(PLUGIN)                                   # scan 1: the check runs out of time once
    (first,) = notices(app)
    assert "the next scan judges it again" in first.summary and app.shown == [True]
    app.alerts.dismiss([first.id])                                  # "Nothing is lost meanwhile": dismissed

    assert app.run_plugin(PLUGIN)                                   # scan 2: given up
    assert app.plugins.failing(PLUGIN) and not app.plugins.incomplete(PLUGIN)
    h = SignInHistory(app.plugins.build_context(PLUGIN).data_dir / "signins.db")
    try:
        assert h.pending()[0] == []                                 # those sign-ins went without that check
    finally:
        h.close()
    told = notices(app)
    assert told, "the user is not told that the check was given up for these sign-ins"
    assert any("Brute force" in n.summary and n.title.endswith("scans go on without the check 'Brute force'")
               for n in told), [n.title for n in told]
    assert app.shown == [True, True]


# ================================================================ n9: each new problem, also after a dismissal
CHECK_A = "the check 'Session theft' (KeyError: 'x')"
CHECK_B = "the check 'AiTM replay' (did not finish within 60 s on 48,000 sign-ins)"


def _scan_problems(app):
    pm = app.plugins
    state = {"failing": [], "incomplete": []}
    pm.failing = lambda pid: list(state["failing"])
    pm.incomplete = lambda pid: list(state["incomplete"])
    pm.behind = lambda pid: []
    pm.delivered = lambda pid: None
    pm.run = lambda pid, defer=False: []
    return state


def _read_and_dismiss(app):
    """The user reads what is open and dismisses it."""
    seen = notices(app)
    app.alerts.dismiss([n.id for n in seen])
    return seen


def test_each_new_problem_of_a_scan_is_said_also_after_the_last_notice_was_dismissed(app):
    state = _scan_problems(app)
    state["failing"] = [CHECK_A]                                    # 1. check A keeps failing
    assert app.run_plugin(PLUGIN) is True and app.shown == [True]
    _read_and_dismiss(app)                                          # ("everything else is checked as usual")

    state["incomplete"] = [CHECK_B]                                 # 2. check B runs out of time
    assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True, True], "a second check running out of time was not said"
    assert any("AiTM replay" in n.summary for n in _read_and_dismiss(app))

    state["incomplete"], state["failing"] = [], [CHECK_A, CHECK_B]  # 3. B is given up too: A and B are left out
    assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True] * 3, "a second check left out of every scan was not said"
    assert any("AiTM replay" in n.summary and "Session theft" in n.summary for n in _read_and_dismiss(app))

    def crash(pid, defer=False):
        raise ValueError("boom")

    app.plugins.run = crash                                         # 4. then the scans themselves stop finishing
    for _ in range(3):
        assert app.run_plugin(PLUGIN) is False
    assert app.shown == [True] * 4, "scans that do not finish any more were not said"
    assert any("did not finish" in n.title for n in notices(app))


def test_the_same_problem_in_other_words_is_not_said_again(app):
    """What a check's reason says changes from scan to scan (a count, where it was): the same check is the same
    problem - its notice is not brought back with every scan. A problem of another kind is a new one."""
    state = _scan_problems(app)
    state["failing"] = [CHECK_B]
    assert app.run_plugin(PLUGIN) is True and app.shown == [True]
    _read_and_dismiss(app)
    for n in (51_000, 52_500):
        state["failing"] = [f"the check 'AiTM replay' (did not finish within 60 s on {n:,} sign-ins; it was at x)"]
        assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True] and not notices(app)                 # said once, left dismissed

    state["incomplete"] = ["the check 'Brute force' (did not finish within 60 s on 1,200 sign-ins)"]
    assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True, True], "another check running out of time was not said"
    _read_and_dismiss(app)
    state["incomplete"] = ["the check 'Brute force' (did not finish within 60 s on 1,350 sign-ins)"]
    assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True, True] and not notices(app)


def test_a_notice_an_earlier_version_left_dismissed_is_said_for_the_problem_now(app):
    """After the update nothing is remembered of what the dismissed notice was about: the first problem is said."""
    app.alerts.raise_system(f"incomplete:{PLUGIN}", "Sign-in threat detection: a check keeps failing", CHECK_A)
    app.alerts.dismiss([n.id for n in notices(app)])
    state = _scan_problems(app)
    state["incomplete"] = [CHECK_B]
    assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True] and any("AiTM replay" in n.summary for n in notices(app))


def test_problems_said_in_words_of_their_own_are_told_apart():
    from radar.app import _what

    assert _what([CHECK_B]) == _what([CHECK_B.replace("48,000", "52,500")]) == ["the check 'AiTM replay'"]
    assert _what(["Directory could not be read"]) == ["Directory could not be read"]   # (no reason in brackets)
    assert _what(["Directory could not be read"]) != _what(["Groups could not be read"])
    assert _what([" (only a reason)"]) != _what([" (another reason)"])                 # never an empty identity


# ================================================================ n17: Microsoft Graph refusing scan after scan
def test_scans_that_microsoft_graph_keeps_refusing_are_said(app):
    app.alerts.ingest(PLUGIN, [Finding(key="k1", rule_id="new_country", severity=Severity.LOW,
                                       title="Sign-in from new country (PT): ana@contoso.com",
                                       subjects=["ana@contoso.com"])])   # an open alert (not got round to yet)

    def throttled(pid, defer=False):
        raise GraphError(503, "serviceUnavailable", "The service is temporarily unavailable.")

    app.plugins.run = throttled
    for _ in range(12):                                             # an hour of scans
        assert app.run_plugin(PLUGIN) is False
    told = notices(app)
    assert told, "twelve scans in a row failed with Graph 503 and no reminder says so"
    assert any("did not finish" in n.title and "503" in n.summary for n in told)
    assert app.shown == [True]                                      # once, not with every scan


# ================================================================ n18: findings that cannot be stored
def _store_cannot_be_written(app, monkeypatch):
    real_execute = app.store.execute

    def full(sql, params=()):
        if sql.lstrip().split()[0].upper() in ("INSERT", "UPDATE", "DELETE"):
            raise sqlite3.OperationalError("database or disk is full")
        return real_execute(sql, params)

    def full_many(sql, rows):
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(app.store, "execute", full)
    monkeypatch.setattr(app.store, "execute_many", full_many)


def _scheduler_runs(app) -> bool:
    """What Scheduler._tick does with a run: an exception is logged, the run counts as failed."""
    try:
        return app.run_plugin(PLUGIN)
    except Exception:  # noqa: BLE001
        return False


HIGH = Finding(key="aitm|anna|1", rule_id="aitm_replay", severity=Severity.HIGH, score=85,
               title="Sign-in through a phishing proxy: anna@contoso.com", subjects=["anna@contoso.com"])


def test_findings_that_cannot_be_stored_are_a_failed_scan_not_ok(app, monkeypatch):
    app.plugins.run = lambda pid, defer=False: [HIGH]
    delivered = []
    app.plugins.delivered = lambda pid: delivered.append(pid)
    _store_cannot_be_written(app, monkeypatch)

    results = [_scheduler_runs(app) for _ in range(6)]              # half an hour of scans
    assert not any(results) and not delivered                       # (the bookmarks stay: read again next time)
    assert app.last_error, f"six scans could not store their High finding, yet: {app.status_line()!r}"
    assert not app.status_line().startswith("Status: OK")
    assert app.tray_state()[0] != "ok"


def test_when_not_even_the_notice_can_be_stored_the_tray_says_it_once(app, monkeypatch):
    said = []
    app.tray = SimpleNamespace(refresh=lambda: None,
                               notify=lambda message, title="", on_click=None: said.append(message))
    app.plugins.run = lambda pid, defer=False: [HIGH]
    _store_cannot_be_written(app, monkeypatch)

    for _ in range(6):
        _scheduler_runs(app)
    assert len(said) == 1, f"the tray said: {said}"
    assert "did not finish" in said[0]


# ================================================================ n15: a settings file that cannot be read
USER_SETTINGS = {
    "auth": {"client_id": "11111111-2222-4333-8444-555555555555", "account": "secops@contoso.com"},
    "general": {"data_tenant": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "setup_done": True,
                "quiet_reminders": [{"rule": "new_country", "subject": "traveller@contoso.com",
                                     "until": "2099-01-01T00:00:00+00:00", "severity": 1}]},
    "plugins": {PLUGIN: {"enabled": True, "settings": {
        "breakglass_accounts": ["bg-01@contoso.com"],
        "pinned_accounts": {"accounts": {"scanner@contoso.com": ["203.0.113.10"]}},
        "trusted_ips": ["203.0.113.0/28"]}}},
}
GOOD = json.dumps(USER_SETTINGS, indent=2)
# the user adds a second break-glass account and leaves a trailing comma (JSON does not allow it)
SLIP = GOOD.replace('"bg-01@contoso.com"', '"bg-01@contoso.com",\n          "bg-02@contoso.com",').encode("utf-8")
ZEROS = b"\x00" * len(GOOD.encode("utf-8"))  # what a power cut can leave of a file: its length, no data


def _json_error(raw: bytes) -> ValueError:
    try:
        json.loads(raw.decode("utf-8-sig"))
    except ValueError as exc:
        return exc
    raise AssertionError("the file can be read")


def _start_on(started, raw: bytes):
    """A start of RADAR on this settings file - as __main__ does it: the fresh-start check reads the settings first."""
    path = paths.config_path()
    path.write_bytes(raw)
    tenant.apply_pending(ConfigManager(path), paths.data_dir(), path)
    return started()


def _breakglass(app):
    return app.cfg.get("plugins", PLUGIN, "settings", "breakglass_accounts", default=None)


def _said_well(notice):
    """Every time it shows carries its zone, and nothing is said twice."""
    from radar import timefmt

    assert not timefmt.unzoned(f"{notice.title} {notice.summary} {notice.recommendation}")
    sentences = {s.strip() for s in notice.summary.split(". ") if s.strip()}
    assert not [s for s in sentences if s in notice.recommendation], (notice.summary, notice.recommendation)


@pytest.mark.parametrize("raw", [SLIP, ZEROS], ids=["trailing comma", "zeros after a power cut"])
def test_a_settings_file_that_cannot_be_read_is_left_as_it_is_and_said(started, raw):
    app = _start_on(started, raw)
    path = paths.config_path()
    assert path.read_bytes() == raw, "the settings file was written over"
    assert not list(paths.data_dir().glob("config.invalid-*.json")), "the settings file was moved aside"
    told = notices(app)
    assert told, "nothing tells the user that the settings file cannot be read"
    text = " ".join(f"{n.title} {n.summary} {n.recommendation}" for n in told)
    err = _json_error(raw)
    assert f"line {err.lineno} column {err.colno}" in text, text   # the error, and where it is
    assert str(path) in text, text                                  # where the file is
    assert any("default" in label.lower() for n in told for label, _ in n.links)  # the way out it offers
    for n in told:
        _said_well(n)
    runs = record_runs(app)
    assert app.run_plugin(PLUGIN) is False and runs == [], "RADAR scanned on the default settings"
    assert "settings" in app.status_line().lower()


def test_once_the_file_is_corrected_radar_reads_it_and_scans_again(started):
    app = _start_on(started, SLIP)
    runs = record_runs(app)
    assert app.run_plugin(PLUGIN) is False and runs == [], "RADAR scanned on the default settings"

    path = paths.config_path()
    path.write_text(GOOD, encoding="utf-8")                         # the user corrects the slip in Notepad
    bump(path)
    app.on_tick()
    assert _breakglass(app) == ["bg-01@contoso.com"]
    assert app.cfg.get("auth", "client_id") == USER_SETTINGS["auth"]["client_id"]
    assert not notices(app)
    assert app.run_plugin(PLUGIN) is True and runs == [PLUGIN]


def test_start_with_the_default_settings_keeps_the_file_aside(started, monkeypatch):
    from tkinter import messagebox

    monkeypatch.setattr(webbrowser, "open", lambda *a, **k: pytest.fail(f"a browser was opened: {a}"))
    app = _start_on(started, SLIP)
    told = notices(app)
    assert told, "nothing tells the user that the settings file cannot be read"
    url = next(u for n in told for label, u in n.links if "default" in label.lower())
    asked = []
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: asked.append(a) or True)
    app.show_setup = lambda run_now=False: None                     # (the set-up page is not opened in a test)
    app.open_link(url)

    assert asked                                                    # asked first
    kept = list(paths.data_dir().glob("config.invalid-*.json"))
    assert len(kept) == 1 and kept[0].read_bytes() == SLIP          # the user's file, kept as it was
    written = json.loads(paths.config_path().read_text(encoding="utf-8"))
    assert written["auth"]["client_id"] == "" and not _breakglass(app)                     # the defaults ...
    assert written["general"]["data_tenant"] == USER_SETTINGS["general"]["data_tenant"]    # ... with the data's tenant
    assert not notices(app)
    runs = record_runs(app)
    assert app.run_plugin(PLUGIN) is True and runs == [PLUGIN]


def test_a_slip_saved_while_radar_runs_is_said_and_never_written_over(started):
    app = _start_on(started, GOOD.encode("utf-8"))
    assert _breakglass(app) == ["bg-01@contoso.com"] and not notices(app)
    path = paths.config_path()
    path.write_bytes(SLIP)                                          # the user saves an edit with a slip
    bump(path)
    app.on_tick()

    told = notices(app)
    assert told, "a settings file that cannot be read is kept quiet while RADAR runs"
    err = _json_error(SLIP)
    assert any(f"line {err.lineno} column {err.colno}" in n.summary for n in told)
    assert any("not saved" in n.summary for n in told)              # what is changed in RADAR meanwhile
    for n in told:
        _said_well(n)
    assert app.shown == [True]
    assert _breakglass(app) == ["bg-01@contoso.com"]                # RADAR goes on with what it read last
    app.cfg.set("general", "play_sound", value=False)               # ... and writes a setting of its own meanwhile
    assert path.read_bytes() == SLIP, "the file the user is editing was written over"
    runs = record_runs(app)
    assert app.run_plugin(PLUGIN) is True and runs == [PLUGIN]      # scanning goes on

    path.write_bytes(SLIP.replace(b'"bg-02@contoso.com",', b'"bg-02@contoso.com"'))   # corrected
    bump(path)
    app.on_tick()
    assert not notices(app)
    assert _breakglass(app) == ["bg-01@contoso.com", "bg-02@contoso.com"]


# ================================================================ n35: a hand edit is never written over
def test_a_hand_edit_is_not_written_over_by_the_next_setting_radar_writes(tmp_path):
    path = tmp_path / "config.json"
    cfg = ConfigManager(path)                                       # RADAR running, its settings in memory
    cfg.set("plugins", PLUGIN, "settings", value={"breakglass_accounts": []})

    data = json.loads(path.read_text(encoding="utf-8"))             # the user adds a break-glass account by hand
    data["plugins"][PLUGIN]["settings"]["breakglass_accounts"] = ["bg-admin@contoso.com"]
    data["general"]["alert_retention_days"] = 365
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    bump(path)

    cfg.set("general", "play_sound", value=False)                   # before the next tick: a toggle in RADAR
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["plugins"][PLUGIN]["settings"]["breakglass_accounts"] == ["bg-admin@contoso.com"], \
        "the break-glass account the user saved in the settings file is gone"
    assert on_disk["general"]["alert_retention_days"] == 365 and on_disk["general"]["play_sound"] is False
    assert cfg.get("plugins", PLUGIN, "settings", "breakglass_accounts") == ["bg-admin@contoso.com"]


def test_a_reminder_entry_removed_by_hand_stays_removed(tmp_path):
    path = tmp_path / "config.json"
    cfg = ConfigManager(path)

    class A:
        rule_id, severity, title = "new_country", 1, "Sign-in from new country (PT): ana@contoso.com"

    class B:
        rule_id, severity, title = "legacy_auth", 2, "Legacy authentication (IMAP4): scanner@contoso.com"

    quiet_rules.add(cfg, A, "ana@contoso.com", 365)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["general"]["quiet_reminders"] = []                         # removed by hand: remind me about ana again
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    bump(path)

    quiet_rules.add(cfg, B, "scanner@contoso.com", 30)              # the next "Don't remind again" in RADAR
    subjects = [q["subject"] for q in json.loads(path.read_text(encoding="utf-8"))["general"]["quiet_reminders"]]
    assert subjects == ["scanner@contoso.com"], "the entry the user deleted in the file is switched off again"


# ================================================================ n38: a save is on the disk before it counts
def test_a_save_is_on_the_disk_before_it_replaces_the_settings_file(tmp_path, monkeypatch):
    cfg = ConfigManager(tmp_path / "config.json")
    steps = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        steps.append("flushed")
        return real_fsync(fd)

    def replace(src, dst):
        steps.append(("replaced", Path(dst).name))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    cfg.set("general", "data_tenant", value="0b6c5a8e-1111-4c2d-9e3f-00000000c0de")
    assert ("replaced", "config.json") in steps
    assert "flushed" in steps[:steps.index(("replaced", "config.json"))], \
        "config.json is replaced by a file whose data was never flushed to the disk"


# ================================================================ n29: the old attack-chain alerts, closed once
def test_the_old_attack_chain_alerts_are_closed_once_not_at_every_start(started):
    anna = "anna@contoso.com"
    store = Store(paths.db_path())
    ac = AlertCenter(store)
    ac.ingest(chains.CHAIN_PLUGIN, [Finding(
        key=f"chain|{anna}|2026-11-28", rule_id="attack_chain", severity=Severity.HIGH, score=80,
        title=f"Possible attack chain: {anna} (Password known -> Persistence)",
        occurred_at=datetime(2026, 11, 28, 9, 0, tzinfo=timezone.utc), subjects=[anna], fields={"Account": anna})])
    chain_id = ac.recent()[0].id
    store.close()

    first = started()                                               # the first start after the update
    assert first.alerts.get(chain_id).status == DISMISSED           # closed, with a note
    assert first.alerts.reactivate([chain_id]) == 1                 # Alert history > Reactivate: brought back
    first.store.close()

    second = started()                                              # the next start (the next logon)
    assert second.alerts.get(chain_id).status == ACTIVE, "the reminder the user brought back was dismissed again"


# ================================================================ n37: a fresh start stopped halfway
OLD = "aaaaaaaa-0000-4000-8000-000000000001"
NEW = "bbbbbbbb-0000-4000-8000-000000000002"


def _old_tenant(tmp_path):
    data = tmp_path / "data"
    (data / "plugin-data" / PLUGIN).mkdir(parents=True)
    (data / "plugin-data" / PLUGIN / "signins.db").write_bytes(b"old tenant's history")
    (data / "radar.db").write_bytes(b"old tenant's alerts")
    cfg = ConfigManager(data / "config.json")
    cfg.set("general", "data_tenant", value=OLD)
    return data, cfg


def _radar_db_in_use(monkeypatch):
    real = Path.rename

    def busy(self, target):
        if self.name == "radar.db":
            raise PermissionError(32, "The process cannot access the file because it is being used by another process")
        return real(self, target)

    monkeypatch.setattr(Path, "rename", busy)
    return real


def test_a_fresh_start_stopped_by_a_file_in_use_changes_nothing(tmp_path, monkeypatch):
    """tenant.apply_pending: when a file is in use, nothing changes for this run - it is tried again next start."""
    data, cfg = _old_tenant(tmp_path)
    tenant.request_fresh_start(cfg, NEW)
    _radar_db_in_use(monkeypatch)
    assert tenant.apply_pending(cfg, data, data / "config.json", wait=0.2) is None
    history = data / "plugin-data" / PLUGIN / "signins.db"
    assert history.exists() and history.read_bytes() == b"old tenant's history", \
        "the old tenant's history was moved away although the fresh start did not happen"
    assert (data / "radar.db").exists() and tenant.known(cfg) == OLD and tenant.pending(cfg) == NEW


def test_a_fresh_start_stopped_by_a_file_in_use_is_completed_at_a_later_start(tmp_path, monkeypatch):
    data, cfg = _old_tenant(tmp_path)
    tenant.request_fresh_start(cfg, NEW)
    real = _radar_db_in_use(monkeypatch)
    assert tenant.apply_pending(cfg, data, data / "config.json", wait=0.2) is None
    monkeypatch.setattr(Path, "rename", real)
    (data / "plugin-data" / PLUGIN).mkdir(parents=True, exist_ok=True)   # the run in between (paths.plugin_data_dir)

    target = tenant.apply_pending(cfg, data, data / "config.json", wait=0.2)   # the next start, nothing in use
    assert target is not None, "the fresh start can never be carried out any more"
    assert tenant.known(cfg) == NEW and tenant.pending(cfg) == ""
    assert not (data / "radar.db").exists() and not (data / "plugin-data").exists()
    archived = {p.read_bytes() for p in (data / "archive").rglob("*") if p.is_file() and p.name != "config.json"}
    assert {b"old tenant's history", b"old tenant's alerts"} <= archived   # nothing is lost


def test_a_fresh_start_an_earlier_version_left_halfway_is_completed(tmp_path):
    """What an earlier version left behind: plugin-data already in the archive, radar.db still in place, and a new
    plugin-data made by the run in between."""
    data, cfg = _old_tenant(tmp_path)
    name = tenant.request_fresh_start(cfg, NEW)
    halfway = data / "archive" / name
    (halfway / "plugin-data").parent.mkdir(parents=True)
    (data / "plugin-data").rename(halfway / "plugin-data")
    (data / "plugin-data" / PLUGIN).mkdir(parents=True)
    (data / "plugin-data" / PLUGIN / "state.json").write_bytes(b"made in between")

    target = tenant.apply_pending(cfg, data, data / "config.json", wait=0.2)
    assert target is not None, "the fresh start can never be carried out any more"
    assert tenant.known(cfg) == NEW and tenant.pending(cfg) == ""
    assert not (data / "radar.db").exists() and not (data / "plugin-data").exists()
    archived = {p.read_bytes() for p in (data / "archive").rglob("*") if p.is_file() and p.name != "config.json"}
    assert {b"old tenant's history", b"old tenant's alerts", b"made in between"} <= archived   # nothing is lost


# ================================================================ a second look: where the fixes meet
def test_a_delivery_that_fails_partway_leaves_nothing_behind_and_the_next_one_pops(app, monkeypatch):
    """The alert's row was written, what it holds besides (its keys) could not be: nothing of it stays - the next
    scan delivers the same finding again, and a new alert is new: it pops."""
    high = Finding(key="aitm|anna|2", rule_id="aitm_replay", severity=Severity.HIGH, score=85,
                   title="Sign-in through a phishing proxy: anna@contoso.com", subjects=["anna@contoso.com"],
                   keys=[ProofKey("address", "203.0.113.7", datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc))])
    app.plugins.run = lambda pid, defer=False: [high]
    app.plugins.delivered = lambda pid: None
    real_many, full = app.store.execute_many, {"on": True}

    def execute_many(sql, rows):                                    # the disk is full for a moment
        if full["on"]:
            raise sqlite3.OperationalError("database or disk is full")
        return real_many(sql, rows)

    monkeypatch.setattr(app.store, "execute_many", execute_many)
    assert app.run_plugin(PLUGIN) is False and app.shown == []
    assert app.store.query_one("SELECT COUNT(*) AS n FROM alerts WHERE key=?", (high.key,))["n"] == 0, \
        "a delivery that failed partway left its alert behind"
    full["on"] = False                                              # space again
    assert app.run_plugin(PLUGIN) is True
    (alert,) = [a for a in app.alerts.active() if not a.is_system]
    assert alert.title == high.title and app.shown == [True], "a new High alert was stored and never popped up"
    assert app.alerts.keys_of(high.key)                             # stored whole


OTHER_TENANT = "99999999-8888-4777-8666-555555555555"


def _defaults_chosen(app, monkeypatch) -> str:
    """'Start with the default settings', answered yes. Returns the question."""
    from tkinter import messagebox

    asked = []
    monkeypatch.setattr(messagebox, "askyesno", lambda title, text, **k: asked.append(text) or True)
    app.show_setup = lambda run_now=False: None
    app.set_settings_aside()
    assert asked and not app.cfg.defaults_only
    return asked[0]


def test_the_default_settings_chosen_for_a_damaged_file_keep_the_stored_data_to_its_tenant(started, monkeypatch):
    mine = USER_SETTINGS["general"]["data_tenant"]
    first = _start_on(started, GOOD.encode("utf-8"))                # an earlier start: the settings could be read
    first.store.close()
    app = _start_on(started, ZEROS)                                 # then a power cut: nothing of the file is left
    assert app.cfg.defaults_only
    question = _defaults_chosen(app, monkeypatch)
    assert mine in question, question                               # the question says what is kept
    assert tenant.allows(app.cfg, OTHER_TENANT, app.store) is False, \
        "after 'Start with the default settings' a sign-in to another tenant is read into the old tenant's data"
    assert tenant.allows(app.cfg, mine, app.store) is True
    assert json.loads(paths.config_path().read_text(encoding="utf-8"))["general"]["data_tenant"] == mine


def test_a_first_start_on_a_file_with_a_slip_keeps_the_tenant_written_in_it(started, monkeypatch):
    """(The first start of this version: radar.db has no note of the tenant yet - the file it cannot read has.)"""
    app = _start_on(started, SLIP)
    app.alerts.ingest(PLUGIN, [Finding(key="nc|ana", rule_id="new_country", severity=Severity.LOW,
                                       title="Sign-in from new country (PT): ana@contoso.com",
                                       subjects=["ana@contoso.com"])])   # the old tenant's data
    question = _defaults_chosen(app, monkeypatch)
    assert USER_SETTINGS["general"]["data_tenant"] in question, question
    assert tenant.allows(app.cfg, OTHER_TENANT, app.store) is False


def test_the_set_up_does_not_say_radar_works_while_the_settings_file_cannot_be_read(started):
    from radar import setup_check

    app = _start_on(started, SLIP)
    said, pages = [], []
    app.tray = SimpleNamespace(refresh=lambda: None,
                               notify=lambda message, title="", on_click=None: said.append(message))
    checks = [setup_check.Check(setup_check.SIGN_IN, "Sign in", True, True, "signed in as secops@contoso.com")]
    app._setup_checked(SimpleNamespace(finished=pages.append), checks)   # signing in works on the defaults
    assert not said, f"RADAR said {said} - and refuses to scan"
    (shown,) = pages
    problem = setup_check.first_problem(shown)
    assert not setup_check.working(shown)
    assert "settings file cannot be read" in problem.detail and f"line {_json_error(SLIP).lineno}" in problem.detail
    assert app.run_plugin(PLUGIN) is False


def test_a_fresh_start_goes_through_when_the_program_holding_radar_db_ends_during_the_wait(tmp_path, caplog):
    """radar.db-wal and -shm go with the last connection to radar.db: gone meanwhile, they are nothing to move."""
    data = tmp_path / "data"
    (data / "plugin-data" / PLUGIN).mkdir(parents=True)
    (data / "plugin-data" / PLUGIN / "signins.db").write_bytes(b"old tenant's history")
    cfg = ConfigManager(data / "config.json")
    cfg.set("general", "data_tenant", value=OLD)
    tenant.request_fresh_start(cfg, NEW)
    holder = sqlite3.connect(data / "radar.db", check_same_thread=False)   # the live map, a --rescore run ...
    holder.execute("PRAGMA journal_mode=WAL")
    holder.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY, title TEXT)")
    holder.execute("INSERT INTO alerts(title) VALUES ('Sign-in from new country (PT): ana@contoso.com')")
    holder.commit()
    assert (data / "radar.db-wal").exists()
    ends = threading.Timer(1.0, holder.close)                       # ... ends during the wait
    ends.start()
    try:
        with caplog.at_level(logging.ERROR, logger="radar.tenant"):
            target = tenant.apply_pending(cfg, data, data / "config.json", wait=4.0)
    finally:
        ends.join()
    assert target is not None, [r.getMessage() for r in caplog.records]
    assert tenant.known(cfg) == NEW and not (data / "radar.db").exists() and (target / "radar.db").exists()


GROUP = ("the break-glass group 0f1e2d3c-0000-4000-8000-00000000b0b0 (HTTP 429 Too Many Requests; sign-ins of its "
         "members are not judged as break-glass)")
POLICIES = ("the Conditional Access policies (HTTP 503 serviceUnavailable: The service is temporarily unavailable.; "
            "accounts excluded from MFA are not marked as such)")


def test_a_notice_pops_again_only_for_what_is_new_in_it(app):
    state = _scan_problems(app)
    state["failing"] = [CHECK_A]
    assert app.run_plugin(PLUGIN) is True and app.shown == [True]
    _read_and_dismiss(app)
    state["failing"] = [GROUP, CHECK_A]                             # something new: said
    assert app.run_plugin(PLUGIN) is True and app.shown == [True, True]
    _read_and_dismiss(app)
    state["failing"] = [CHECK_A]                                    # the group is read again: only less is wrong
    assert app.run_plugin(PLUGIN) is True
    assert app.shown == [True, True] and not notices(app), "the notice popped again although only a problem went away"

    state["failing"] = [GROUP, CHECK_A]                             # the group fails again: new since the last scan
    assert app.run_plugin(PLUGIN) is True and app.shown == [True] * 3
    state["failing"] = [CHECK_A]                                    # an open notice that shrinks: its text follows
    assert app.run_plugin(PLUGIN) is True and app.shown == [True] * 3
    (left,) = notices(app)
    assert "break-glass" not in left.summary and "Session theft" in left.summary


def test_what_keeps_failing_is_named_as_what_it_is(app):
    import re

    name = app.plugins.get(PLUGIN).plugin.name
    state = _scan_problems(app)
    state["failing"] = [GROUP]                                      # no check: a group of the directory
    assert app.run_plugin(PLUGIN) is True
    (one,) = notices(app)
    assert one.title == f"{name}: scans go on without the break-glass group 0f1e2d3c-0000-4000-8000-00000000b0b0"
    told = f"{one.title} {one.summary}"
    assert "a check" not in told and "in the last scans" not in told, told

    state["failing"] = [POLICIES, CHECK_A]
    state["incomplete"] = ["the rule 'Brute force' (brute_force) failed: GraphError: The service is temporarily "
                           "unavailable."]
    assert app.run_plugin(PLUGIN) is True
    failing = next(n for n in notices(app) if n.key.endswith(f"failing:{PLUGIN}"))
    incomplete = next(n for n in notices(app) if n.key.endswith(f"incomplete:{PLUGIN}"))
    assert failing.title == f"{name}: scans go on without 2 of their parts"
    for n in (failing, incomplete):                                 # a reason's full stop is not doubled
        assert not re.search(r"\.[.:;)]", n.summary), n.summary
        _said_well(n)
    assert "unavailable; accounts excluded" in failing.summary


def test_a_broken_settings_file_that_is_deleted_is_written_again(started):
    app = _start_on(started, GOOD.encode("utf-8"))
    path = paths.config_path()
    path.write_bytes(SLIP)                                          # a slip saved by hand: said
    bump(path)
    app.on_tick()
    assert notices(app)
    path.unlink()                                                   # the user deletes the broken file
    app.on_tick()
    app.toggle_sound()                                              # ... and changes a setting in RADAR
    assert path.exists(), "RADAR holds every setting and writes none of them: the next start begins from the defaults"
    on_disk = json.loads(path.read_text(encoding="utf-8"))
    assert on_disk["plugins"][PLUGIN]["settings"]["breakglass_accounts"] == ["bg-01@contoso.com"]
    assert on_disk["general"]["play_sound"] is False
    assert not notices(app), "the notice still says a file that no longer exists has an error"


def test_a_broken_settings_file_deleted_before_radar_read_any_lets_it_start_on_the_defaults(started):
    app = _start_on(started, SLIP)
    path = paths.config_path()
    path.unlink()                                                   # the user's own way to start over
    app.on_tick()
    assert path.exists() and not app.cfg.defaults_only and not notices(app)
    runs = record_runs(app)
    assert app.run_plugin(PLUGIN) is True and runs == [PLUGIN]


def test_what_may_be_switched_off_stays_off_while_the_settings_file_cannot_be_read():
    from radar.app import App

    settings = json.loads(GOOD)
    settings["general"].update(check_for_updates=False, update_notified="9.9.9", remind_disk_not_encrypted=False)
    paths.config_path().parent.mkdir(parents=True, exist_ok=True)
    paths.config_path().write_text(json.dumps(settings, indent=2).replace('"bg-01@contoso.com"',
                                                                          '"bg-01@contoso.com",'), encoding="utf-8")
    a = App()                                                       # the tray app at logon (run() is not called)
    try:
        assert a.cfg.defaults_only
        asked = []
        a.updates._fetch = lambda: asked.append("GitHub") or None
        a.updates.check()
        assert not asked, "the update check switched off in the settings file asks GitHub"
        assert not a.disk._enabled(), "the disk reminder switched off in the settings file is on"
    finally:
        a.stop_event.set()
        a.store.close()


def test_the_plugins_own_line_says_that_a_scan_whose_findings_were_not_stored_failed(app, monkeypatch):
    rt = app.plugins.get(PLUGIN)
    monkeypatch.setattr(rt.plugin, "run", lambda ctx: [HIGH])       # the plugin's own part goes well
    _store_cannot_be_written(app, monkeypatch)
    for _ in range(3):
        assert app.run_plugin(PLUGIN) is False
    assert app.plugin_status_text(rt).startswith("Last run failed"), app.plugin_status_text(rt)


@pytest.mark.parametrize("found, said", [(0, "0 findings"), (1, "1 finding"), (3, "3 findings")])
def test_the_plugins_own_line_counts_its_findings_in_words(app, found, said):
    rt = app.plugins.get(PLUGIN)
    rt.last_success, rt.last_error, rt.last_findings, rt.status_text = datetime.now(timezone.utc), None, found, ""
    assert app.plugin_status_text(rt).endswith(f": {said}"), app.plugin_status_text(rt)


@pytest.mark.parametrize("loaded, said", [(1, "1 plugin loaded"), (2, "2 plugins loaded")])
def test_reloading_the_plugins_says_how_many_in_words(app, monkeypatch, loaded, said):
    told = []
    app.tray = SimpleNamespace(notify=lambda message, title="", on_click=None: told.append(message))
    kept = dict(list(app.plugins.runtimes.items())[:loaded])
    assert len(kept) == loaded
    monkeypatch.setattr(app.plugins, "discover", lambda: None)
    monkeypatch.setattr(app.plugins, "runtimes", kept)
    monkeypatch.setattr(app.scheduler, "wake", lambda: None)
    app.reload_plugins()
    assert told == [said]


def test_the_tray_says_the_last_scans_failed_also_while_reminders_are_open(app):
    app.tray = SimpleNamespace(refresh=lambda: None, notify=lambda message, title="", on_click=None: None)
    app.alerts.ingest(PLUGIN, [Finding(key="nc|ana", rule_id="new_country", severity=Severity.LOW,
                                       title="Sign-in from new country (PT): ana@contoso.com",
                                       subjects=["ana@contoso.com"])])   # a reminder open, as usual
    full = {"on": True}

    def run(pid, defer=False):
        if full["on"]:
            raise sqlite3.OperationalError("database or disk is full")
        return []

    app.plugins.run = run
    assert app.run_plugin(PLUGIN) is False
    assert "failed" not in app.tray_state()[1]                      # (once may be a hiccup)
    assert app.run_plugin(PLUGIN) is False
    state, text = app.tray_state()
    assert "1 reminder" in text and "the last scans failed" in text, text
    full["on"] = False
    app.plugins.delivered = lambda pid: None
    assert app.run_plugin(PLUGIN) is True
    assert "failed" not in app.tray_state()[1]


def test_check_auth_refuses_a_settings_file_that_cannot_be_read(capsys):
    from radar.__main__ import cmd_check_auth

    path = paths.config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(SLIP)
    assert cmd_check_auth() == 1
    out = capsys.readouterr().out
    assert "settings file cannot be read" in out and "not been chosen" not in out, out
    assert path.read_bytes() == SLIP
