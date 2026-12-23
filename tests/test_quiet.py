"""'Don't remind me about this again': a rule about one account or app, switched off from an alert for a time."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from radar import quiet
from radar.alerts import ACTIVE, DISMISSED, MUTED, AlertCenter
from radar.config import ConfigManager
from radar.plugin_api import Finding, Severity
from radar.store import Store
from test_main_window import app  # noqa: F401  (a real App on an empty data folder)
from test_ui import root  # noqa: F401

NOW = datetime(2026, 11, 9, 12, 0, tzinfo=timezone.utc)
ALICE, BOB = "alice@contoso.com", "bob@contoso.com"


def finding(key, rule="new_country_background", severity=Severity.LOW, score=30, user=ALICE, **kw):
    return Finding(key=key, rule_id=rule, severity=severity, score=score, title=f"Finding {key}", summary="what happened",
                   fields={"User": user}, **kw)


def center():
    return AlertCenter(Store(":memory:"))


def switched_off(tmp_path, ac, days=30):
    """Alice's Low alert comes up and is switched off for the rule and her account."""
    cfg = ConfigManager(tmp_path / "config.json")
    alert, = ac.ingest("signin_threats", [finding("a1")], now=NOW)
    return cfg, alert, quiet.add(cfg, alert, ALICE, days, NOW)


def test_what_is_switched_off_is_kept_with_its_end_and_its_level(tmp_path):
    cfg, alert, q = switched_off(tmp_path, center())
    assert (q.rule_id, q.subject, q.severity, q.until, q.since) == (
        "new_country_background", ALICE, int(Severity.LOW), NOW + timedelta(days=30), NOW)
    assert q.title == alert.title
    assert quiet.load(ConfigManager(tmp_path / "config.json")) == [q]           # in the settings file
    again = quiet.add(cfg, alert, ALICE, 90, NOW)                               # once more: the entry is replaced
    assert quiet.load(cfg) == [again] and again.until == NOW + timedelta(days=90)


def test_the_same_rule_about_the_same_account_is_logged_not_shown(tmp_path):
    ac = center()
    cfg, _alert, q = switched_off(tmp_path, ac)
    later = NOW + timedelta(days=3)
    popped = ac.ingest("signin_threats", [finding("a2")], now=later, quiet=quiet.active(cfg, later))
    assert popped == []
    kept = next(a for a in ac.recent() if a.key == "a2")
    assert kept.status == MUTED and kept.fields[quiet.NOTE_FIELD].startswith("Switched off for alice@contoso.com until")
    assert ac.ingest("signin_threats", [finding("a2")], now=later, quiet=quiet.active(cfg, later)) == []   # seen again
    assert next(a for a in ac.recent() if a.key == "a2").status == MUTED


def test_everything_else_still_comes(tmp_path):
    ac = center()
    cfg, _alert, _q = switched_off(tmp_path, ac)
    later = NOW + timedelta(days=3)
    on = quiet.active(cfg, later)
    shown = lambda f: [a.key for a in ac.ingest("signin_threats", [f], now=later, quiet=on)]  # noqa: E731
    assert shown(finding("b1", user=BOB)) == ["b1"]                                  # another account
    assert shown(finding("c1", rule="risky_signin")) == ["c1"]                       # another rule
    assert shown(finding("d1", severity=Severity.MEDIUM, score=50)) == ["d1"]        # worse than what was switched off
    assert shown(finding("e1", severity=Severity.INFO, score=10)) == []              # (below the reminders anyway)
    # one that was logged for being switched off and then gets worse: back on screen
    assert shown(finding("f1")) == []
    assert shown(finding("f1", severity=Severity.HIGH, score=80)) == ["f1"]


def test_it_ends_by_itself_and_can_be_taken_back(tmp_path):
    ac = center()
    cfg, _alert, q = switched_off(tmp_path, ac)
    after = NOW + timedelta(days=31)
    assert quiet.active(cfg, after) == [] and quiet.load(cfg) == []                  # (what is over is cleared away)
    assert [a.key for a in ac.ingest("signin_threats", [finding("g1")], now=after, quiet=quiet.active(cfg, after))] == ["g1"]
    cfg2, _alert, q = switched_off(tmp_path / "second", center())
    assert quiet.remove(cfg2, q.rule_id, q.subject) and quiet.load(cfg2) == []
    assert not quiet.remove(cfg2, q.rule_id, q.subject)


def test_what_can_be_switched_off(tmp_path):
    ac = center()
    by_admin, = ac.ingest("directory_audit", [Finding(
        key="x1", rule_id="app_credentials", severity=Severity.MEDIUM, score=50, title="App credentials", summary="s",
        subjects=["admin1@contoso.com", "app:example app"])], now=NOW)
    assert quiet.choices(by_admin) == ["admin1@contoso.com", "app:example app"]
    assert quiet.label("app:example app") == "the application example app" and quiet.label(ALICE) == ALICE
    chain, = ac.ingest("correlation", [finding("chain1", rule="attack_chain", severity=Severity.HIGH, score=80)], now=NOW)
    assert quiet.choices(chain) == []                                # a chain is a conclusion, not a habit
    system = ac.raise_system("sys1", "Sign-in required", "s")
    assert quiet.choices(system) == []
    nobody, = ac.ingest("signin_threats", [Finding(key="n1", rule_id="password_spray", severity=Severity.HIGH, score=80,
                                                   title="Spray", summary="s")], now=NOW)
    assert quiet.choices(nobody) == []                               # about no account in particular
    high, = ac.ingest("signin_threats", [finding("h1", severity=Severity.HIGH, score=85)], now=NOW)
    cfg = ConfigManager(tmp_path / "config.json")
    q = quiet.add(cfg, high, ALICE, 30, NOW)
    assert q.severity == int(Severity.HIGH)
    assert quiet.match([q], "new_country_background", [BOB, ALICE], Severity.HIGH, NOW + timedelta(days=1)) == q
    assert quiet.match([q], "new_country_background", [BOB], Severity.LOW, NOW + timedelta(days=1)) is None


def test_switching_off_from_an_alert_dismisses_it_and_the_next_one_stays_away(app):  # noqa: F811
    from types import SimpleNamespace

    app.reminders = SimpleNamespace(show=lambda *args, **kw: None, refresh=lambda *args, **kw: None)
    first, = app.deliver("signin_threats", [finding("a1")])
    q = app.quiet_alert(first, ALICE, 30)
    assert app.alerts.get(first.id).status == DISMISSED
    assert [(x.rule_id, x.subject) for x in app.quiet_entries()] == [("new_country_background", ALICE)] and q.title == first.title
    assert app.deliver("signin_threats", [finding("a2")]) == []
    assert app.alerts.count_active() == 0
    assert [a.key for a in app.deliver("signin_threats", [finding("b1", user=BOB)])] == ["b1"]
    app.unquiet(q.rule_id, q.subject)
    assert app.quiet_entries() == []
    assert [a.key for a in app.deliver("signin_threats", [finding("a3")])] == ["a3"]


# ------------------------------------------------------------------ in the windows
def _stub_reminders(app):  # noqa: F811
    from types import SimpleNamespace

    app.reminders = SimpleNamespace(show=lambda *args, **kw: None, refresh=lambda *args, **kw: None)


def _buttons(widget):
    for child in widget.winfo_children():
        if child.winfo_class() == "TButton":
            yield child
        yield from _buttons(child)


def _labels(widget):
    out = [str(widget.cget("text"))] if widget.winfo_class() in ("TLabel", "Label") else []
    return out + [t for child in widget.winfo_children() for t in _labels(child)]


def test_the_alert_window_offers_to_switch_its_kind_off(app, root):  # noqa: F811
    from radar.ui.details import DetailsWindow

    _stub_reminders(app)
    alert, = app.deliver("signin_threats", [finding("a1")])
    win = DetailsWindow(root, app, alert, on_dismiss=lambda _a: None)
    root.update()
    assert win.quiet_button is not None and "remind" in str(win.quiet_button.cget("text")).lower()
    menu = win.quiet_menu()
    assert menu.labels == [label for label, _days in quiet.PERIODS]       # one account: only "how long" is asked
    menu.invoke("for 90 days")
    for _ in range(5):
        root.update()
    entry, = app.quiet_entries()
    assert (entry.rule_id, entry.subject) == ("new_country_background", ALICE)
    assert 89 < (entry.until - datetime.now(timezone.utc)).days + 1 <= 91
    assert app.alerts.get(alert.id).status == DISMISSED and not win.top.winfo_exists()


def test_an_alert_about_two_things_asks_which_and_a_chain_has_no_such_button(app, root):  # noqa: F811
    from radar.ui.details import DetailsWindow

    _stub_reminders(app)
    by_admin, = app.deliver("directory_audit", [Finding(
        key="x1", rule_id="app_credentials", severity=Severity.MEDIUM, score=50, title="App credentials", summary="s",
        subjects=["admin1@contoso.com", "app:example app"])])
    win = DetailsWindow(root, app, by_admin, on_dismiss=lambda _a: None)
    root.update()
    menu = win.quiet_menu()
    assert "admin1@contoso.com - for 30 days" in menu.labels and "the application example app - for 30 days" in menu.labels
    menu.close()
    win.top.destroy()
    chain, = app.alerts.ingest("correlation", [finding("chain1", rule="attack_chain", severity=Severity.HIGH, score=80)])
    win = DetailsWindow(root, app, chain, on_dismiss=lambda _a: None)
    root.update()
    assert win.quiet_button is None
    win.top.destroy()


def test_settings_list_what_is_switched_off_and_switch_it_on_again(app, root):  # noqa: F811
    _stub_reminders(app)
    alert, = app.deliver("signin_threats", [finding("a1")])
    app.quiet_alert(alert, ALICE, 30)
    win = app._open_main()
    win.show("settings")
    win.show_settings("reminders")
    for _ in range(8):
        root.update()
    page = win._sub_frames["reminders"]
    shown = " | ".join(_labels(page))
    assert "Switched off" in shown and f"New country, background activity only: {ALICE}" in shown
    again = next(b for b in _buttons(page) if str(b.cget("text")) == "Remind me again")
    again.invoke()
    for _ in range(8):
        root.update()
    assert app.quiet_entries() == []
    assert ALICE not in " | ".join(_labels(win._sub_frames["reminders"]))    # the page was built again without it


# ------------------------------------------------------------------ one level: the entry made is the entry judged
def _alert_as(made):
    """An alert of Anna's as its card may show it, its key, the finding read again, and when."""
    import test_fix_ties as fix
    import test_ties_store as ts

    if made == "as-its-rule-rates-it":
        ac = ts.center()
        ac.ingest("signin_threats", [ts.finding("m", "password_spray", 50, 5)], now=ts.NOW)
        return ac, "m", ts.finding("m", "password_spray", 50, 5), ts.NOW
    if made == "answered":                                          # her account disabled: shown lower
        return ts.answered_spray(), "e", ts.attacked("e", "password_spray", ts.ANNA, 45, 48), ts.NOW
    if made == "answer-did-not-end-it":                             # signed in after the revoke: shown higher
        ac = ts.center()
        ac.ingest("signin_threats", [fix.theft(40)], now=fix.BEGAN + timedelta(hours=1))
        ac.ingest("directory_audit", [fix.revoked_in_time()], now=fix.BEGAN + timedelta(hours=2))
        return ac, "theft|anna", fix.theft(40), fix.BEGAN + timedelta(hours=3)
    ac = ts.center()                                                # raised by the AiTM sign-in it follows on from
    ac.ingest("signin_threats", [ts.aitm(), ts.later()], now=ts.NOW)
    return ac, "later", ts.later(), ts.NOW


@pytest.mark.parametrize("made, card, entry_level", [
    ("as-its-rule-rates-it", Severity.MEDIUM, Severity.MEDIUM), ("answered", Severity.LOW, Severity.MEDIUM),
    ("answer-did-not-end-it", Severity.MEDIUM, Severity.LOW), ("raised-by-a-tie", Severity.HIGH, Severity.HIGH)])
def test_an_entry_is_made_at_the_level_the_store_judges_it_at(made, card, entry_level):
    # "Don't remind again" switches the alert's rule off up to one level - the one the store judges an entry at: with what
    # it follows on from, without what a response on record made of the card (alerts._judged_at). The entry made from an
    # alert covers that alert - as stored, and its finding read again -, the same entry one level lower does not. (Made
    # at one level and judged at another, an entry let its own alert come back, or covered more than it was made from.)
    from radar.alerts import _switched_off
    from test_ties_store import Settings

    ac, key, again, at = _alert_as(made)
    alert = next(a for a in ac.recent() if a.key == key)
    entry = quiet.add(Settings(), alert, "anna@contoso.com", 30, at)
    assert (alert.severity, entry.severity) == (card, int(entry_level))
    lower = replace(entry, severity=entry.severity - 1)
    row = ac._store.query_one("SELECT * FROM alerts WHERE key=?", (key,))
    assert _switched_off(row, [entry], at) and not _switched_off(row, [lower], at)
    plugin = alert.plugin_id
    ac.ingest(plugin, [again], now=at, quiet=[lower])
    assert quiet.NOTE_FIELD not in next(a for a in ac.recent() if a.key == key).fields
    ac.ingest(plugin, [again], now=at, quiet=[entry])
    assert quiet.NOTE_FIELD in next(a for a in ac.recent() if a.key == key).fields


def test_an_entry_says_in_the_settings_file_at_which_level_it_was_made(tmp_path):
    # an entry made by this version is at the level the store judges it at, and says so; one without the mark was made
    # by an earlier version at the level the alert showed (it keeps quiet what it kept quiet there - test_ties_store)
    cfg, _alert, q = switched_off(tmp_path, center())
    stored, = ConfigManager(tmp_path / "config.json").get(*quiet.KEY)
    assert stored[quiet.LEVEL_KEY] == quiet.RATED and quiet.load(cfg) == [q] and not q.shown
    earlier = {k: v for k, v in stored.items() if k != quiet.LEVEL_KEY}
    assert quiet.Quiet.from_dict(earlier) == replace(q, shown=True)
    assert quiet.Quiet.from_dict(earlier).to_dict() == earlier                  # (written back as it was)


# ------------------------------------------------------------------ put back by the user although switched off
ANNA = "anna@contoso.com"


def theft(score=50, **kw):
    return Finding(key=kw.pop("key", "theft|anna"), rule_id="session_theft", severity=Severity.MEDIUM if score >= 45
                   else Severity.LOW, score=score, title=f"Possible session token theft: {ANNA}", summary="replayed",
                   fields={"User": ANNA}, subjects=[ANNA], occurred_at=NOW - timedelta(hours=2), **kw)


def anna_off(since=NOW - timedelta(days=1)):
    """"Don't remind again" on another theft alert of Anna's, at Medium - still on when the user puts the alert back
    (now: AlertCenter.reactivate reads the clock)."""
    return quiet.Quiet("session_theft", ANNA, datetime.now(timezone.utc) + timedelta(days=30), int(Severity.MEDIUM),
                       since)


def theft_alert(ac, key="theft|anna"):
    return next(a for a in ac.recent() if a.key == key)


def put_back_switched_off(entry=None):
    """Anna's theft alert, logged only for the entry (with its note) - and put back by the user (Alert history >
    Reactivate)."""
    entry = entry or anna_off()
    ac = center()
    assert ac.ingest("signin_threats", [theft()], now=NOW, quiet=[entry]) == []
    alert = theft_alert(ac)
    assert alert.status == MUTED and alert.fields[quiet.NOTE_FIELD].startswith(f"Switched off for {ANNA} until")
    assert ac.reactivate([alert.id], Severity.LOW, [entry]) == 1
    return ac


def test_an_alert_put_back_although_switched_off_is_shown_and_says_nothing_of_it():
    # The user put it back: it is among the reminders - and its card no longer says it is switched off (it said so
    # while it was shown, the opposite of what the user saw). The entry keeps every other alert of its kind quiet.
    entry = anna_off()
    ac = put_back_switched_off(entry)
    alert = theft_alert(ac)
    assert alert.status == ACTIVE and quiet.NOTE_FIELD not in alert.fields
    assert not alert.seen
    ac.mark_seen([alert.id])
    later = NOW + timedelta(hours=1)
    for again in (theft(), theft(55), theft(), theft(50)):          # read again: as it was, higher within the entry
        assert ac.ingest("signin_threats", [again], now=later, quiet=[entry]) == []      # nothing announced
        alert = theft_alert(ac)
        assert (alert.status, quiet.NOTE_FIELD in alert.fields, alert.seen) == (ACTIVE, False, True)
    revoked = Finding(key="revoked|anna", rule_id="session_revocations", severity=Severity.INFO, score=0,
                      signal="sessions_revoked", subjects=[ANNA], title=f"Sessions revoked: {ANNA}",
                      occurred_at=NOW - timedelta(hours=1), fields={"Account": ANNA, "Initiated by": "helpdesk@contoso.com"})
    assert ac.ingest("directory_audit", [revoked], now=later, quiet=[entry]) == []     # a response on record
    alert = theft_alert(ac)
    assert (alert.status, quiet.NOTE_FIELD in alert.fields, "Response" in alert.fields) == (ACTIVE, False, True)
    ac = AlertCenter(ac._store)                                     # RADAR started again
    ac.correlate_all(Severity.LOW, [entry])
    ac.replace_assessment(theft(60), Severity.LOW, quiet=[entry], only_worse=True)   # judged again after an update
    assert ac.ingest("signin_threats", [theft()], now=later, quiet=[entry]) == []
    alert = theft_alert(ac)
    assert (alert.status, quiet.NOTE_FIELD in alert.fields) == (ACTIVE, False)
    # ... and another of the same kind and account stays quiet
    assert ac.ingest("signin_threats", [theft(key="theft|anna|2")], now=later, quiet=[entry]) == []
    assert theft_alert(ac, "theft|anna|2").status == MUTED


def test_an_alert_put_back_although_switched_off_is_shown_for_what_is_merged_into_it():
    # shown, it is an alert another can be merged into - as one the entry does not cover
    from radar.alerts import MERGED_KEY_FIELD, _switched_off

    entry = anna_off()
    ac = put_back_switched_off(entry)
    row = ac._store.query_one("SELECT * FROM alerts WHERE key=?", ("theft|anna",))
    assert not _switched_off(row, [entry], NOW + timedelta(hours=1)) and not _switched_off(row, None, NOW)
    ac.ingest("signin_threats", [finding("older", rule="new_country", user=ANNA)], now=NOW, quiet=[entry])
    ac.ingest("signin_threats", [theft(supersedes=["older"])], now=NOW + timedelta(hours=1), quiet=[entry])
    older = theft_alert(ac, "older")
    assert older.status == MUTED and older.fields[MERGED_KEY_FIELD] == "theft|anna"


@pytest.mark.parametrize("change", ["edited", "removed", "over"])
def test_an_alert_put_back_although_switched_off_stays_shown_whatever_becomes_of_that_entry(change):
    entry = anna_off()
    ac = put_back_switched_off(entry)
    later = NOW + timedelta(days=2)
    entries = {"edited": [replace(entry, until=NOW + timedelta(days=90), severity=int(Severity.HIGH))],
               "removed": [], "over": [replace(entry, until=NOW + timedelta(days=1))]}[change]
    assert ac.ingest("signin_threats", [theft(55)], now=later, quiet=entries) == []
    alert = theft_alert(ac)
    assert (alert.status, quiet.NOTE_FIELD in alert.fields) == (ACTIVE, False)


def test_an_entry_made_after_the_alert_was_put_back_switches_it_off_again():
    # the user decided again: "Don't remind again" made after the put-back covers it as any alert of its kind
    from radar.alerts import _switched_off

    ac = put_back_switched_off()
    anew = anna_off(since=datetime.now(timezone.utc) + timedelta(minutes=1))
    ac.dismiss([theft_alert(ac).id])                                # (App.quiet_alert dismisses the alert it is made from)
    assert ac.ingest("signin_threats", [theft()], now=NOW + timedelta(hours=1), quiet=[anew]) == []
    alert = theft_alert(ac)
    assert alert.status == DISMISSED and alert.fields[quiet.NOTE_FIELD].startswith(f"Switched off for {ANNA} until")
    row = ac._store.query_one("SELECT * FROM alerts WHERE key=?", ("theft|anna",))
    assert _switched_off(row, [anew], NOW + timedelta(hours=1))


def test_what_is_merged_into_an_alert_put_back_although_switched_off_stays_merged():
    # A campaign holds Anna's own alert; then the campaign's kind is switched off for her (an entry no scan was handed
    # yet) and the campaign dismissed - and put back by the user. It is shown: what is merged into it stays there and
    # nothing comes back or is announced
    now = datetime.now(timezone.utc)
    entry = quiet.Quiet("distributed_attack", ANNA, now + timedelta(days=30), int(Severity.HIGH), now - timedelta(minutes=5))
    ac = center()
    ac.ingest("signin_threats", [finding("one", rule="new_country", user=ANNA)],
              now=NOW, quiet=[])
    ac.ingest("signin_threats", [finding("both", rule="distributed_attack", severity=Severity.MEDIUM, score=55,
                                         user=ANNA, supersedes=["one"])], now=NOW, quiet=[])
    assert theft_alert(ac, "one").status == MUTED
    ac.dismiss([theft_alert(ac, "both").id])
    back = []
    assert ac.reactivate([theft_alert(ac, "both").id], Severity.LOW, [entry], back=back) == 1
    assert back == [] and theft_alert(ac, "one").status == MUTED and theft_alert(ac, "both").status == ACTIVE
    assert ac.ingest("signin_threats", [], now=NOW + timedelta(hours=1), quiet=[entry]) == []
    assert theft_alert(ac, "one").status == MUTED and quiet.NOTE_FIELD not in theft_alert(ac, "both").fields


def test_a_new_tie_that_makes_an_alert_put_back_although_switched_off_worse_brings_it_back():
    # as any alert no entry covers (before: the entry the user had overruled kept it quiet)
    import test_ties_store as ts

    entry = quiet.Quiet("sensitive_app", ts.ANNA, datetime.now(timezone.utc) + timedelta(days=30), int(Severity.HIGH),
                        ts.NOW - timedelta(days=1))
    ac = center()
    assert ac.ingest("signin_threats", [ts.later()], now=ts.NOW, quiet=[entry]) == []
    alert = theft_alert(ac, "later")
    assert alert.status == MUTED and quiet.NOTE_FIELD in alert.fields
    assert ac.reactivate([alert.id], Severity.LOW, [entry]) == 1
    ac.mark_seen([alert.id])
    told = [a.key for a in ac.ingest("signin_threats", [ts.aitm()], now=ts.NOW, quiet=[entry])]
    alert = theft_alert(ac, "later")
    assert told == ["aitm", "later"] and (alert.status, alert.severity, alert.seen) == (ACTIVE, Severity.HIGH, False)
    assert quiet.NOTE_FIELD not in alert.fields
