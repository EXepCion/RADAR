"""What the screens say about what follows on from what (radar.ties). A row of the reminders is one decision: an alert
stands for its earlier steps and its earlier alerts of the same rule that are still open, with a line that says what
it follows on from and how often the same came before. An alert's details tell its story from either end - how each
step left, what was done about the accounts since - and the account page has the same line. The incidents are gone."""
import importlib.util
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_ui import FakeApp, root  # noqa: F401  (the Tk fixture)

from radar import chains, timefmt
from radar.alerts import ACTIVE, DISMISSED, MUTED, SNOOZED, AlertCenter
from radar.plugin_api import Finding, ProofKey, Severity
from radar.store import Store
from radar.ui import story, theme

NOW = datetime.now(timezone.utc).replace(microsecond=0)
ANNA, BEN = "anna@contoso.com", "ben@contoso.com"
SESSION = "6b1d2f30-4c5e-4a7b-9d8c-0000000000f1"
ADDRESS = "203.0.113.45"
PASSWORD = "Password right, MFA not completed: anna@contoso.com"
PROXY = "Sign-in through a phishing proxy: anna@contoso.com"
OPENED = "Sensitive application opened: anna@contoso.com"
COUNTRY = "Sign-in from a new country: anna@contoso.com"
NONE_SINCE = "No sessions revoked, no password reset since."


def sev(score):
    return Severity.HIGH if score >= 70 else Severity.MEDIUM if score >= 45 else Severity.LOW if score >= 25 else Severity.INFO


def finding(key, rule, score, hours_ago, user=ANNA, keys=(), title=None, fields=None, **kw):
    return Finding(key=key, rule_id=rule, severity=sev(score), score=score, title=title or f"{rule}: {user}",
                   summary="Something happened.", recommendation="Look at it.",
                   occurred_at=NOW - timedelta(hours=hours_ago), fields={"User": user, **(fields or {})},
                   subjects=[user], factors=[(score, f"rated {score}")], keys=list(keys), **kw)


def k(kind, value, source="sign-in"):
    return ProofKey(kind, value, None, False, source)


def pw(user=ANNA):
    """Somebody knows the password (stage 2), six hours ago."""
    return finding("pw", "password_not_completed", 50, 6, user, [k("session", SESSION)], PASSWORD.replace(ANNA, user))


def proxy(user=ANNA):
    """A sign-in through a phishing proxy in the same session (stage 3), an hour later."""
    return finding("proxy", "aitm_replay", 80, 5, user, [k("session", SESSION), k("address", ADDRESS)], PROXY.replace(ANNA, user))


def opened(user=ANNA, key="app", hours_ago=4.5):
    """A sensitive application opened in that session (stage 4) - Low on its own."""
    return finding(key, "sensitive_app", 35, hours_ago, user, [k("session", SESSION, "matched")], OPENED.replace(ANNA, user))


def country(key, days_ago, score=50, **fields):
    return finding(key, "new_country", score, 24 * days_ago, fields=fields, title=COUNTRY)


def center(*findings, **kw):
    ac = AlertCenter(Store(":memory:"))
    if findings:
        ac.ingest("signin_threats", list(findings), **kw)
    return ac


def by_key(ac):
    return {a.key: a for a in ac.recent()}


def revoked(key, hours_ago, user=ANNA, signal="sessions_revoked", title="Sessions revoked"):
    return Finding(key=key, rule_id="session_revocations", severity=Severity.INFO, score=0, signal=signal, subjects=[user],
                   title=f"{title}: {user}", occurred_at=NOW - timedelta(hours=hours_ago),
                   fields={"Account": user, "Initiated by": "helpdesk@contoso.com"})


# ============================================================================ the words
@pytest.mark.parametrize("title, shown", [
    ("Short title", "Short title"),
    (PROXY, "Sign-in through a phishing proxy…"),
    (PASSWORD, "Password right, MFA not completed…"),
    ("x" * 60, "x" * 39 + "…"),
])
def test_an_earlier_title_is_shortened_to_whole_words(title, shown):
    assert story.short_title(title) == shown


def test_a_title_is_never_cut_between_a_time_and_its_zone():
    assert story.short_title("Seen at 07.12. 10:00 UTC+1 from 198.51.100.7", limit=22) == "Seen at…"


@pytest.mark.parametrize("n, text", [(1, "1st"), (2, "2nd"), (3, "3rd"), (4, "4th"), (11, "11th"), (12, "12th"), (13, "13th"),
                                     (21, "21st"), (22, "22nd"), (23, "23rd"), (101, "101st"), (111, "111th"), (112, "112th")])
def test_ordinals(n, text):
    assert story.ordinal(n) == text


def test_the_line_under_a_reminder_names_the_latest_earlier_step_and_counts_the_rest():
    ac = center(proxy(), opened())
    a = by_key(ac)
    assert story.follows_line(ac, a["app"]) == f'follows on from "Sign-in through a phishing proxy…", {timefmt.stamp(a["proxy"].when)}'
    assert story.follows_line(ac, a["proxy"]) == ""                     # the first step follows on from nothing
    ac.ingest("signin_threats", [pw()])                                  # an earlier step, read late
    a = by_key(ac)
    assert story.follows_line(ac, a["app"]) == (
        f'follows on from "Sign-in through a phishing proxy…", {timefmt.stamp(a["proxy"].when)} (+1 more)')
    assert story.follows_line(ac, a["proxy"]) == (
        f'follows on from "Password right, MFA not completed…", {timefmt.stamp(a["pw"].when)}')
    assert timefmt.unzoned(story.follows_line(ac, a["app"])) == []


def test_repeated_says_how_often_since_when_and_what_became_of_the_earlier_ones():
    ac = center(country("c1", 9), country("c2", 4), country("c3", 0.1))
    a = by_key(ac)
    first = story.day(a["c1"].when)
    assert story.repeated_line(ac, a["c1"]) == ""
    assert story.repeated_line(ac, a["c3"]) == f"repeated: 3rd time since {first} · 2 still open"
    ac.dismiss([a["c1"].id])
    time.sleep(0.01)
    ac.dismiss([a["c2"].id])
    a = by_key(ac)
    assert story.repeated_line(ac, a["c2"]) == (
        f"repeated: 2nd time since {first} · earlier one dismissed {story.day(a['c1'].dismissed_at)}")
    assert story.repeated_line(ac, a["c3"]) == (
        f"repeated: 3rd time since {first} · earlier ones dismissed, last {story.day(a['c2'].dismissed_at)}")
    ac.reactivate([a["c2"].id])
    assert story.repeated_line(ac, by_key(ac)["c3"]) == f"repeated: 3rd time since {first} · 1 still open"


def test_repeated_says_what_was_only_logged_and_what_is_the_same_as_before():
    ac = center(country("o1", 6, score=10, Device="LAPTOP-7Q2"), country("o2", 0.2, Device="LAPTOP-7Q2"))
    a = by_key(ac)
    assert a["o1"].status == MUTED
    assert story.repeated_line(ac, a["o2"]) == (
        f"repeated: 2nd time since {story.day(a['o1'].when)} · earlier one logged only · same device as before")
    ac = center(country("m1", 8, score=10), country("m2", 5, **{"IP address": "198.51.100.7", "Country": "BR"}),
                country("m3", 0.2, **{"IP address": "198.51.100.7", "Country": "BR", "Device": "LAPTOP-7Q2"}))
    a = by_key(ac)
    ac.dismiss([a["m2"].id])
    a = by_key(ac)
    assert story.repeated_line(ac, a["m3"]) == (
        f"repeated: 3rd time since {story.day(a['m1'].when)} · 1 dismissed, last {story.day(a['m2'].dismissed_at)}"
        " · same address and country as before")
    # another account's alert of the same rule is no repetition
    other = center(country("b1", 3), finding("b2", "new_country", 50, 2, user=BEN, title=COUNTRY))
    assert story.repeated_line(other, by_key(other)["b2"]) == ""


# ============================================================================ one row, one decision
def test_an_alert_stands_for_its_earlier_steps_that_are_still_open():
    ac = center(pw(), proxy(), opened(), finding("other", "new_country", 50, 2, user=BEN))
    rows = story.rows(ac)
    a = by_key(ac)
    assert [r.lead.key for r in rows] == ["app", "other"]                     # High before Medium
    assert {m.key for m in rows[0].members} == {"app", "proxy", "pw"} and rows[0].members[0].key == "app"
    assert rows[0].notes == [story.follows_line(ac, a["app"])] and rows[1].notes == []
    assert (rows[0].severity, rows[0].score, rows[0].unseen) == (Severity.HIGH, 90, True)
    # an earlier step already dismissed stays out of it; what is still open behind it is still in
    ac.dismiss([a["proxy"].id])
    assert {m.key for m in story.rows(ac)[0].members} == {"app", "pw"}
    # a snoozed later step does not hide an earlier one that is a reminder: that one is a row of its own again
    ac.reactivate([a["proxy"].id])
    ac.snooze([a["app"].id], 60)
    assert [(r.lead.key, {m.key for m in r.members}) for r in story.rows(ac)] == [("proxy", {"proxy", "pw"}), ("other", {"other"})]


def test_earlier_alerts_of_the_same_rule_still_open_go_into_the_newest_row():
    ac = center(country("c1", 9), country("c2", 0.2))
    [row] = story.rows(ac)
    assert row.lead.key == "c2" and {m.key for m in row.members} == {"c1", "c2"}
    assert row.notes == [f"repeated: 2nd time since {story.day(by_key(ac)['c1'].when)} · 1 still open"]


def test_the_count_is_the_number_of_rows_in_the_tray_too():
    from radar.app import App

    ac = center(pw(), proxy(), opened(), finding("other", "new_country", 50, 2, user=BEN))
    assert story.counts(ac) == (2, 2)          # (what App.reminder_counts gives the tray, counted in the background)
    ac.mark_seen([a.id for a in ac.active() if a.key != "other"])
    assert story.counts(ac) == (2, 1)
    state = SimpleNamespace(alerts=ac, reminder_counts=lambda: story.counts(ac), paused=False, demo=True,
                            cfg=SimpleNamespace(defaults_only=False), setup_done=True, auth=SimpleNamespace(state="ok"),
                            last_error="", _running=set(), last_scan=None, _unfinished={})
    assert App.tray_state(state) == ("alert", "RADAR - 2 reminders, 1 new")


# ============================================================================ the reminders window
def reminders(root, app):  # noqa: F811
    from radar.ui.reminder import ReminderWindow

    win = ReminderWindow(root, app)
    win.show()
    root.update()
    return win


def close(win, root):  # noqa: F811
    for d in win._details.values():
        if d.exists():
            d.top.destroy()
    win.top.destroy()
    root.update()


def drawn(tree, iid):
    """What the table drew in a row, top to bottom: (text, y, bounding box)."""
    y0 = tree._order.index(iid) * tree._row_h - tree._y
    items = [i for i in tree.body.find_all() if tree.body.type(i) == "text"]
    out = [(tree.body.itemcget(i, "text"), tree.body.coords(i)[1], tree.body.bbox(i)) for i in items]
    return y0, sorted((t for t in out if y0 <= t[1] < y0 + tree._row_h), key=lambda t: t[1])


def test_the_reminders_show_one_row_per_decision_with_the_line_under_its_title(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])
    win = reminders(root, app)
    try:
        a = by_key(app.alerts)
        rows = win.tree.get_children()
        assert rows == (str(a["app"].id),) and win.top.title() == "1 Reminder (1 new)"
        note = win.tree._notes["subject"](rows[0])
        assert note == f'follows on from "Sign-in through a phishing proxy…", {timefmt.stamp(a["proxy"].when)} (+1 more)'
        assert win.tree.shown_text(rows[0], "subject") == OPENED and OPENED not in note      # the title once
        assert win.tree.set(rows[0], "severity") == "High · 90" and win.tree._row_h == theme.px(54)
        win.dismiss_selected()                                                    # one decision: all three
        assert app.alerts.count_active() == 0 and {x.status for x in by_key(app.alerts).values()} == {DISMISSED}
        assert not win.visible
    finally:
        close(win, root)


def test_an_earlier_step_already_dismissed_stays_as_it_was_and_snoozing_takes_the_open_ones_along(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])
    app.alerts.dismiss([by_key(app.alerts)["proxy"].id])
    before = by_key(app.alerts)["proxy"].dismissed_at
    win = reminders(root, app)
    try:
        [row] = win.tree.get_children()
        assert {m.key for m in win._members[row]} == {"app", "pw"}
        assert "Sign-in through a phishing proxy…" in win.tree._notes["subject"](row)   # still named: it is part of the story
        win.snooze_var.set("1 hour")
        win.snooze_selected()
        a = by_key(app.alerts)
        assert (a["app"].status, a["pw"].status, a["proxy"].status) == (SNOOZED, SNOOZED, DISMISSED)
        assert a["proxy"].dismissed_at == before
        app.alerts.reactivate([a["app"].id, a["pw"].id])
        win.show()
        root.update()
        [row] = win.tree.get_children()
        win.dismiss_selected()
        a = by_key(app.alerts)
        assert (a["app"].status, a["pw"].status) == (DISMISSED, DISMISSED) and a["proxy"].dismissed_at == before
    finally:
        close(win, root)


def test_dismissing_or_snoozing_in_the_details_takes_the_open_earlier_steps_along(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [proxy(), opened(), finding("other", "new_country", 50, 2, user=BEN)])
    win = reminders(root, app)
    try:
        a = by_key(app.alerts)
        win.open_details(a["app"])
        win._details[a["app"].id]._snooze()
        a = by_key(app.alerts)
        assert (a["app"].status, a["proxy"].status, a["other"].status) == (SNOOZED, SNOOZED, ACTIVE)
        app.alerts.reactivate([a["app"].id, a["proxy"].id])
        win.open_details(a["app"])
        win._details[a["app"].id]._dismiss()
        a = by_key(app.alerts)
        assert (a["app"].status, a["proxy"].status, a["other"].status) == (DISMISSED, DISMISSED, ACTIVE)
        assert win.top.title() == "1 Reminder (1 new)"
    finally:
        close(win, root)


def test_a_row_with_two_lines_under_its_title_fits_at_150_percent_on_a_small_screen(root):  # noqa: F811
    before = theme._scale
    try:
        for scale in (1.0, 1.5):
            theme.set_scale(root, scale)
            app = FakeApp()
            app.alerts.ingest("signin_threats", [opened(key="old", hours_ago=24 * 9)])
            app.alerts.dismiss([by_key(app.alerts)["old"].id])
            app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])
            win = reminders(root, app)
            try:
                win.top.geometry(f"{theme.px(520)}x{theme.px(400)}")        # its smallest size
                for _ in range(6):
                    root.update()
                [row] = win.tree.get_children()
                lines = win.tree._notes["subject"](row).split("\n")
                assert len(lines) == 2 and lines[0].startswith("follows on from") and lines[1].startswith("repeated: 2nd time")
                assert win.tree._row_h == theme.px(74)
                y0, texts = drawn(win.tree, row)
                title = next(t for t in texts if t[0].startswith("Sensitive"))
                notes = [t for t in texts if t[0].startswith(("follows on from", "repeated:"))]
                # (the title is cut to its column with "…"; the lines under it have the row's whole width)
                assert len(title[0]) > 10 and OPENED.startswith(title[0].rstrip("…"))
                assert [n[0][:15] for n in notes] == ["follows on from", "repeated: 2nd t"]
                assert title[2][3] <= notes[0][2][1] + 1 and notes[0][2][3] <= notes[1][2][1] + 1   # one under the other
                assert all(y0 <= box[1] and box[3] <= y0 + win.tree._row_h for _t, _y, box in texts), (scale, texts)
                assert all(texts[i][2][3] <= texts[i + 1][2][1] + 1 for i in range(len(texts) - 1)
                           if texts[i][1] != texts[i + 1][1]), texts                                # nothing on top of another
                assert [t for text, _y, _b in texts for t in timefmt.unzoned(text)] == []      # a time keeps its zone
            finally:
                close(win, root)
    finally:
        theme.set_scale(root, before)


# ============================================================================ the details
def details(root, app, alert):  # noqa: F811
    from radar.ui.details import DetailsWindow

    win = DetailsWindow(root, app, alert, on_dismiss=lambda a: None)
    root.update()
    return win


def shown(win):
    return win.info.get("1.0", "end")


def links(win):
    """The alerts the details lead to: their id -> the link's entity."""
    return {entity.ref: entity for entity, _row in win.info.targets.values() if entity.kind == "alert"}


def test_the_details_tell_the_story_from_its_last_step(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])
    app.alerts.dismiss([by_key(app.alerts)["pw"].id])
    a = by_key(app.alerts)
    win = details(root, app, a["app"])
    try:
        text = shown(win)
        assert text.index("How it came about") < text.index("What happened")                       # on top
        assert text.index(PASSWORD) < text.index(PROXY) < text.index(OPENED)                         # oldest first
        assert f"{timefmt.stamp(a['pw'].when)}" in text and f"{timefmt.stamp(a['app'].when)}" in text
        assert f"you dismissed it {timefmt.stamp(a['pw'].dismissed_at)}" in text
        assert "same session · still open" in text                                                   # under the proxy
        assert text.index(OPENED) < text.index("this alert")
        assert set(links(win)) == {str(a["pw"].id), str(a["proxy"].id)}                             # this one: no link
        assert all(e.value in (PASSWORD, PROXY) for e in links(win).values())
        assert NONE_SINCE in text and "Repeated" not in text
        assert timefmt.unzoned(text) == []
        # the reason is told once: in the story - the risk assessment only says that it follows on
        side = win.side_text.get("1.0", "end")
        assert "Follows on from an earlier step" in side and PROXY not in side and "same session" not in side
    finally:
        win.top.destroy()


def test_an_earlier_step_shows_the_same_story_with_itself_marked(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])
    a = by_key(app.alerts)
    win = details(root, app, a["proxy"])
    try:
        text = shown(win)
        assert "What followed" in text and "How it came about" not in text
        assert text.index(PASSWORD) < text.index(PROXY) < text.index("this alert") < text.index(OPENED)
        assert set(links(win)) == {str(a["pw"].id), str(a["app"].id)}
        assert "same session · still open" in text and NONE_SINCE in text
        assert "Follows on from an earlier step" in win.side_text.get("1.0", "end")
    finally:
        win.top.destroy()


def test_how_each_step_left_the_reminders(root):  # noqa: F811
    app = FakeApp()
    first = finding("first", "new_country", 30, 10, keys=[k("session", SESSION)], title=COUNTRY)
    middle = finding("mfa", "mfa_change", 50, 9, keys=[k("session", SESSION, "matched")], title="MFA method added: anna@contoso.com")
    app.alerts.ingest("signin_threats", [first, middle])
    app.alerts.mark_seen([by_key(app.alerts)["first"].id])
    assert app.alerts.close_stale(0, NOW + timedelta(days=1)) == 1                  # Low, seen, unchanged: closed by RADAR
    later = finding("role", "role_assignment", 55, 8, keys=[k("session", SESSION, "matched")], title="Role given: anna@contoso.com")
    app.alerts.ingest("signin_threats", [later], min_severity=Severity.HIGH)         # below the level set: logged only
    a = by_key(app.alerts)
    assert (a["first"].status, a["role"].status) == (DISMISSED, MUTED)
    win = details(root, app, a["mfa"])
    try:
        text = shown(win)
        assert "What followed" in text
        assert f"closed by RADAR {timefmt.stamp(a['first'].dismissed_at)}" in text
        assert "same session · logged only" in text
        assert text.index(COUNTRY) < text.index("this alert") < text.index("Role given")
    finally:
        win.top.destroy()
    assert story.how_it_left(SimpleNamespace(status=ACTIVE, fields={})) == "still open"
    assert story.how_it_left(SimpleNamespace(status=SNOOZED, fields={})) == "still open"
    assert story.how_it_left(SimpleNamespace(status=MUTED, fields={"Merged into": PROXY})) == (
        'merged into "Sign-in through a phishing proxy…"')


def test_since_then_names_what_was_done_about_the_accounts_after_the_last_step(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [proxy(), opened()])
    app.alerts.ingest("directory_audit", [revoked("rev", 1), revoked("reset0", 8, signal="password_reset", title="Password reset"),
                                          revoked("rev-ben", 1, user=BEN)])
    a = by_key(app.alerts)
    win = details(root, app, a["app"])
    try:
        text = shown(win)
        assert f"Since then: Sessions revoked: {ANNA}, {timefmt.stamp(a['rev'].when)}" in text
        assert NONE_SINCE not in text and "Password reset" not in text and BEN not in text           # before it, or another's
    finally:
        win.top.destroy()


def test_the_details_say_it_came_before_and_lead_to_the_earlier_ones(root):  # noqa: F811
    from radar.app import App

    app = FakeApp()
    app.alerts.ingest("signin_threats", [country("c1", 9, Device="LAPTOP-7Q2"), country("c2", 0.2, Device="LAPTOP-7Q2")])
    app.alerts.dismiss([by_key(app.alerts)["c1"].id])
    a = by_key(app.alerts)
    win = details(root, app, a["c2"])
    try:
        text = shown(win)
        assert (f"Repeated: 2nd time since {story.day(a['c1'].when)} · earlier one dismissed {story.day(a['c1'].dismissed_at)}"
                " · same device as before") in text
        assert f"Earlier: {timefmt.stamp(a['c1'].when)}" in text and text.index("Repeated") < text.index("What happened")
        assert "How it came about" not in text and "Since then" not in text and NONE_SINCE not in text
        [entity] = links(win).values()
        assert entity.ref == str(a["c1"].id)
        win.links.default(entity, None)                                     # a click on it ...
        assert app.actions[-1][:2] == (entity, "open_alert")
    finally:
        win.top.destroy()
    # ... opens that very alert - not the newest with the same title
    opened_now = []
    holder = SimpleNamespace(alerts=app.alerts, reminders=SimpleNamespace(open_details=opened_now.append),
                             open_alert_titled=lambda title: pytest.fail("looked up by its title"))
    App.entity_action(holder, entity, "open_alert")
    assert [x.id for x in opened_now] == [a["c1"].id]


def test_open_details_follow_the_story_as_it_goes_on(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [proxy()])
    alert = by_key(app.alerts)["proxy"]
    win = details(root, app, alert)
    try:
        assert "What followed" not in shown(win) and not win.update_alert(app.alerts.get(alert.id))
        app.alerts.ingest("signin_threats", [opened()])                     # the alert itself is unchanged - its story is not
        assert win.update_alert(app.alerts.get(alert.id))
        assert "What followed" in shown(win) and OPENED in shown(win) and "still open" in shown(win)
        app.alerts.dismiss([by_key(app.alerts)["app"].id])
        assert win.update_alert(app.alerts.get(alert.id)) and "you dismissed it" in shown(win)
        assert not win.update_alert(app.alerts.get(alert.id))
    finally:
        win.top.destroy()


def test_on_a_small_screen_the_story_scrolls_and_every_time_keeps_its_zone(root):  # noqa: F811
    before = theme._scale
    try:
        for scale in (1.0, 1.5):
            theme.set_scale(root, scale)
            app = FakeApp()
            app.alerts.ingest("signin_threats", [pw(), proxy(), opened(), opened(key="old", hours_ago=24 * 9)])
            app.alerts.ingest("directory_audit", [revoked("rev", 1)])
            a = by_key(app.alerts)
            win = details(root, app, a["app"])
            try:
                win.top.geometry(f"{theme.px(680)}x{theme.px(480)}")            # its smallest size
                for _ in range(8):
                    root.update()
                text = shown(win)
                assert "How it came about" in text and "Since then" in text and "Repeated" in text
                assert timefmt.unzoned(text) == [] and timefmt.unzoned(win.side_text.get("1.0", "end")) == []
                win.info.yview_moveto(1.0)
                root.update()
                assert win.info.dlineinfo("end-2c") is not None                  # the end can be scrolled to
            finally:
                win.top.destroy()
    finally:
        theme.set_scale(root, before)


def test_an_attack_chain_alert_of_an_earlier_version_still_opens(root):  # noqa: F811
    app = FakeApp()
    app.alerts.ingest("signin_threats", [proxy(), opened()])
    app.alerts.ingest(chains.CHAIN_PLUGIN, [Finding(
        key="chain|anna", rule_id="attack_chain", severity=Severity.HIGH, score=80, title=f"Possible attack chain: {ANNA}",
        occurred_at=NOW - timedelta(hours=3), subjects=[ANNA], fields={"Account": ANNA},
        evidence=[{"Step": key, "Reminder": "active", "_key": key} for key in ("proxy", "app")])])
    chain = next(a for a in app.alerts.recent() if a.plugin_id == chains.CHAIN_PLUGIN)
    win = reminders(root, app)
    try:
        assert len(win.tree.get_children()) == 2 and str(chain.id) in win.tree.get_children()    # no step: a row of its own
        assert win.tree._notes["subject"](str(chain.id)) == ""
        win.open_details(chain)
        root.update()
        text = shown(win._details[chain.id])
        assert "How it came about" not in text and "What followed" not in text and "Repeated" not in text
        assert {a.key for a in app.alerts.companions([chain.id])} == {"proxy", "app"}            # (what goes with it stays)
    finally:
        close(win, root)


# ============================================================================ don't remind again
@pytest.fixture
def real_app(tmp_path, monkeypatch, root):  # noqa: F811
    """A real App on an empty data folder, with its background work run on the Tk loop."""
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    from radar.app import App

    a = App(demo=True)
    a.cfg.set("general", "setup_done", value=True)
    a.root, a.tray = root, None
    a.ui_call = lambda fn, *args: root.after(0, lambda: fn(*args))
    a._background = lambda fn, *args, name="": root.after(0, lambda: fn(*args))
    a.refresh_threat_data = lambda: ""
    a.maps = []
    a.show_map = lambda: a.maps.append(1)
    yield a
    win = getattr(a, "_main", None)
    if win is not None and win.exists():
        win.top.destroy()
    for _ in range(5):
        root.update()
    a.store.close()


def test_dont_remind_again_dismisses_the_open_earlier_steps_and_switches_off_only_its_own_rule(real_app):
    real_app.reminders = SimpleNamespace(show=lambda *a, **kw: None, refresh=lambda *a, **kw: None)
    real_app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])
    a = by_key(real_app.alerts)
    real_app.quiet_alert(a["app"], ANNA, 30)
    assert {x.status for x in by_key(real_app.alerts).values()} == {DISMISSED}
    assert [q.rule_id for q in real_app.quiet_entries()] == ["sensitive_app"]


# ============================================================================ the main window, the account page
def settle(root, n=12):  # noqa: F811
    for _ in range(n):
        root.update()
        time.sleep(0.005)


def test_the_main_window_has_no_incidents_and_opens_on_the_search(real_app, root):  # noqa: F811
    from radar.app import App
    from radar.ui.main import SECTIONS

    assert "incidents" not in [key for key, _label, _icon in SECTIONS]
    real_app.alerts.ingest("signin_threats", [pw(), proxy(), opened()])     # (something open: it still opens on the search)
    win = real_app._open_main()
    settle(root)
    assert win.current == "search" and "incidents" not in win.nav.items
    win.show("history")
    win.show("incidents")                                                       # (an old name leads to the search)
    assert win.current == "search"
    win.top.destroy()
    settle(root)
    real_app.show_main()
    settle(root)
    assert real_app._main.current == "search"
    assert not [name for name in ("open_incident", "incident_of", "show_incidents", "start_page") if hasattr(App, name)]


def test_nothing_is_left_of_the_incidents():
    from radar import linkify

    src = Path(__file__).resolve().parents[1] / "src" / "radar"
    assert importlib.util.find_spec("radar.incidents") is None
    assert not (src / "ui" / "incidents.py").exists() and not (src / "ui" / "incident.py").exists()
    left = sorted(str(p.relative_to(src)) for p in src.rglob("*.py") if re.search("incident", p.read_text(encoding="utf-8"), re.I))
    assert left == []
    assert "incident" not in linkify.ACTIONS and "open_incident" not in linkify.IN_APP_ACTIONS


def test_the_account_page_shows_the_line_under_an_alert_that_follows_on(root, history):  # noqa: F811
    from test_search import NAMES, NOW as SEARCH_NOW, directory, usual
    from test_search_pages import account, shown_in

    from radar import search

    usual(history)
    alice = "alice@contoso.com"
    ac = center(proxy(alice), opened(alice), finding("bob", "new_country", 50, 2, user="bob@contoso.com"))
    alerts = ac.recent()
    a = by_key(ac)
    follows = story.follows_of(ac, alerts)
    line = f'follows on from "Sign-in through a phishing proxy…", {timefmt.stamp(a["proxy"].when)}'
    assert follows == {a["app"].id: line}
    host, app, p, _went = account(root, history, alerts)
    try:
        def view(user_id):
            v = search.account_view(user_id, history, directory(), alerts, SEARCH_NOW, NAMES)
            v.follows = story.follows_of(ac, v.open_alerts)
            return v

        app.account_view = view
        p.load(wait=True)
        root.update()
        assert p.ready and shown_in(p.now_card, OPENED.replace(ANNA, alice), line, PROXY.replace(ANNA, alice))
        assert shown_in(p.now_card, "Alert · " + timefmt.stamp(a["app"].when))
        assert not shown_in(p.now_card, "Incident")
    finally:
        host.destroy()
