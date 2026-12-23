"""The run of the rules after an update (and --rescore) over the stored sign-ins judges again only where the history
shows that it holds the background sign-ins as far back as the others: the rules read all it holds (the remote desktop
sign-ins of 31 days, when an address was first seen, ...). It shows that by two lines its purges keep - from when on it
holds every background sign-in, and its own limit (history.background_from, kept_from) - and never by a guess.
Otherwise the run hands back nothing, for every rule, and every alert stays as the scans left it."""
import dataclasses
import logging
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from conftest import T0, make_signin
from radar import timefmt
from radar.alerts import ACTIVE, AlertCenter
from radar.plugin_api import Finding, PluginContext, Rule, Severity
from radar.plugins.signin_threats import SignInThreatsPlugin, rules
from radar.plugins.signin_threats import plugin as plugin_module
from radar.plugins.signin_threats.history import BACKGROUND_FROM, KEPT_FROM, SignInHistory
from radar.plugins.signin_threats.rules import RuleContext
from radar.store import Store
from test_account_enabled_again import KEPT_AS_LONG, Graph, kept_as_long, scan, setup
from test_aitm_mfa_change import DO, MYSIGNINS, USER, baseline, change
from test_audit_fixes import ABROAD, HOME, PHONE

DAYS_30 = timedelta(days=30)
LOG = "radar.plugin.signin_threats"
# a brute force on one account: 12 wrong passwords in 12 minutes from one address
BRUTE = dict(user_id="u2", upn="ben@contoso.com", ip="203.0.113.77", country="BR", city="Sao Paulo", asn=65545,
             error_code=50126)


def rerun(ctx, at, hours=72):
    with mock.patch.object(PluginContext, "now", lambda self: at):
        return SignInThreatsPlugin().reevaluate(ctx, hours)


def settle(ac, found):
    """What App.settle_after_update does with what the re-run hands back."""
    as_read = ac.open_as_stored()
    for f in found:
        ac.replace_assessment(f, Severity.LOW, as_read)


def stored(ac, key):
    return {a.key: a for a in ac.recent()}[key]


def brute_force(history, minutes=0):
    history.add([make_signin(minutes + i, **BRUTE) for i in range(12)])
    return f"brute|u2|{rules._day(T0 + timedelta(minutes=minutes))}"


def lines(ctx):
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        return history.background_from(), history.kept_from()
    finally:
        history.close()


def said(caplog):
    return [r.getMessage() for r in caplog.records if r.name == LOG and "judged again" in r.getMessage()]


def stand_in(monkeypatch, ctx, rated):
    """A rule of its own that finds what ``rated`` says (a re-run after tuning: what it finds now); the context with only
    it switched on."""
    monkeypatch.setattr(plugin_module, "RULES", plugin_module.RULES + [
        rules.RuleDef(Rule("stand_in", "Stand-in", "finds what it is told"), lambda rc: [dataclasses.replace(rated)])])
    return dataclasses.replace(ctx, enabled_rules=frozenset({"stand_in"}))


def stand_in_finding(score, at):
    return Finding(key="stand-in|u1", rule_id="stand_in", severity=Severity.HIGH if score >= 70 else Severity.LOW,
                   score=score, title="Stand-in", occurred_at=at)


# ------------------------------------------------------------------ the lines the purge keeps
def test_a_purge_keeps_from_when_on_the_background_sign_ins_are_all_there(tmp_path):
    h = SignInHistory(tmp_path / "signins.db")
    try:
        assert (h.background_from(), h.kept_from()) == (None, None)      # nothing taken yet: not known
        # the first purge of this version: what a version before took is not known - only that it took it before now
        h.purge(T0 - DAYS_30, T0 - timedelta(hours=3), unknown_from=T0)
        assert (h.background_from(), h.kept_from()) == (T0, T0 - DAYS_30)
        later = T0 + timedelta(hours=4)
        h.purge(later - DAYS_30, T0 + timedelta(hours=1), unknown_from=later)
        assert (h.background_from(), h.kept_from()) == (T0 + timedelta(hours=1), later - DAYS_30)
        # a backlog holds a purge back (the hours before the oldest sign-in waiting): what was taken stays taken
        h.purge(later - DAYS_30, T0 - timedelta(hours=5), unknown_from=later)
        assert h.background_from() == T0 + timedelta(hours=1)
    finally:
        h.close()
    h = SignInHistory(tmp_path / "signins.db")
    try:
        assert (h.background_from(), h.kept_from()) == (T0 + timedelta(hours=1), later - DAYS_30)  # kept in the file
    finally:
        h.close()


@pytest.mark.parametrize("what", ["damaged", "without its limit", "gone"])
def test_a_line_that_cannot_be_read_never_moves_back_at_the_next_purge(tmp_path, what):
    # kept 3 h: the line at T0 + 2 h. Then it cannot be read (damaged; kept without its limit by a build before this
    # one, which guessed it; gone) and the retention is raised to 720 h: the next purge's own line lies 30 days back.
    # What was taken before is not known: nothing before that purge counts as complete
    h = SignInHistory(tmp_path / "signins.db")
    try:
        h.purge(T0 - DAYS_30, T0 + timedelta(hours=2), unknown_from=T0 + timedelta(hours=5))
        if what == "damaged":
            h.conn.execute("UPDATE meta SET value='12:30 yesterday' WHERE key=?", (BACKGROUND_FROM,))
        else:
            h.conn.execute("DELETE FROM meta WHERE key=?", (KEPT_FROM if what == "without its limit" else BACKGROUND_FROM,))
        h.conn.commit()
        assert h.background_from() is None or h.kept_from() is None
        at = T0 + timedelta(hours=5, minutes=15)
        h.purge(at - DAYS_30, at - timedelta(hours=720), unknown_from=at)
        assert (h.background_from(), h.kept_from()) == (at, at - DAYS_30)    # (not at - 720 h: never before T0 + 2 h)
    finally:
        h.close()


def test_the_first_scan_of_this_version_keeps_the_moment_it_purges_as_the_line(tmp_path, caplog):
    # a history the version before kept (no line), background sign-ins kept 720 h since before the update: the first
    # scan's purge cannot know what the version before took - the history holds them all only 30 days later
    now = datetime.now(timezone.utc).replace(microsecond=0)
    pm, ctx = setup(tmp_path, [], now - timedelta(hours=1), settings=KEPT_AS_LONG)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        history.add([make_signin(-60 * 24 * i, **HOME, **PHONE) for i in range(5)])
    finally:
        history.close()
    scan(ctx, Graph([]), at=now)
    assert lines(ctx) == (now, now - DAYS_30)
    with caplog.at_level(logging.INFO, logger=LOG):
        assert rerun(ctx, now + timedelta(hours=1)) == []
    assert said(caplog) == [
        f"Open alerts not judged again: the sign-in history holds the background sign-ins in full only from "
        f"{timefmt.stamp_year(now)} on, the others from {timefmt.stamp_year(now - DAYS_30)} on, and the rules read all "
        f"of it - the alerts stay as the scans left them. With background sign-ins kept as long as the rest, it holds "
        f"them all from about {timefmt.stamp_year(now + DAYS_30)} on."]


# ------------------------------------------------------------------ a history of the version before
@pytest.mark.parametrize("purged_since", [False, True], ids=["before the first purge of this version", "after it"])
def test_a_history_of_the_version_before_does_not_count_as_complete_for_a_retention_raised_before_the_update(
        tmp_path, purged_since):
    # 1.0.15 kept background sign-ins 3 h and wrote no line. The user then raised non_interactive_retention_hours to
    # 720 and updated. 1.0.15 had taken everything older than 3 h before its last scan: the MFA change rated High the
    # day before must not be judged again without its background sign-in
    pm, ctx = setup(tmp_path, [], T0)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        baseline(history)
        reg = make_signin(-1, app_id=MYSIGNINS, **USER, **DO, os="Windows10", browser="Chrome 141.0")
        background = make_signin(10, **USER, **dict(DO, ip="198.18.4.2"), os="Linux", browser="Firefox 140.0",
                                 interactive=False)
        history.add([reg, background])
        history.add_changes([change(0)])
        found = rules.mfa_change(RuleContext.build([reg, background], history, {}, T0 + timedelta(minutes=20)))
        assert len(found) == 1 and found[0].severity == Severity.HIGH
        ac = AlertCenter(Store(":memory:"))
        ac.ingest("signin_threats", found, now=T0 + timedelta(minutes=20))
        # 1.0.15's scans went on (kept 3 h): its purge left no line
        history.purge(T0 - DAYS_30, T0 + timedelta(hours=14))
        history.conn.execute("DELETE FROM meta WHERE key IN (?, ?)", (BACKGROUND_FROM, KEPT_FROM))
        history.conn.commit()
        assert (history.background_from(), history.kept_from()) == (None, None)
        assert not history.query(interactive_only=False, ip="198.18.4.2")     # (the background sign-in is gone)
    finally:
        history.close()
    ctx.settings["non_interactive_retention_hours"] = 30 * 24     # raised just before the update
    if purged_since:   # the first scan of this version (kept 720 h now)
        scan(ctx, Graph([]), at=T0 + timedelta(hours=16, minutes=45))
        assert lines(ctx) == (T0 + timedelta(hours=16, minutes=45), T0 + timedelta(hours=16, minutes=45) - DAYS_30)
    again = rerun(ctx, T0 + timedelta(hours=17))
    assert again == []
    settle(ac, again)
    alert = stored(ac, found[0].key)
    assert alert.status == ACTIVE
    assert (alert.severity, alert.title) == (Severity.HIGH, found[0].title), (
        f"judged again without the background sign-in 1.0.15 had purged: {alert.severity!r}, {alert.title!r}")


def test_a_history_without_a_line_is_not_judged_again_whatever_the_retention(tmp_path, caplog):
    # the run right after the update, before the first scan has purged: nothing says what was taken
    pm, ctx = setup(tmp_path, [], T0)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        key = brute_force(history)
    finally:
        history.close()
    for hours in (3, 30 * 24):
        ctx.settings["non_interactive_retention_hours"] = hours
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=LOG):
            assert key not in {f.key for f in rerun(ctx, T0 + timedelta(hours=2))}
        assert len(said(caplog)) == 1 and said(caplog)[0].startswith(
            "Open alerts not judged again: the sign-in history does not say from when on it holds every background "
            "sign-in (it was kept by a version before this one, or this one has not cleared it yet)")


# ------------------------------------------------------------------ what a finding may rest on is not asked
def test_an_mfa_change_whose_continued_background_sign_ins_are_gone_stays_as_the_scan_rated_it(tmp_path):
    # the factor "afterwards only the (unfamiliar) device the change was made from" counts later sign-ins that are no
    # evidence of the alert: what the alert lists says nothing of them
    pm, ctx = setup(tmp_path, [], T0)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        baseline(history)
        reg = make_signin(-1, app_id=MYSIGNINS, **USER, **DO, os="Windows10", browser="Chrome 141.0")
        later = make_signin(30, **USER, **DO, os="Windows10", browser="Chrome 141.0", interactive=False)
        history.add([reg, later])
        history.add_changes([change(0)])
        found = rules.mfa_change(RuleContext.build([reg, later], history, {}, T0 + timedelta(minutes=40)))
        assert len(found) == 1
        before = [t for _p, t in found[0].factors]
        assert "Afterwards only the (unfamiliar) device the change was made from" in before
        assert later.id not in {r.get("Sign-in ID") for r in found[0].evidence}
        ac = AlertCenter(Store(":memory:"))
        ac.ingest("signin_threats", found, now=T0 + timedelta(minutes=40))
        history.purge(T0 - DAYS_30, T0 + timedelta(hours=14))   # the scans went on: kept 3 h
        # (a scan that judges it again from what is left says the same: the background sign-in that went on with the
        # session is read by its run of activity, which is kept as long as the sign-ins by hand)
        same = rules.mfa_change(RuleContext.build([reg], history, {}, T0 + timedelta(hours=17)))
        assert same[0].score == found[0].score and [t for _p, t in same[0].factors] == before
    finally:
        history.close()
    again = rerun(ctx, T0 + timedelta(hours=17))
    assert found[0].key not in {f.key for f in again}
    settle(ac, again)
    alert = stored(ac, found[0].key)
    assert (alert.score, alert.severity) == (found[0].score, found[0].severity)
    assert [t for _p, t in alert.factors] == before


def test_background_activity_abroad_whose_first_sign_ins_are_gone_stays_as_the_scan_rated_it(tmp_path):
    # 30 background sign-ins from a new country within an hour and a half, the alert lists 25 of them: the re-run
    # would count the 20 left
    pm, ctx = setup(tmp_path, [], T0)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        history.add([make_signin(-60 * 24 * 20 - i * 30, **HOME, **PHONE, interactive=bool(i % 2)) for i in range(12)])
        abroad = [make_signin(i * 3, **ABROAD, device_id="dev-x", device_name="X", interactive=False) for i in range(30)]
        history.add(abroad)
        found = rules.new_country_background(RuleContext.build(abroad, history, {}, T0 + timedelta(hours=3)))
        assert len(found) == 1 and len(found[0].evidence) == 25 and found[0].summary.startswith("30 background")
        ac = AlertCenter(Store(":memory:"))
        ac.ingest("signin_threats", found, now=T0 + timedelta(hours=3))
        history.purge(T0 - DAYS_30, abroad[10].created)
        less = rules.new_country_background(RuleContext.build(abroad[10:], history, {}, T0 + timedelta(hours=4)))
        assert less[0].summary.startswith("20 background")
    finally:
        history.close()
    again = rerun(ctx, T0 + timedelta(hours=4))
    assert found[0].key not in {f.key for f in again}
    settle(ac, again)
    alert = stored(ac, found[0].key)
    assert alert.summary.startswith("30 background") and len(alert.evidence) == 25
    assert (alert.score, alert.severity) == (found[0].score, found[0].severity)


def test_a_finding_whose_day_lies_after_the_line_is_not_judged_again_either(tmp_path, caplog):
    # background sign-ins kept for two days: the brute force of today lies wholly after the line - but the rules read
    # all the history holds, and it holds the other sign-ins of 30 days
    pm, ctx = setup(tmp_path, [], T0)
    ctx.settings["non_interactive_retention_hours"] = 48
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        key = brute_force(history)
        at = T0 + timedelta(hours=1)
        history.purge(at - DAYS_30, at - timedelta(hours=48), unknown_from=at - timedelta(hours=48))
    finally:
        history.close()
    with caplog.at_level(logging.INFO, logger=LOG):
        assert key not in {f.key for f in rerun(ctx, T0 + timedelta(hours=2))}
    assert said(caplog) == [
        f"Open alerts not judged again: the sign-in history holds the background sign-ins in full only from "
        f"{timefmt.stamp_year(at - timedelta(hours=48))} on, the others from {timefmt.stamp_year(at - DAYS_30)} on, and "
        f"the rules read all of it - the alerts stay as the scans left them. With background sign-ins kept 48 hours "
        f"(wrong passwords as long as the rest) and the rest 30 days it never holds them all "
        f"(non_interactive_retention_hours 720 keeps them as long)."]


def test_a_spray_whose_background_attempts_of_the_evening_before_are_gone_is_not_judged_again(tmp_path):
    # _attacks picks the busiest window of the whole unbroken run of attempts and takes what it holds away from the
    # day: a background burst at 19:00, gone by 01:40, decides what is left of the day's spray. Judged again without
    # it, the spray stored 90 / 9 accounts / naming who got in came back 80 / 5 / nobody
    pm, ctx = setup(tmp_path, [], spray_at(-12))
    db = ctx.data_dir / "signins.db"

    def fresh(with_background: bool) -> tuple[SignInHistory, list]:
        for path in (db, db.with_name(db.name + "-wal"), db.with_name(db.name + "-shm")):
            path.unlink(missing_ok=True)
        history = SignInHistory(db)
        rows, late = spray_history(with_background)
        history.add(rows)
        return history, late

    def judged(with_background: bool, line: datetime):
        history, _late = fresh(with_background)
        try:
            history.purge(spray_at(-24 * 30), line)
            assert history.background_from() == line
        finally:
            history.close()
        return {f.key: f for f in rerun(ctx, spray_at(1 + 40 / 60)) if f.rule_id == "password_spray"}

    key = f"spray|{SPRAYER}|{rules._day(DAY)}"
    # what the scan that read the attempts of 00:40-01:00 found (its window reaches back to 23:40)
    history, late = fresh(True)
    try:
        scanned = {f.key: f for f in rules.password_spray(RuleContext.build(late, history, {}, spray_at(1 + 5 / 60)))}
    finally:
        history.close()
    assert scanned[key].score == 90 and scanned[key].fields["Targeted accounts"] == "9"
    # every background attempt still kept - background sign-ins kept as long as the rest: the re-run finds what the
    # scan found
    whole = judged(True, spray_at(-24 * 30))
    assert (whole[key].score, whole[key].fields["Targeted accounts"]) == (90, "9")
    # kept 3 h (last purge at 01:30, the line at 22:30): nothing is judged again - the alert stays as the scan left it
    purged = judged(False, spray_at(-1.5))
    assert purged == {}
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [scanned[key]], now=spray_at(1 + 5 / 60))
    settle(ac, purged.values())
    alert = stored(ac, key)
    assert (alert.score, alert.fields["Targeted accounts"], alert.fields["Successful sign-ins from IP"]) == (
        90, "9", "b0@contoso.com")


def test_a_brute_force_whose_background_attempts_are_gone_is_not_judged_again(tmp_path):
    # (the sibling of the spray above: brute_force picks its episodes with the same _attacks - 14 failed attempts
    # came back as 10)
    pm, ctx = setup(tmp_path, [], spray_at(-12))
    db = ctx.data_dir / "signins.db"

    def fresh(with_background: bool) -> tuple[SignInHistory, list]:
        for path in (db, db.with_name(db.name + "-wal"), db.with_name(db.name + "-shm")):
            path.unlink(missing_ok=True)
        history = SignInHistory(db)
        rows, late = brute_history(with_background)
        history.add(rows)
        return history, late

    def judged(with_background: bool, line: datetime):
        history, _late = fresh(with_background)
        try:
            history.purge(spray_at(-24 * 30), line)
        finally:
            history.close()
        return {f.key: f for f in rerun(ctx, spray_at(1 + 40 / 60)) if f.rule_id == "brute_force"}

    key = f"brute|u7|{rules._day(DAY)}"
    history, late = fresh(True)
    try:   # what the scan that read the attempts of 00:40-00:58 found (its window reaches back to 23:40)
        scanned = {f.key: f for f in rules.brute_force(RuleContext.build(late, history, {}, spray_at(1)))}
    finally:
        history.close()
    assert scanned[key].fields["Failed attempts"] == "14"
    assert judged(True, spray_at(-24 * 30))[key].fields["Failed attempts"] == "14"   # all background kept: the same
    purged = judged(False, spray_at(-1.5))                                            # kept 3 h: nothing judged again
    assert purged == {}
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [scanned[key]], now=spray_at(1))
    settle(ac, purged.values())
    assert stored(ac, key).fields["Failed attempts"] == "14"


# local midnight of a day (as rules._day keys a day): the day of the spray and the brute force above
DAY = datetime(2026, 11, 10).astimezone()
SPRAYER = "203.0.113.66"


def spray_at(hours: float) -> datetime:
    """A moment relative to local midnight of DAY (negative: the evening before)."""
    return DAY + timedelta(hours=hours)


def spray_failure(when: datetime, user: str, interactive: bool = True):
    return make_signin(0, created=when, user_id=user, upn=f"{user}@contoso.com", ip=SPRAYER, country="NL",
                       city="Amsterdam", asn=64496, error_code=50126, interactive=interactive)


def spray_history(with_background: bool):
    """One address, one evening and night of attempts that never pause for longer than the spray window (60 min):
    a burst of background attempts at 19:00 (purged later), a trickle by hand, a burst just before midnight, one
    just after (followed by a success), one at 00:40."""
    rows = []
    if with_background:
        rows += [spray_failure(spray_at(-5 + 2 * i / 60), f"a{i}", interactive=False) for i in range(12)]  # 19:00-19:22
    rows += [spray_failure(spray_at(t), "z1") for t in (-3 - 50 / 60, -3 + 5 / 60, -2, -1 - 5 / 60)]       # 20:10-22:55
    rows += [spray_failure(spray_at(-45 / 60 + 4 * i / 60), f"t{i}") for i in range(6)]                   # 23:15-23:35
    rows += [spray_failure(spray_at(5 * i / 60), f"b{i}") for i in range(4)]                                # 00:00-00:15
    late = [spray_failure(spray_at(40 / 60 + 5 * i / 60), f"c{i}") for i in range(5)]                      # 00:40-01:00
    success = make_signin(0, created=spray_at(25 / 60), user_id="b0", upn="b0@contoso.com", ip=SPRAYER, country="NL",
                          city="Amsterdam", asn=64496)
    return rows + late + [success], late


def brute_history(with_background: bool):
    """One account guessed at from one address all evening and night, never pausing for longer than the window (60
    min): a burst of background attempts at 19:00 (purged later), a trickle by hand, a burst just before midnight, one
    just after, one at 00:40."""
    def attempt(when, interactive=True):
        return make_signin(0, created=when, user_id="u7", upn="gus@contoso.com", ip=SPRAYER, country="NL",
                           city="Amsterdam", asn=64496, error_code=50126, interactive=interactive)

    rows = [attempt(spray_at(-5 + 2 * i / 60), interactive=False) for i in range(16)] if with_background else []
    rows += [attempt(spray_at(t)) for t in (-3 - 50 / 60, -3 + 5 / 60, -2, -1 - 5 / 60)]                  # 20:10-22:55
    rows += [attempt(spray_at(-45 / 60 + 2 * i / 60)) for i in range(11)]                                  # 23:15-23:35
    rows += [attempt(spray_at(5 * i / 60)) for i in range(4)]                                               # 00:00-00:15
    late = [attempt(spray_at(40 / 60 + 2 * i / 60)) for i in range(10)]                                    # 00:40-00:58
    return rows + late, late


# ------------------------------------------------------------------ background sign-ins kept as long as the rest
def test_where_background_sign_ins_are_kept_as_long_as_the_rest_every_rule_is_judged_again(tmp_path):
    # (non_interactive_retention_hours as long as retention_days, for 30 days: nothing a rule reads is gone sooner than
    # the rest)
    pm, ctx = setup(tmp_path, [], T0, settings=KEPT_AS_LONG)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        baseline(history)
        reg = make_signin(-1, app_id=MYSIGNINS, **USER, **DO, os="Windows10", browser="Chrome 141.0")
        history.add([reg])
        history.add_changes([change(0)])
        at = T0 + timedelta(hours=1)
        history.purge(at - DAYS_30, at - DAYS_30)
    finally:
        history.close()
    again = rerun(ctx, T0 + timedelta(hours=1))
    assert [f.rule_id for f in again if f.key.startswith("mfachg|u1|")] == ["mfa_change"]


def test_with_720_hours_set_before_the_update_the_run_judges_again_once_this_version_has_kept_them_for_30_days(
        tmp_path, monkeypatch, caplog):
    # A history of the version before (no line), background sign-ins kept 720 h since before the update. Nothing is
    # judged again until the scans of this version have kept them for the whole 30 days; then every rule is, as the
    # release before judged them - an alert rated 80 that the rules rate 30 after tuning goes down
    t0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=31)
    pm, ctx = setup(tmp_path, [], t0 - timedelta(hours=1), settings=KEPT_AS_LONG)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        history.add([make_signin(-60 * 24 * i, **HOME, **PHONE, interactive=bool(i % 2)) for i in range(10)])
    finally:
        history.close()
    ac = AlertCenter(Store(":memory:"))
    ac.ingest("signin_threats", [stand_in_finding(80, t0)], now=t0)
    tuned = stand_in(monkeypatch, ctx, stand_in_finding(30, t0))
    for days in (0, 1, 29):                             # the first scan of this version, and the scans after it
        at = t0 + timedelta(days=days)
        scan(ctx, Graph([]), at=at)
        assert rerun(tuned, at + timedelta(minutes=5)) == []
        assert stored(ac, "stand-in|u1").score == 80
    at = t0 + timedelta(days=30, minutes=15)            # its limit has passed the moment it first purged
    scan(ctx, Graph([]), at=at)
    assert lines(ctx) == (at - DAYS_30, at - DAYS_30)
    with caplog.at_level(logging.INFO, logger=LOG):
        again = rerun(tuned, at + timedelta(minutes=5))
    assert [f.key for f in again] == ["stand-in|u1"]
    assert said(caplog) == [f"Open alerts judged again with the rules as they are now: the sign-in history holds the "
                            f"background sign-ins as far back as the others (from {timefmt.stamp_year(at - DAYS_30)} on)"]
    settle(ac, again)
    assert (stored(ac, "stand-in|u1").score, stored(ac, "stand-in|u1").severity) == (30, Severity.LOW)


def test_with_the_default_3_hours_nothing_is_ever_judged_again(tmp_path, monkeypatch):
    t0 = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=32)
    pm, ctx = setup(tmp_path, [], t0 - timedelta(hours=1))
    tuned = stand_in(monkeypatch, ctx, stand_in_finding(30, t0))
    for days in (0, 1, 30, 31):
        at = t0 + timedelta(days=days)
        scan(ctx, Graph([]), at=at)
        assert lines(ctx) == (max(t0, at - timedelta(hours=3)), at - DAYS_30)
        assert rerun(tuned, at + timedelta(minutes=5)) == []


def test_a_scan_that_clears_the_history_while_the_rules_run_leaves_the_run_with_nothing(tmp_path, monkeypatch, caplog):
    # the run after an update starts with the first scan (and --rescore may run beside the tray app): the history held
    # them all when the run began, a scan with background sign-ins kept 3 h (lowered meanwhile) clears it while the
    # rules run - what they read may lack background sign-ins of its time
    pm, ctx = setup(tmp_path, [], T0, settings=KEPT_AS_LONG)
    at = T0 + timedelta(hours=1)
    kept_as_long(ctx.data_dir, at)

    def clears(rc):
        other = SignInHistory(ctx.data_dir / "signins.db")   # (the scan's own connection)
        try:
            other.purge(at - DAYS_30, at - timedelta(hours=3), unknown_from=at)
        finally:
            other.close()
        return [stand_in_finding(30, T0)]

    monkeypatch.setattr(plugin_module, "RULES", plugin_module.RULES + [
        rules.RuleDef(Rule("stand_in", "Stand-in", "clears the history as a scan does"), clears)])
    with caplog.at_level(logging.INFO, logger=LOG):
        assert rerun(dataclasses.replace(ctx, enabled_rules=frozenset({"stand_in"})), at) == []
    assert len(said(caplog)) == 1 and said(caplog)[0].startswith(
        "Open alerts not judged again: while the rules ran, a scan cleared the sign-in history - the sign-in history "
        f"holds the background sign-ins in full only from {timefmt.stamp_year(at - timedelta(hours=3))} on")


# ------------------------------------------------------------------ what the user is told
def test_after_an_update_a_history_that_does_not_hold_them_all_changes_no_reminder_and_is_settled_once(tmp_path, caplog):
    # (App.settle_after_update with the real plug-in: nothing changes, nothing is announced, the version is settled)
    from types import SimpleNamespace

    from radar.app import App

    pm, ctx = setup(tmp_path, [], T0)
    history = SignInHistory(ctx.data_dir / "signins.db")
    try:
        brute_force(history)
        history.purge(T0 - DAYS_30, T0 - timedelta(hours=1), unknown_from=T0 + timedelta(hours=2))
    finally:
        history.close()
    written, refreshed, announced = {}, [], []
    rt = SimpleNamespace(plugin=SignInThreatsPlugin())
    fake = SimpleNamespace(
        cfg=SimpleNamespace(get=lambda *a, default=None: "", set=lambda *a, value=None: written.update({a[-1]: value})),
        alerts=SimpleNamespace(open_as_stored=lambda: {}, any_open=lambda keys: False,
                               replace_assessment=lambda *a, **k: pytest.fail("nothing to judge again")),
        plugins=SimpleNamespace(ordered=lambda: [rt], is_enabled=lambda pid: True, build_context=lambda pid: ctx),
        SETTLE_HOURS=72, min_severity=lambda: Severity.LOW, quiet_entries=lambda: [],
        on_alerts_changed=lambda: refreshed.append("refresh"), _announce=lambda back: announced.extend(back) or False)
    with caplog.at_level(logging.INFO), mock.patch.object(PluginContext, "now", lambda self: T0 + timedelta(hours=3)):
        assert App.settle_after_update(fake) == 0
    from radar import __version__
    assert written == {"rules_settled_for": __version__} and refreshed == [] and announced == []
    assert len(said(caplog)) == 1 and said(caplog)[0].startswith("Open alerts not judged again: the sign-in history "
                                                                 "holds the background sign-ins in full only from")


def test_rescore_says_that_it_did_not_judge_again_and_why(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("RADAR_HOME", str(tmp_path))
    import json

    from radar import paths
    from radar.__main__ import cmd_rescore

    paths.config_path().parent.mkdir(parents=True, exist_ok=True)
    paths.config_path().write_text(json.dumps({"general": {"setup_done": True}}), encoding="utf-8")
    assert cmd_rescore(72) == 0
    out = capsys.readouterr().out
    assert "Open reminders not re-assessed - Sign-in threat detection: the sign-in history does not say from when on it holds " \
           "every background sign-in" in out and out.rstrip().endswith("They stay as the scans left them.")
    assert "re-assessed\n" not in out.replace("not re-assessed", "")
